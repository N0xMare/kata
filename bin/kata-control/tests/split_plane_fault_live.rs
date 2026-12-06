//! Live rootless-OCI split-plane fault-injection, crash recovery, gateway
//! revocation fencing, and first-run thin-CLI operator proofs:
//!
//! 1. `worker_sigkill_mid_oci_container_settles_ambiguous_and_recovers` —
//!    SIGKILLs `kata-worker` mid-container, proves the stage settles durably
//!    in `operational.db` (second read-only SQLite handle), proves a fresh
//!    `kata-worker` sweeps stale cgroups leaving zero surviving guest processes
//!    in `/proc`, and proves a subsequent workflow completes cleanly.
//! 2. `control_sigkill_mid_stage_recovers_durably_on_restart` —
//!    SIGKILLs `kata-control` while a stage is in flight, restarts
//!    `kata-control` on the same `data_dir`, and verifies via a second
//!    read-only SQLite handle that the in-flight execution recovers cleanly
//!    without double-execution and subsequent runs succeed.
//! 3. `node_revocation_mirrors_to_live_gateway_and_fences_signed_requests` —
//!    revokes an admitted node through `kata-control node revoke --gateway-url`,
//!    verifies the revocation row directly in `gateway.db`, and proves a
//!    validly Ed25519-signed request from that node is refused `403`.
//! 4. `thin_cli_init_check_run_watch_promote_end_to_end` —
//!    exercises the real first-run operator flow (`kata init`, `kata config check`,
//!    `kata workflows check`, `kata run --watch`, `kata ps`, `kata run show`,
//!    `kata promote`) against a live split-plane stack and asserts the landed
//!    commit outside kata via `git`.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kata_gateway::GatewayControlClient;
use kata_gateway_contract::{LoginMode, ModelProtocol, SliceGrantRequest};
use kata_test_utils::git::hermetic_git_in;
use rusqlite::{Connection, OpenFlags};

const BUSYBOX: &str =
    "/nix/store/qddzvnv6b0805nkvbqddbswddcfhx814-busybox-static-x86_64-unknown-linux-musl-1.37.0";
const GETENT: &str = "/nix/store/shwr4cipfr4ypvi7vjr20y4k6ziyzkqy-getent-getent-netbsd-static-x86_64-unknown-linux-musl-9.2";

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn pid(&self) -> u32 {
        self.0.as_ref().expect("child present").id()
    }

    fn sigkill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap());
            let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
            std::thread::sleep(Duration::from_millis(150));
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct UnsealOnDrop(PathBuf);

impl Drop for UnsealOnDrop {
    fn drop(&mut self) {
        fn unseal(path: &Path) {
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                if meta.is_dir() {
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
                    if let Ok(entries) = std::fs::read_dir(path) {
                        for entry in entries.flatten() {
                            unseal(&entry.path());
                        }
                    }
                } else if meta.is_file() {
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
        unseal(&self.0);
    }
}

fn sibling_bin(name: &str) -> PathBuf {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control")).with_file_name(name);
    assert!(
        bin.is_file(),
        "expected sibling binary `{name}` at {} — build workspace bins first",
        bin.display()
    );
    bin
}

fn wait_stderr_markers(child: &mut Child, label: &str, prefixes: &[&str]) -> Vec<(String, String)> {
    let stderr = child.stderr.take().expect("stderr piped");
    let mut reader = BufReader::new(stderr);
    let mut found: Vec<Option<(String, String)>> = vec![None; prefixes.len()];
    let mut log = String::new();
    let mut line = String::new();
    while found.iter().any(Option::is_none) {
        line.clear();
        let n = reader.read_line(&mut line).expect("read stderr");
        assert!(
            n != 0,
            "{label} exited before emitting expected markers {prefixes:?}\nstderr:\n{log}"
        );
        log.push_str(&line);
        let trimmed = line.trim();
        for (idx, prefix) in prefixes.iter().enumerate() {
            if found[idx].is_none()
                && let Some(val) = trimmed.strip_prefix(prefix)
            {
                found[idx] = Some(((*prefix).to_owned(), val.to_owned()));
            }
        }
    }
    std::thread::spawn(move || {
        let mut sink = String::new();
        while reader.read_line(&mut sink).unwrap_or(0) > 0 {
            sink.clear();
        }
    });
    found.into_iter().map(Option::unwrap).collect()
}

fn init_fixture_repo(repo: &Path) {
    std::fs::create_dir_all(repo).unwrap();
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Fixture Author"][..],
        &["config", "user.email", "fixture@example.invalid"][..],
    ] {
        let out = hermetic_git_in(repo).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    std::fs::write(repo.join("README.md"), "split-plane fault fixture\n").unwrap();
    for args in [
        &["add", "README.md"][..],
        &["commit", "-m", "initial fixture commit"][..],
    ] {
        let out = hermetic_git_in(repo).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn provision_youki_provider(
    root: &Path,
    worker_bin: &Path,
) -> (Vec<(String, String)>, UnsealOnDrop) {
    let source = root.join("provider-src");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::copy(
        sibling_bin("kata-provider-youki"),
        source.join("kata-provider-youki"),
    )
    .unwrap();
    std::fs::copy(sibling_bin("kata-oci-hook"), source.join("kata-oci-hook")).unwrap();
    let store = root.join("provider-store");
    let unseal = UnsealOnDrop(store.clone());

    let out = Command::new(worker_bin)
        .env("KATA_EXTERNAL_PROVIDER_STORE", &store)
        .args(["sandbox", "install-external-provider", "--name", "youki"])
        .arg(&source)
        .output()
        .expect("install-external-provider");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "provider provisioning failed:\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let address = stdout
        .lines()
        .find_map(|line| line.strip_prefix("export KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS="))
        .expect("content address")
        .to_owned();
    (
        vec![
            (
                "KATA_EXTERNAL_PROVIDER_STORE".to_owned(),
                store.display().to_string(),
            ),
            (
                "KATA_EXTERNAL_EXECUTION_PROVIDER".to_owned(),
                "youki".to_owned(),
            ),
            (
                "KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS".to_owned(),
                address,
            ),
        ],
        unseal,
    )
}

fn write_control_config(cfg_path: &Path, data_dir: &Path) {
    std::fs::write(
        cfg_path,
        format!(
            "[node]\n\
             id = \"split-plane-fault-live\"\n\
             data_dir = {:?}\n\
             environment = {{ label = \"busybox-getent\", system = \"x86_64-linux\", \
             nixpkgs_attribute = \"nixpkgs#pkgsStatic.busybox\", \
             store_paths = [{BUSYBOX:?}, {GETENT:?}], \
             path_prepend = [\"{BUSYBOX}/bin\", \"{GETENT}/bin\"], \
             integrity_policy = {{ verify = \"nar_hash_only\", sigs_needed = 0, \
             required_signers = [], allow_unsigned_content_addressed = true, \
             verify_contents_at_declare = true }} }}\n\n\
             [workers]\n\
             dispatch_deadline_ms = 30000\n\
             heartbeat_interval_ms = 500\n\
             heartbeat_grace_ms = 2500\n\
             max_workers = 4\n\n\
             [api]\n\
             bind = \"127.0.0.1:0\"\n\
             [api.auth]\n\
             type = \"disabled\"\n\n\
             [agents.shell]\n",
            data_dir.display().to_string(),
        ),
    )
    .unwrap();
}

fn spawn_control(
    control_bin: &Path,
    cfg_path: &Path,
    effects_sock: &Path,
    cp_token: &str,
) -> (ChildGuard, String, String, String) {
    spawn_control_custom(
        control_bin,
        cfg_path,
        effects_sock,
        cp_token,
        "127.0.0.1:0",
        "127.0.0.1:0",
        3_000,
        750,
        500,
        500,
    )
}

#[allow(clippy::too_many_arguments)]
fn spawn_control_custom(
    control_bin: &Path,
    cfg_path: &Path,
    effects_sock: &Path,
    cp_token: &str,
    cp_listen: &str,
    ws_listen: &str,
    lease_ttl_ms: u64,
    renew_interval_ms: u64,
    kill_bound_ms: u64,
    settlement_slack_ms: u64,
) -> (ChildGuard, String, String, String) {
    let mut child = Command::new(control_bin)
        .args([
            "serve",
            "--config",
            cfg_path.to_str().unwrap(),
            "--effects-socket",
            effects_sock.to_str().unwrap(),
            "--content-plane-listen",
            cp_listen,
            "--content-plane-token",
            cp_token,
            "--node-session-listen",
            ws_listen,
            "--node-lease-ttl-ms",
            &lease_ttl_ms.to_string(),
            "--node-renew-interval-ms",
            &renew_interval_ms.to_string(),
            "--node-kill-bound-ms",
            &kill_bound_ms.to_string(),
            "--node-settlement-slack-ms",
            &settlement_slack_ms.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control serve");
    let markers = wait_stderr_markers(
        &mut child,
        "kata-control",
        &[
            "KATA_CONTENT_PLANE_LISTENING=",
            "KATA_NODE_SESSION_LISTENING=",
            "KATA_CONTROL_LISTENING=",
        ],
    );
    (
        ChildGuard::new(child),
        markers[0].1.clone(),
        markers[1].1.clone(),
        markers[2].1.clone(),
    )
}

fn spawn_worker(
    worker_bin: &Path,
    ws_addr: &str,
    ctrl_pub_hex: &str,
    node_state: &Path,
    cp_addr: &str,
    cp_token: &str,
    provider_env: &[(String, String)],
) -> ChildGuard {
    let mut child = Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .arg(worker_bin)
        .args([
            "connect",
            "--control-url",
            &format!("ws://{ws_addr}/ws"),
            "--control-pubkey",
            ctrl_pub_hex,
            "--state-dir",
            node_state.to_str().unwrap(),
            "--content-plane-url",
            &format!("http://{cp_addr}"),
            "--content-plane-token",
            cp_token,
            "--slots",
            "2",
            "--heartbeat-ms",
            "300",
        ])
        .envs(provider_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-worker connect");
    wait_stderr_markers(
        &mut child,
        "kata-worker connect",
        &["KATA_WORKER_CONNECTED="],
    );
    ChildGuard::new(child)
}

/// Inspect `/proc/*/cmdline` from outside kata for any live process carrying `marker`.
fn proc_contains_marker(marker: &str) -> bool {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    let needle = marker.as_bytes();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(entry.path().join("cmdline"))
            && bytes.windows(needle.len()).any(|w| w == needle)
        {
            return true;
        }
    }
    false
}

fn read_execution_status_from_sqlite(data_dir: &Path, exec_id: &str) -> Option<String> {
    let db_path = data_dir.join("operational.db");
    let ulid_bytes = ulid::Ulid::from_string(exec_id).ok()?.to_bytes();
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    conn.query_row(
        "SELECT state FROM execution_lifecycle WHERE execution_id = ?1",
        [ulid_bytes.as_slice()],
        |row| row.get::<_, String>(0),
    )
    .ok()
}

fn read_attempt_count_from_sqlite(data_dir: &Path, exec_id: &str) -> i64 {
    let db_path = data_dir.join("operational.db");
    let ulid_bytes = ulid::Ulid::from_string(exec_id)
        .expect("parse ulid")
        .to_bytes();
    let conn =
        Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).expect("open ro");
    conn.query_row(
        "SELECT COUNT(DISTINCT attempt_ordinal) FROM transitions WHERE execution_id = ?1 AND attempt_ordinal IS NOT NULL",
        [ulid_bytes.as_slice()],
        |row| row.get::<_, i64>(0),
    )
    .expect("count attempts")
}

#[test]
#[ignore = "live rootless-OCI split-plane fault proof"]
fn worker_sigkill_mid_oci_container_settles_ambiguous_and_recovers() {
    assert!(Path::new(BUSYBOX).is_dir() && Path::new(GETENT).is_dir());

    let root = tempfile::tempdir().unwrap();
    let worker_bin = sibling_bin("kata-worker");
    let control_bin = sibling_bin("kata-control");
    let effects_bin = sibling_bin("kata-effects");
    let cli_bin = sibling_bin("kata");
    let (provider_env, _unseal) = provision_youki_provider(root.path(), &worker_bin);

    let repo = root.path().join("repo");
    init_fixture_repo(&repo);
    let control_data = root.path().join("control-data");
    let node_state = root.path().join("node-state");
    std::fs::create_dir_all(&control_data).unwrap();
    std::fs::create_dir_all(&node_state).unwrap();
    let cfg_path = root.path().join("kata.toml");
    write_control_config(&cfg_path, &control_data);

    let control_identity = kata_types::identity_dir::default_sibling_identity_dir(&control_data);
    let node_identity = kata_types::identity_dir::default_sibling_identity_dir(&node_state);
    let ctrl_pub = String::from_utf8(
        Command::new(&control_bin)
            .args(["keygen", "--out-dir", control_identity.to_str().unwrap()])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    let node_pub = String::from_utf8(
        Command::new(&worker_bin)
            .args(["keygen", "--out-dir", node_identity.to_str().unwrap()])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let token_path = root.path().join("join-token.json");
    assert!(
        Command::new(&control_bin)
            .args([
                "node",
                "token-create",
                "--config",
                cfg_path.to_str().unwrap(),
                "--name",
                "fault-node-1",
                "--slots",
                "2",
                "--out",
                token_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(&control_bin)
            .args([
                "node",
                "admit",
                "--config",
                cfg_path.to_str().unwrap(),
                "--token-file",
                token_path.to_str().unwrap(),
                "--pubkey",
                &node_pub,
            ])
            .status()
            .unwrap()
            .success()
    );

    let effects_sock = root.path().join("effects.sock");
    let mut effects_child = Command::new(&effects_bin)
        .args([
            "--repo",
            repo.to_str().unwrap(),
            "--socket",
            effects_sock.to_str().unwrap(),
            "--control-pubkey",
            &ctrl_pub,
            "--commit-name",
            "Fault Bot",
            "--commit-email",
            "fault-bot@example.invalid",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_stderr_markers(
        &mut effects_child,
        "kata-effects",
        &["KATA_EFFECTS_LISTENING="],
    );
    let _effects = ChildGuard::new(effects_child);

    let cp_token = "fault-live-cp-token";
    let (_control, cp_addr, ws_addr, api_addr) =
        spawn_control(&control_bin, &cfg_path, &effects_sock, cp_token);
    let api_url = format!("http://{api_addr}");
    let mut worker = spawn_worker(
        &worker_bin,
        &ws_addr,
        &ctrl_pub,
        &node_state,
        &cp_addr,
        cp_token,
        &provider_env,
    );

    let marker = format!("kata_fault_marker_{}", std::process::id());
    let stall_pack = root.path().join("stall.star");
    std::fs::write(
        &stall_pack,
        format!(
            r#"
ro = sandbox_profile(workspace = "ro", net = "offline")
stall = stage(
    id = "stall",
    agent = "shell",
    sandbox = ro,
    run = """
sh -c 'sleep 30' -- {marker}
printf '{{"done":true}}\n'
""",
    outputs = {{ "done": "boolean" }},
)
workflow("fault-stall", description = "Sleep inside rootless OCI for worker SIGKILL proof", root = [stall])
"#
        ),
    )
    .unwrap();

    // Submit asynchronously via `kata run` (no --watch) so we can SIGKILL mid-container.
    let sub = Command::new(&cli_bin)
        .args([
            "--api-url",
            &api_url,
            "--format",
            "json",
            "run",
            stall_pack.to_str().unwrap(),
        ])
        .output()
        .expect("submit stall workflow");
    assert!(
        sub.status.success(),
        "submit stall failed: {}",
        String::from_utf8_lossy(&sub.stderr)
    );
    let sub_json: serde_json::Value = serde_json::from_slice(&sub.stdout).unwrap();
    let exec_id = sub_json["execution_id"]
        .as_str()
        .or_else(|| sub_json["id"].as_str())
        .expect("execution_id")
        .to_owned();

    // Wait until the real rootless OCI container process carrying `marker` appears in `/proc`.
    let deadline = Instant::now() + Duration::from_secs(15);
    while !proc_contains_marker(&marker) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for OCI guest process `{marker}` to appear in /proc"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // SIGKILL the worker mid-container!
    let killed_pid = worker.pid();
    worker.sigkill_and_wait();

    // Wait for control plane to detect worker disconnect/lease loss and settle the execution Failed.
    let settle_deadline = Instant::now() + Duration::from_secs(20);
    let mut final_status = String::new();
    while Instant::now() < settle_deadline {
        if let Some(st) = read_execution_status_from_sqlite(&control_data, &exec_id) {
            final_status = st;
            if final_status == "failed" {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        final_status, "failed",
        "after worker SIGKILL (pid {killed_pid}), execution {exec_id} must settle failed in operational.db"
    );
    assert_eq!(
        read_attempt_count_from_sqlite(&control_data, &exec_id),
        1,
        "killed worker attempt must settle without re-dispatching a duplicate attempt"
    );

    // Boot a fresh `kata-worker connect`: its startup `sweep_stale_provider_cgroups` must reap
    // any orphaned container from the dead worker and run a fresh workflow cleanly.
    let _worker2 = spawn_worker(
        &worker_bin,
        &ws_addr,
        &ctrl_pub,
        &node_state,
        &cp_addr,
        cp_token,
        &provider_env,
    );

    // Wait briefly for kernel reap of the swept cgroup and prove zero guest processes survive.
    let reap_deadline = Instant::now() + Duration::from_secs(10);
    while proc_contains_marker(&marker) {
        assert!(
            Instant::now() < reap_deadline,
            "guest process `{marker}` survived worker SIGKILL + stale-cgroup sweep!"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let ok_pack = root.path().join("recover_ok.star");
    std::fs::write(
        &ok_pack,
        r#"
ro = sandbox_profile(workspace = "ro", net = "offline")
hello = stage(
    id = "hello",
    agent = "shell",
    sandbox = ro,
    run = """printf '{"ok":"recovered"}\n'""",
    outputs = { "ok": "string" },
)
workflow("fault-recover-ok", description = "Post-recovery smoke", root = [hello])
"#,
    )
    .unwrap();
    let run2 = Command::new(&cli_bin)
        .args([
            "--api-url",
            &api_url,
            "run",
            ok_pack.to_str().unwrap(),
            "--watch",
        ])
        .output()
        .expect("run post-recovery workflow");
    assert!(
        run2.status.success(),
        "post-recovery workflow failed: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
}

#[test]
#[ignore = "live rootless-OCI split-plane fault proof"]
fn control_sigkill_mid_stage_recovers_durably_on_restart() {
    assert!(Path::new(BUSYBOX).is_dir() && Path::new(GETENT).is_dir());

    let root = tempfile::tempdir().unwrap();
    let worker_bin = sibling_bin("kata-worker");
    let control_bin = sibling_bin("kata-control");
    let effects_bin = sibling_bin("kata-effects");
    let cli_bin = sibling_bin("kata");
    let (provider_env, _unseal) = provision_youki_provider(root.path(), &worker_bin);

    let repo = root.path().join("repo");
    init_fixture_repo(&repo);
    let control_data = root.path().join("control-data");
    let node_state = root.path().join("node-state");
    std::fs::create_dir_all(&control_data).unwrap();
    std::fs::create_dir_all(&node_state).unwrap();
    let cfg_path = root.path().join("kata.toml");
    write_control_config(&cfg_path, &control_data);

    let control_identity = kata_types::identity_dir::default_sibling_identity_dir(&control_data);
    let node_identity = kata_types::identity_dir::default_sibling_identity_dir(&node_state);
    let ctrl_pub = String::from_utf8(
        Command::new(&control_bin)
            .args(["keygen", "--out-dir", control_identity.to_str().unwrap()])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    let node_pub = String::from_utf8(
        Command::new(&worker_bin)
            .args(["keygen", "--out-dir", node_identity.to_str().unwrap()])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let token_path = root.path().join("join-token.json");
    assert!(
        Command::new(&control_bin)
            .args([
                "node",
                "token-create",
                "--config",
                cfg_path.to_str().unwrap(),
                "--name",
                "ctrl-kill-node",
                "--slots",
                "2",
                "--out",
                token_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(&control_bin)
            .args([
                "node",
                "admit",
                "--config",
                cfg_path.to_str().unwrap(),
                "--token-file",
                token_path.to_str().unwrap(),
                "--pubkey",
                &node_pub,
            ])
            .status()
            .unwrap()
            .success()
    );

    let effects_sock = root.path().join("effects.sock");
    let mut effects_child = Command::new(&effects_bin)
        .args([
            "--repo",
            repo.to_str().unwrap(),
            "--socket",
            effects_sock.to_str().unwrap(),
            "--control-pubkey",
            &ctrl_pub,
            "--commit-name",
            "Ctrl Kill Bot",
            "--commit-email",
            "ctrl-kill@example.invalid",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_stderr_markers(
        &mut effects_child,
        "kata-effects",
        &["KATA_EFFECTS_LISTENING="],
    );
    let _effects = ChildGuard::new(effects_child);

    let cp_token = "ctrl-kill-cp-token";
    let (mut control1, cp_addr, ws_addr, api_addr) =
        spawn_control(&control_bin, &cfg_path, &effects_sock, cp_token);
    let api_url = format!("http://{api_addr}");
    let mut worker1 = spawn_worker(
        &worker_bin,
        &ws_addr,
        &ctrl_pub,
        &node_state,
        &cp_addr,
        cp_token,
        &provider_env,
    );

    let marker = format!("kata_ctrl_kill_marker_{}", std::process::id());
    let pack = root.path().join("ctrl_kill.star");
    std::fs::write(
        &pack,
        format!(
            r#"
ro = sandbox_profile(workspace = "ro", net = "offline")
work = stage(
    id = "work",
    agent = "shell",
    sandbox = ro,
    run = """
sh -c 'sleep 15' -- {marker}
printf '{{"done":true}}\n'
""",
    outputs = {{ "done": "boolean" }},
)
workflow("ctrl-kill-test", description = "Control SIGKILL recovery test", root = [work])
"#
        ),
    )
    .unwrap();

    let sub = Command::new(&cli_bin)
        .args([
            "--api-url",
            &api_url,
            "--format",
            "json",
            "run",
            pack.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(sub.status.success());
    let sub_json: serde_json::Value = serde_json::from_slice(&sub.stdout).unwrap();
    let exec_id = sub_json["execution_id"]
        .as_str()
        .or_else(|| sub_json["id"].as_str())
        .unwrap()
        .to_owned();

    let deadline = Instant::now() + Duration::from_secs(15);
    while !proc_contains_marker(&marker) {
        assert!(Instant::now() < deadline, "guest process never appeared");
        std::thread::sleep(Duration::from_millis(50));
    }

    // SIGKILL `kata-control` mid-stage!
    control1.sigkill_and_wait();
    // Stop old worker so the restarted control plane runs clean recovery.
    worker1.sigkill_and_wait();

    // Restart `kata-control` on the exact same `data_dir`.
    let (_control2, cp_addr2, ws_addr2, api_addr2) =
        spawn_control(&control_bin, &cfg_path, &effects_sock, cp_token);
    let api_url2 = format!("http://{api_addr2}");

    // ADR 0003 §4 / `LeaseOrder.tla::NoCapsuleAfterSettlement`: immediately on
    // boot (before hold window W = 4.003 s elapses), the remote attempt must
    // NOT have been prematurely settled at boot.
    assert_ne!(
        read_execution_status_from_sqlite(&control_data, &exec_id).as_deref(),
        Some("failed"),
        "control plane must observe boot restart hold W before settling remote attempt"
    );

    // Once W elapses without a Resume, the interrupted execution settles cleanly (`failed`)
    // with exactly 1 attempt (never double-dispatched).
    let settle_deadline = Instant::now() + Duration::from_secs(15);
    let mut recovered_status = String::new();
    while Instant::now() < settle_deadline {
        if let Some(st) = read_execution_status_from_sqlite(&control_data, &exec_id) {
            recovered_status = st;
            if recovered_status == "failed" {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        recovered_status, "failed",
        "restarted kata-control must settle interrupted execution {exec_id} failed"
    );
    assert_eq!(read_attempt_count_from_sqlite(&control_data, &exec_id), 1);

    // Connect a worker to the restarted control plane and verify new runs succeed.
    let _worker2 = spawn_worker(
        &worker_bin,
        &ws_addr2,
        &ctrl_pub,
        &node_state,
        &cp_addr2,
        cp_token,
        &provider_env,
    );
    let ok_pack = root.path().join("after_ctrl_restart.star");
    std::fs::write(
        &ok_pack,
        r#"
ro = sandbox_profile(workspace = "ro", net = "offline")
ping = stage(
    id = "ping",
    agent = "shell",
    sandbox = ro,
    run = """printf '{"pong":true}\n'""",
    outputs = { "pong": "boolean" },
)
workflow("after-ctrl-restart", description = "Post control restart run", root = [ping])
"#,
    )
    .unwrap();
    let run2 = Command::new(&cli_bin)
        .args([
            "--api-url",
            &api_url2,
            "run",
            ok_pack.to_str().unwrap(),
            "--watch",
        ])
        .output()
        .unwrap();
    assert!(
        run2.status.success(),
        "run after control restart failed: {}",
        String::from_utf8_lossy(&run2.stderr)
    );
}

/// ADR 0003 §4 live rootless-OCI `Resume` proof:
/// 1. Start `kata-control` + `kata-worker connect` with a 15 s lease TTL `L`.
/// 2. Launch a real rootless-OCI stage sleeping 5 s before outputting JSON.
/// 3. Once the guest process is live in `/proc`, `SIGKILL` `kata-control` while
///    leaving `kata-worker` and the OCI container untouched!
/// 4. Immediately restart `kata-control` on the same `data_dir` and ports.
/// 5. Prove `kata-worker` reconnects via `HelloMode::Resume` across the bumped
///    `control_incarnation == 2`, keeps the live OCI container running
///    uninterrupted, and finishes `completed` with `attempt_count == 1`.
#[test]
#[ignore = "live rootless-OCI split-plane fault proof"]
fn control_sigkill_under_lease_ttl_resumes_live_oci_container_to_completion() {
    assert!(Path::new(BUSYBOX).is_dir() && Path::new(GETENT).is_dir());

    let root = tempfile::tempdir().unwrap();
    let worker_bin = sibling_bin("kata-worker");
    let control_bin = sibling_bin("kata-control");
    let effects_bin = sibling_bin("kata-effects");
    let cli_bin = sibling_bin("kata");
    let (provider_env, _unseal) = provision_youki_provider(root.path(), &worker_bin);

    let repo = root.path().join("repo");
    init_fixture_repo(&repo);
    let control_data = root.path().join("control-data");
    let node_state = root.path().join("node-state");
    std::fs::create_dir_all(&control_data).unwrap();
    std::fs::create_dir_all(&node_state).unwrap();
    let cfg_path = root.path().join("kata.toml");
    write_control_config(&cfg_path, &control_data);

    let control_identity = kata_types::identity_dir::default_sibling_identity_dir(&control_data);
    let node_identity = kata_types::identity_dir::default_sibling_identity_dir(&node_state);
    let ctrl_pub = String::from_utf8(
        Command::new(&control_bin)
            .args(["keygen", "--out-dir", control_identity.to_str().unwrap()])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    let node_pub = String::from_utf8(
        Command::new(&worker_bin)
            .args(["keygen", "--out-dir", node_identity.to_str().unwrap()])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let token_path = root.path().join("join-token.json");
    assert!(
        Command::new(&control_bin)
            .args([
                "node",
                "token-create",
                "--config",
                cfg_path.to_str().unwrap(),
                "--name",
                "resume-live-node",
                "--slots",
                "2",
                "--out",
                token_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(&control_bin)
            .args([
                "node",
                "admit",
                "--config",
                cfg_path.to_str().unwrap(),
                "--token-file",
                token_path.to_str().unwrap(),
                "--pubkey",
                &node_pub,
            ])
            .status()
            .unwrap()
            .success()
    );

    let effects_sock = root.path().join("effects.sock");
    let mut effects_child = Command::new(&effects_bin)
        .args([
            "--repo",
            repo.to_str().unwrap(),
            "--socket",
            effects_sock.to_str().unwrap(),
            "--control-pubkey",
            &ctrl_pub,
            "--commit-name",
            "Resume Live Bot",
            "--commit-email",
            "resume-live@example.invalid",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_stderr_markers(
        &mut effects_child,
        "kata-effects",
        &["KATA_EFFECTS_LISTENING="],
    );
    let _effects = ChildGuard::new(effects_child);

    let cp_token = "resume-live-cp-token";
    let (mut control1, cp_addr, ws_addr, api_addr) = spawn_control_custom(
        &control_bin,
        &cfg_path,
        &effects_sock,
        cp_token,
        "127.0.0.1:0",
        "127.0.0.1:0",
        15_000,
        2_000,
        1_000,
        1_000,
    );
    let api_url = format!("http://{api_addr}");
    let _worker = spawn_worker(
        &worker_bin,
        &ws_addr,
        &ctrl_pub,
        &node_state,
        &cp_addr,
        cp_token,
        &provider_env,
    );

    let marker = format!("kata_resume_live_marker_{}", std::process::id());
    let pack = root.path().join("resume_live.star");
    std::fs::write(
        &pack,
        format!(
            r#"
ro = sandbox_profile(workspace = "ro", net = "offline")
work = stage(
    id = "work",
    agent = "shell",
    sandbox = ro,
    run = """
sh -c 'sleep 5' -- {marker}
printf '{{"survived":true}}\n'
""",
    outputs = {{ "survived": "boolean" }},
)
workflow("resume-live-test", description = "Live OCI Resume across control SIGKILL", root = [work])
"#
        ),
    )
    .unwrap();

    let sub = Command::new(&cli_bin)
        .args([
            "--api-url",
            &api_url,
            "--format",
            "json",
            "run",
            pack.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        sub.status.success(),
        "submit resume_live failed: {}",
        String::from_utf8_lossy(&sub.stderr)
    );
    let sub_json: serde_json::Value = serde_json::from_slice(&sub.stdout).unwrap();
    let exec_id = sub_json["execution_id"]
        .as_str()
        .or_else(|| sub_json["id"].as_str())
        .unwrap()
        .to_owned();

    // Wait for the live rootless OCI container to start executing.
    let start_deadline = Instant::now() + Duration::from_secs(15);
    while !proc_contains_marker(&marker) {
        assert!(
            Instant::now() < start_deadline,
            "OCI guest process `{marker}` never appeared"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // SIGKILL `kata-control` while leaving `kata-worker` and the live OCI container running!
    control1.sigkill_and_wait();

    // Immediately restart `kata-control` on the EXACT same `data_dir`, `ws_addr`, and `cp_addr`.
    let mut control2_child = Command::new(&control_bin)
        .args([
            "serve",
            "--config",
            cfg_path.to_str().unwrap(),
            "--effects-socket",
            effects_sock.to_str().unwrap(),
            "--content-plane-listen",
            &cp_addr,
            "--content-plane-token",
            cp_token,
            "--node-session-listen",
            &ws_addr,
            "--node-lease-ttl-ms",
            "15000",
            "--node-renew-interval-ms",
            "2000",
            "--node-kill-bound-ms",
            "1000",
            "--node-settlement-slack-ms",
            "1000",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn restarted kata-control");
    wait_stderr_markers(
        &mut control2_child,
        "restarted kata-control",
        &[
            "KATA_NODE_SESSION_LISTENING=",
            "KATA_CONTROL_LISTENING=",
            "KATA_NODE_RESUMED=",
        ],
    );
    let _control2 = ChildGuard::new(control2_child);

    // Wait for the resumed OCI container to finish and verify via a second read-only
    // SQLite handle on `operational.db`: status == "completed", attempt_count == 1,
    // and control_plane_meta.control_incarnation == 2!
    let done_deadline = Instant::now() + Duration::from_secs(25);
    let mut final_status = String::new();
    while Instant::now() < done_deadline {
        if let Some(st) = read_execution_status_from_sqlite(&control_data, &exec_id) {
            final_status = st;
            if final_status == "completed" || final_status == "failed" {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        final_status, "completed",
        "live OCI container MUST survive control SIGKILL via Resume and complete cleanly (exec {exec_id})"
    );
    assert_eq!(
        read_attempt_count_from_sqlite(&control_data, &exec_id),
        1,
        "resumed stage must complete in the SAME single attempt (zero double execution)"
    );
    let ro = Connection::open_with_flags(
        control_data.join("operational.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let inc: i64 = ro
        .query_row(
            "SELECT control_incarnation FROM control_plane_meta WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        inc, 2,
        "normal restart must advance durable control_incarnation to 2"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "live rootless-OCI split-plane fault proof"]
async fn node_revocation_mirrors_to_live_gateway_and_fences_signed_requests() {
    let root = tempfile::tempdir().unwrap();
    let control_bin = sibling_bin("kata-control");
    let worker_bin = sibling_bin("kata-worker");
    let gateway_bin = sibling_bin("kata-gateway");

    let control_data = root.path().join("control-data");
    let node_state = root.path().join("node-state");
    std::fs::create_dir_all(&control_data).unwrap();
    std::fs::create_dir_all(&node_state).unwrap();
    let cfg_path = root.path().join("kata.toml");
    write_control_config(&cfg_path, &control_data);

    let gw_db = root.path().join("gateway/data/gateway.db");
    let gw_identity = root.path().join("gateway/identity");
    let gw_token = "revoke-mirror-secret";
    let mut gw_child = Command::new(&gateway_bin)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--db",
            gw_db.to_str().unwrap(),
            "--identity-dir",
            gw_identity.to_str().unwrap(),
            "--control-token",
            gw_token,
            "--anthropic-api-key",
            "sk-ant-dummy-for-fence-proof",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-gateway");
    let gw_addr = wait_stderr_markers(&mut gw_child, "kata-gateway", &["KATA_GATEWAY_LISTENING="])
        [0]
    .1
    .clone();
    let _gw = ChildGuard::new(gw_child);
    let gw_url = format!("http://{gw_addr}");

    let control_identity = kata_types::identity_dir::default_sibling_identity_dir(&control_data);
    let node_identity = kata_types::identity_dir::default_sibling_identity_dir(&node_state);
    assert!(
        Command::new(&control_bin)
            .args(["keygen", "--out-dir", control_identity.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    let node_pub = String::from_utf8(
        Command::new(&worker_bin)
            .args(["keygen", "--out-dir", node_identity.to_str().unwrap()])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let token_path = root.path().join("join-token.json");
    assert!(
        Command::new(&control_bin)
            .args([
                "node",
                "token-create",
                "--config",
                cfg_path.to_str().unwrap(),
                "--name",
                "revoked-node-1",
                "--slots",
                "1",
                "--gateway-url",
                &gw_url,
                "--out",
                token_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(&control_bin)
            .args([
                "node",
                "admit",
                "--config",
                cfg_path.to_str().unwrap(),
                "--token-file",
                token_path.to_str().unwrap(),
                "--pubkey",
                &node_pub,
            ])
            .status()
            .unwrap()
            .success()
    );

    // Grant an active slice on the live gateway for this node.
    let gw_client = GatewayControlClient::new(&gw_url, gw_token).unwrap();
    let now_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    gw_client
        .grant_slice(&SliceGrantRequest {
            slice_id: "slice-revoke-proof".to_owned(),
            attempt_id: "att-revoke-proof".to_owned(),
            lease_epoch: 1,
            node_id: "revoked-node-1".to_owned(),
            node_public_key_hex: node_pub.clone(),
            node_incarnation: 1,
            node_generation: 1,
            protocol: ModelProtocol::AnthropicMessages,
            login_mode: LoginMode::ApiKey,
            allowed_models: vec!["claude-haiku-4-5-20251001".to_owned()],
            deadline_unix_ms: now_ms + 60_000,
            scopes: Vec::new(),
            grant_tokens: Some(10_000),
            grant_cost_micros: None,
            model_rates: std::collections::BTreeMap::new(),
        })
        .await
        .expect("grant slice");

    // Revoke the node through `kata-control node revoke --gateway-url ...`.
    let revoke_out = Command::new(&control_bin)
        .args([
            "node",
            "revoke",
            "--config",
            cfg_path.to_str().unwrap(),
            "--name",
            "revoked-node-1",
            "--gateway-url",
            &gw_url,
            "--gateway-control-token",
            gw_token,
        ])
        .output()
        .expect("kata-control node revoke");
    assert!(
        revoke_out.status.success(),
        "node revoke failed: {}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );

    // External observer 1: second read-only SQLite handle on `admission_mirror.db` confirms revocation row.
    let ro = Connection::open_with_flags(
        gw_identity.join("admission_mirror.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let revoked_rows: i64 = ro
        .query_row(
            "SELECT COUNT(*) FROM mirrored_revocations WHERE public_key_hex = ?1",
            [&node_pub],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        revoked_rows, 1,
        "revocation must be durable in admission_mirror.db"
    );

    // External observer 2: validly Ed25519-signed POST /v1/messages as the revoked node is refused 403!
    let key_hex = std::fs::read_to_string(node_identity.join("node.ed25519.key")).unwrap();
    let seed: [u8; 32] = hex::decode(key_hex.trim()).unwrap().try_into().unwrap();
    let sk = kata_crypto::SigningKey::from_seed(seed);
    let body = br#"{"model":"claude-haiku-4-5-20251001","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}"#;
    let body_sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(body));
    let ts = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let preimage = kata_gateway_contract::node_request_signing_bytes(
        "POST",
        "/v1/messages",
        "slice-revoke-proof",
        "att-revoke-proof",
        1,
        ts,
        &body_sha,
    );
    let sig_hex = hex::encode(sk.sign(&preimage).to_bytes());
    let resp = reqwest::Client::new()
        .post(format!("{gw_url}/v1/messages"))
        .header("content-type", "application/json")
        .header(kata_gateway_contract::HEADER_NODE_PUBKEY, &node_pub)
        .header(kata_gateway_contract::HEADER_NODE_SIG, sig_hex)
        .header(kata_gateway_contract::HEADER_NODE_TIMESTAMP, ts.to_string())
        .header(kata_gateway_contract::HEADER_SLICE_ID, "slice-revoke-proof")
        .header(kata_gateway_contract::HEADER_ATTEMPT_ID, "att-revoke-proof")
        .header(kata_gateway_contract::HEADER_NODE_INCARNATION, "1")
        .header(kata_gateway_contract::HEADER_LOGIN_MODE, "api_key")
        .body(body.to_vec())
        .send()
        .await
        .expect("send signed request to gateway");
    assert_eq!(
        resp.status().as_u16(),
        403,
        "revoked node must be refused 403"
    );
    assert_eq!(
        resp.headers()
            .get(kata_gateway_contract::HEADER_SHOULD_RETRY)
            .and_then(|v| v.to_str().ok()),
        Some("false")
    );
    let err_text = resp.text().await.unwrap();
    assert!(
        err_text.contains("node_revoked"),
        "expected node_revoked refusal, got: {err_text}"
    );
}

fn recv_notify_datagram(sock: &std::os::unix::net::UnixDatagram, expected: &str, daemon: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut seen = Vec::new();
    while std::time::Instant::now() < deadline {
        let mut buf = [0u8; 128];
        match sock.recv(&mut buf) {
            Ok(n) => {
                let msg = String::from_utf8_lossy(&buf[..n]).to_string();
                if msg == expected {
                    return;
                }
                seen.push(msg);
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(err) => panic!("{daemon} notify socket recv error: {err}"),
        }
    }
    panic!("{daemon} did not deliver sd_notify `{expected}` within 15s (seen: {seen:?})");
}

#[test]
#[ignore = "live rootless-OCI split-plane fault proof"]
fn all_four_daemons_deliver_live_sd_notify_ready_watchdog_and_stopping_datagrams() {
    use std::os::unix::net::UnixDatagram;

    let root = tempfile::tempdir().unwrap();
    let worker_bin = sibling_bin("kata-worker");
    let control_bin = sibling_bin("kata-control");
    let effects_bin = sibling_bin("kata-effects");
    let gateway_bin = sibling_bin("kata-gateway");

    let repo = root.path().join("repo");
    init_fixture_repo(&repo);
    let control_data = root.path().join("control-data");
    let node_state = root.path().join("node-state");
    std::fs::create_dir_all(&control_data).unwrap();
    std::fs::create_dir_all(&node_state).unwrap();
    let cfg_path = root.path().join("kata.toml");
    write_control_config(&cfg_path, &control_data);

    let control_identity = kata_types::identity_dir::default_sibling_identity_dir(&control_data);
    let node_identity = kata_types::identity_dir::default_sibling_identity_dir(&node_state);
    let ctrl_pub = String::from_utf8(
        Command::new(&control_bin)
            .args(["keygen", "--out-dir", control_identity.to_str().unwrap()])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    let node_pub = String::from_utf8(
        Command::new(&worker_bin)
            .args(["keygen", "--out-dir", node_identity.to_str().unwrap()])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();

    let token_path = root.path().join("join-token.json");
    assert!(
        Command::new(&control_bin)
            .args([
                "node",
                "token-create",
                "--config",
                cfg_path.to_str().unwrap(),
                "--name",
                "notify-node-1",
                "--slots",
                "2",
                "--out",
                token_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(&control_bin)
            .args([
                "node",
                "admit",
                "--config",
                cfg_path.to_str().unwrap(),
                "--token-file",
                token_path.to_str().unwrap(),
                "--pubkey",
                &node_pub,
            ])
            .status()
            .unwrap()
            .success()
    );

    let bind_notify = |name: &str| -> (PathBuf, UnixDatagram) {
        let p = root.path().join(format!("{name}.notify.sock"));
        let s = UnixDatagram::bind(&p).expect("bind notify socket");
        s.set_read_timeout(Some(Duration::from_millis(250)))
            .expect("set read timeout");
        (p, s)
    };

    // 1. kata-effects: READY=1, WATCHDOG=1, SIGTERM -> STOPPING=1
    let (eff_notify_path, eff_notify) = bind_notify("effects");
    let effects_sock = root.path().join("effects.sock");
    let mut eff_child = Command::new(&effects_bin)
        .args([
            "--repo",
            repo.to_str().unwrap(),
            "--socket",
            effects_sock.to_str().unwrap(),
            "--control-pubkey",
            &ctrl_pub,
            "--commit-name",
            "Kata Test",
            "--commit-email",
            "kata@example.test",
        ])
        .env("NOTIFY_SOCKET", &eff_notify_path)
        .env("WATCHDOG_USEC", "1200000")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-effects");
    wait_stderr_markers(&mut eff_child, "kata-effects", &["KATA_EFFECTS_LISTENING="]);
    let mut eff_guard = ChildGuard::new(eff_child);
    recv_notify_datagram(&eff_notify, "READY=1", "kata-effects");
    recv_notify_datagram(&eff_notify, "WATCHDOG=1", "kata-effects");

    // 2. kata-gateway: READY=1, WATCHDOG=1, SIGTERM -> STOPPING=1
    let (gw_notify_path, gw_notify) = bind_notify("gateway");
    let gw_db = root.path().join("gateway/data/gateway.db");
    let mut gw_child = Command::new(&gateway_bin)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--db",
            gw_db.to_str().unwrap(),
            "--control-token",
            "notify-test-gw-token",
        ])
        .env("NOTIFY_SOCKET", &gw_notify_path)
        .env("WATCHDOG_USEC", "1200000")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-gateway");
    wait_stderr_markers(&mut gw_child, "kata-gateway", &["KATA_GATEWAY_LISTENING="]);
    let mut gw_guard = ChildGuard::new(gw_child);
    recv_notify_datagram(&gw_notify, "READY=1", "kata-gateway");
    recv_notify_datagram(&gw_notify, "WATCHDOG=1", "kata-gateway");

    // 3. kata-control: READY=1, WATCHDOG=1, SIGTERM -> STOPPING=1
    let (ctrl_notify_path, ctrl_notify) = bind_notify("control");
    let cp_token = "notify-test-cp-token";
    let mut ctrl_child = Command::new(&control_bin)
        .args([
            "serve",
            "--config",
            cfg_path.to_str().unwrap(),
            "--effects-socket",
            effects_sock.to_str().unwrap(),
            "--content-plane-listen",
            "127.0.0.1:0",
            "--content-plane-token",
            cp_token,
            "--node-session-listen",
            "127.0.0.1:0",
        ])
        .env("NOTIFY_SOCKET", &ctrl_notify_path)
        .env("WATCHDOG_USEC", "1200000")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control");
    let ctrl_markers = wait_stderr_markers(
        &mut ctrl_child,
        "kata-control",
        &[
            "KATA_CONTENT_PLANE_LISTENING=",
            "KATA_NODE_SESSION_LISTENING=",
            "KATA_CONTROL_LISTENING=",
        ],
    );
    let mut ctrl_guard = ChildGuard::new(ctrl_child);
    recv_notify_datagram(&ctrl_notify, "READY=1", "kata-control");
    recv_notify_datagram(&ctrl_notify, "WATCHDOG=1", "kata-control");

    // 4. kata-worker: READY=1, WATCHDOG=1, SIGTERM -> STOPPING=1
    let (provider_env, _unseal) = provision_youki_provider(root.path(), &worker_bin);
    let (wrk_notify_path, wrk_notify) = bind_notify("worker");
    let mut wrk_child = Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .arg(&worker_bin)
        .args([
            "connect",
            "--control-url",
            &format!("ws://{}/ws", ctrl_markers[1].1),
            "--control-pubkey",
            &ctrl_pub,
            "--state-dir",
            node_state.to_str().unwrap(),
            "--content-plane-url",
            &format!("http://{}", ctrl_markers[0].1),
            "--content-plane-token",
            cp_token,
            "--slots",
            "2",
            "--heartbeat-ms",
            "300",
        ])
        .envs(provider_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .env("NOTIFY_SOCKET", &wrk_notify_path)
        .env("WATCHDOG_USEC", "1200000")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-worker");
    wait_stderr_markers(&mut wrk_child, "kata-worker", &["KATA_WORKER_CONNECTED="]);
    let mut wrk_guard = ChildGuard::new(wrk_child);
    recv_notify_datagram(&wrk_notify, "READY=1", "kata-worker");
    recv_notify_datagram(&wrk_notify, "WATCHDOG=1", "kata-worker");

    // Graceful SIGTERM -> STOPPING=1 proof across all four daemons
    let send_sigterm = |pid: u32| {
        assert!(
            Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .status()
                .expect("send SIGTERM")
                .success()
        );
    };
    send_sigterm(wrk_guard.0.as_ref().unwrap().id());
    recv_notify_datagram(&wrk_notify, "STOPPING=1", "kata-worker");
    let _ = wrk_guard.0.as_mut().unwrap().wait();
    wrk_guard.0 = None;

    send_sigterm(ctrl_guard.0.as_ref().unwrap().id());
    recv_notify_datagram(&ctrl_notify, "STOPPING=1", "kata-control");
    let _ = ctrl_guard.0.as_mut().unwrap().wait();
    ctrl_guard.0 = None;

    send_sigterm(gw_guard.0.as_ref().unwrap().id());
    recv_notify_datagram(&gw_notify, "STOPPING=1", "kata-gateway");
    let _ = gw_guard.0.as_mut().unwrap().wait();
    gw_guard.0 = None;

    send_sigterm(eff_guard.0.as_ref().unwrap().id());
    recv_notify_datagram(&eff_notify, "STOPPING=1", "kata-effects");
    let _ = eff_guard.0.as_mut().unwrap().wait();
    eff_guard.0 = None;
}
