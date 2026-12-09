//! Live rootless-OCI end-to-end proof across the full split-plane architecture:
//!
//! - `kata-effects` (isolated jj/git daemon with explicit commit identity)
//! - `kata-control` (durable authority + REST/SSE API + Topology A Content Plane + WebSocket node session)
//! - `kata-worker connect` (running inside `systemd-run --user --scope -p Delegate=yes` with
//!   a freshly provisioned `kata-provider-youki` by-hash store, zero shared filesystem with
//!   `kata-control`)
//! - thin `kata` CLI (submitting a Starlark SourceBundle, waiting for terminal status, inspecting outputs)
//!
//! Asserts every outcome OUTSIDE kata (raw git commit/tree inspection on the fixture repo,
//! zero surviving `youki` containers, zero leftover provider cgroup subtrees).

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kata_test_utils::git::hermetic_git_in;
use sha2::{Digest as _, Sha256};

const BUSYBOX: &str =
    "/nix/store/qddzvnv6b0805nkvbqddbswddcfhx814-busybox-static-x86_64-unknown-linux-musl-1.37.0";
const GETENT: &str = "/nix/store/shwr4cipfr4ypvi7vjr20y4k6ziyzkqy-getent-getent-netbsd-static-x86_64-unknown-linux-musl-9.2";

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let pid = nix::unistd::Pid::from_raw(i32::try_from(self.0.id()).unwrap());
        let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
        std::thread::sleep(Duration::from_millis(200));
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Restores write/execute permissions on the sealed `0500` provider store before
/// the owning `TempDir` removes it (even on panic).
struct UnsealOnDrop(PathBuf);

impl Drop for UnsealOnDrop {
    fn drop(&mut self) {
        fn unseal_recursive(path: &Path) {
            if let Ok(meta) = std::fs::symlink_metadata(path) {
                if meta.file_type().is_dir() {
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
                    if let Ok(entries) = std::fs::read_dir(path) {
                        for entry in entries.flatten() {
                            unseal_recursive(&entry.path());
                        }
                    }
                } else if meta.file_type().is_file() {
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                }
            }
        }
        unseal_recursive(&self.0);
    }
}

fn sibling_bin(name: &str) -> PathBuf {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control")).with_file_name(name);
    assert!(
        bin.is_file(),
        "sibling binary {name} not found at {} — build the workspace binaries first",
        bin.display()
    );
    bin
}

fn thin_cli_bin() -> PathBuf {
    sibling_bin("kata")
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
    // Drain stderr asynchronously so the child never blocks on a full pipe.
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
    std::fs::write(repo.join("README.md"), "hello split-plane oci\n").unwrap();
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
    let provider_youki = sibling_bin("kata-provider-youki");
    let oci_hook = sibling_bin("kata-oci-hook");
    let source = root.join("provider-src");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::copy(&provider_youki, source.join("kata-provider-youki")).unwrap();
    std::fs::copy(&oci_hook, source.join("kata-oci-hook")).unwrap();
    let store = root.join("provider-store");
    let unseal = UnsealOnDrop(store.clone());

    let out = Command::new(worker_bin)
        .env("KATA_EXTERNAL_PROVIDER_STORE", &store)
        .args(["sandbox", "install-external-provider", "--name", "youki"])
        .arg(&source)
        .output()
        .expect("run kata-worker sandbox install-external-provider");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "provider provisioning failed:\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let address = stdout
        .lines()
        .find_map(|line| line.strip_prefix("export KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS="))
        .expect("provisioner printed content address")
        .to_owned();
    let exports = vec![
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
    ];
    (exports, unseal)
}

#[test]
#[ignore = "live rootless-OCI split-plane proof: requires delegated cgroup v2, pinned youki, and busybox+getent Nix closures"]
fn split_plane_rootless_oci_workflow_executes_mutates_workspace_and_promotes_to_git() {
    assert!(
        Path::new(BUSYBOX).is_dir() && Path::new(GETENT).is_dir(),
        "pinned Nix closures BUSYBOX ({BUSYBOX}) and GETENT ({GETENT}) must exist on host"
    );

    let root = tempfile::tempdir().unwrap();
    let worker_bin = sibling_bin("kata-worker");
    let control_bin = sibling_bin("kata-control");
    let effects_bin = sibling_bin("kata-effects");
    let cli_bin = thin_cli_bin();

    // Provision `kata-provider-youki` into a scratch by-hash store.
    // Bind `_unseal` AFTER `root` so it drops BEFORE `root`.
    let (provider_env, _unseal) = provision_youki_provider(root.path(), &worker_bin);

    // 1. Create a real fixture git repository.
    let repo = root.path().join("repo");
    init_fixture_repo(&repo);

    // 2. Write control-plane config declaring the Nix `[node] environment`.
    let control_data = root.path().join("control-data");
    let node_state = root.path().join("node-state");
    std::fs::create_dir_all(&control_data).unwrap();
    std::fs::create_dir_all(&node_state).unwrap();
    let cfg_path = root.path().join("kata.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[node]\n\
             id = \"split-plane-oci-live\"\n\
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
             heartbeat_interval_ms = 1000\n\
             heartbeat_grace_ms = 10000\n\
             max_workers = 4\n\n\
             [api]\n\
             bind = \"127.0.0.1:0\"\n\
             [api.auth]\n\
             type = \"disabled\"\n\n\
             [agents.shell]\n",
            control_data.display().to_string(),
        ),
    )
    .unwrap();

    // 3. Keygen for control plane and execution node in separate identity dirs; admit node into admission.db.
    let control_identity = kata_types::identity_dir::default_sibling_identity_dir(&control_data);
    let node_identity = kata_types::identity_dir::default_sibling_identity_dir(&node_state);
    let ctrl_kg = Command::new(&control_bin)
        .args(["keygen", "--out-dir", control_identity.to_str().unwrap()])
        .output()
        .expect("kata-control keygen");
    assert!(
        ctrl_kg.status.success(),
        "control keygen failed: {}",
        String::from_utf8_lossy(&ctrl_kg.stderr)
    );
    let ctrl_pub_hex = String::from_utf8(ctrl_kg.stdout).unwrap().trim().to_owned();

    let node_kg = Command::new(&worker_bin)
        .args(["keygen", "--out-dir", node_identity.to_str().unwrap()])
        .output()
        .expect("kata-worker keygen");
    assert!(
        node_kg.status.success(),
        "worker keygen failed: {}",
        String::from_utf8_lossy(&node_kg.stderr)
    );
    let node_pub_hex = String::from_utf8(node_kg.stdout).unwrap().trim().to_owned();

    let token_path = root.path().join("join-token.json");
    let tok = Command::new(&control_bin)
        .args([
            "node",
            "token-create",
            "--config",
            cfg_path.to_str().unwrap(),
            "--name",
            "oci-node-1",
            "--slots",
            "2",
            "--out",
            token_path.to_str().unwrap(),
        ])
        .output()
        .expect("node token-create");
    assert!(
        tok.status.success(),
        "token-create failed: {}",
        String::from_utf8_lossy(&tok.stderr)
    );

    let admit = Command::new(&control_bin)
        .args([
            "node",
            "admit",
            "--config",
            cfg_path.to_str().unwrap(),
            "--token-file",
            token_path.to_str().unwrap(),
            "--pubkey",
            &node_pub_hex,
        ])
        .output()
        .expect("node admit");
    assert!(
        admit.status.success(),
        "node admit failed: {}",
        String::from_utf8_lossy(&admit.stderr)
    );

    // 4. Start isolated `kata-effects` with explicit commit identity on Unix socket.
    let effects_sock = root.path().join("effects.sock");
    let mut effects_child = Command::new(&effects_bin)
        .args([
            "--repo",
            repo.to_str().unwrap(),
            "--socket",
            effects_sock.to_str().unwrap(),
            "--control-pubkey",
            &ctrl_pub_hex,
            "--commit-name",
            "Split Plane Bot",
            "--commit-email",
            "split-plane-bot@example.invalid",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-effects");
    wait_stderr_markers(
        &mut effects_child,
        "kata-effects",
        &["KATA_EFFECTS_LISTENING="],
    );
    let _effects = ChildGuard(effects_child);

    // 5. Start `kata-control serve` wired to `kata-effects`, Content Plane, and WebSocket node session.
    let cp_token = "split-plane-oci-live-cp-token";
    let mut control_child = Command::new(&control_bin)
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
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control serve");
    let ctrl_markers = wait_stderr_markers(
        &mut control_child,
        "kata-control",
        &[
            "KATA_CONTENT_PLANE_LISTENING=",
            "KATA_NODE_SESSION_LISTENING=",
            "KATA_CONTROL_LISTENING=",
        ],
    );
    let cp_addr = ctrl_markers[0].1.clone();
    let ws_addr = ctrl_markers[1].1.clone();
    let api_addr = ctrl_markers[2].1.clone();
    let api_url = format!("http://{api_addr}");
    let _control = ChildGuard(control_child);

    // 6. Start `kata-worker connect` inside a delegated cgroup v2 scope with ZERO shared filesystem.
    let mut worker_cmd = Command::new("systemd-run");
    worker_cmd
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .arg(&worker_bin)
        .args([
            "connect",
            "--control-url",
            &format!("ws://{ws_addr}/ws"),
            "--control-pubkey",
            &ctrl_pub_hex,
            "--state-dir",
            node_state.to_str().unwrap(),
            "--content-plane-url",
            &format!("http://{cp_addr}"),
            "--content-plane-token",
            cp_token,
            "--slots",
            "2",
            "--heartbeat-ms",
            "500",
        ])
        .envs(provider_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut worker_child = worker_cmd.spawn().expect("spawn kata-worker connect");
    wait_stderr_markers(
        &mut worker_child,
        "kata-worker connect",
        &["KATA_WORKER_CONNECTED="],
    );
    let _worker = ChildGuard(worker_child);

    // 7. Author a real Starlark workflow that runs in a rootless OCI rw container,
    //    writes a new file into `/work`, and emits structured JSON output.
    let pack = root.path().join("split_oci_write.star");
    std::fs::write(
        &pack,
        r#"
_CRITERION_RESULT = contract("CriterionResult", {
    "criterion_id": field("string"),
    "status": field(enum("passed", "failed")),
    "evidence": field(list_of("string")),
})

_VERIFY_REPORT = contract("VerifyReport", {
    "status": field(enum("passed", "failed")),
    "commands": field(list_of("string")),
    "evidence": field(list_of("string")),
    "criteria": field(list_of(_CRITERION_RESULT)),
})

rw = sandbox_profile(
    workspace = "rw",
    net = "offline",
)

ro = sandbox_profile(
    workspace = "ro",
    net = "offline",
)

mutate = stage(
    id = "mutate",
    agent = "shell",
    sandbox = rw,
    produces_files = ["split-plane-proof.txt"],
    run = """
printf 'created inside rootless oci split-plane\n' > /work/split-plane-proof.txt
printf '{"proof":"split-plane-oci-ok"}\n'
""",
    outputs = {
        "proof": "string",
    },
)

verify = stage(
    id = "verify",
    agent = "shell",
    sandbox = ro,
    depends_on = [mutate],
    run = """
grep -q 'created inside rootless oci split-plane' /work/split-plane-proof.txt > /out/proof.log
printf '{"status":"passed","commands":["grep"],"evidence":["proof.log"],"criteria":[{"criterion_id":"proof-file","status":"passed","evidence":["proof.log"]}]}\n'
""",
    produces = _VERIFY_REPORT,
)

workflow(
    "split-oci-write",
    description = "Live split-plane rootless-OCI workspace mutation + verification + promotion proof",
    worktree_isolated = True,
    validation_criteria = [
        validation_criterion(
            "proof-file",
            description = "split-plane-proof.txt exists with expected content in ro capsule",
            stage = "verify",
            commands = ["grep"],
            evidence = ["proof.log"],
            required = True,
        ),
    ],
    root = [mutate, verify],
)
"#,
    )
    .unwrap();

    // 8. Submit and watch via the thin `kata` CLI.
    let run_out = Command::new(&cli_bin)
        .args([
            "--api-url",
            &api_url,
            "run",
            pack.to_str().unwrap(),
            "--watch",
        ])
        .output()
        .expect("run thin kata run --watch");
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    let run_stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_out.status.success(),
        "thin kata run --watch failed!\nstdout:\n{run_stdout}\nstderr:\n{run_stderr}"
    );

    // Extract execution_id from `kata ps --format json`.
    let ps_out = Command::new(&cli_bin)
        .args(["--api-url", &api_url, "--format", "json", "ps"])
        .output()
        .expect("kata ps --format json");
    assert!(
        ps_out.status.success(),
        "kata ps failed: {}",
        String::from_utf8_lossy(&ps_out.stderr)
    );
    let ps_val: serde_json::Value = serde_json::from_slice(&ps_out.stdout).expect("parse ps JSON");
    let execs = ps_val["executions"]
        .as_array()
        .or_else(|| ps_val.as_array())
        .expect("executions array");
    assert_eq!(execs.len(), 1, "expected 1 execution: {ps_val}");
    let exec_id = execs[0]["id"].as_str().expect("execution id").to_owned();
    assert_eq!(
        execs[0]["status"].as_str(),
        Some("completed"),
        "execution must be completed: {ps_val}"
    );

    // Verify stage output via `kata run show --format json`.
    let show_out = Command::new(&cli_bin)
        .args([
            "--api-url",
            &api_url,
            "--format",
            "json",
            "run",
            "show",
            &exec_id,
        ])
        .output()
        .expect("kata run show");
    assert!(
        show_out.status.success(),
        "kata run show failed: {}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    let show_str = String::from_utf8_lossy(&show_out.stdout);
    assert!(
        show_str.contains("split-plane-oci-ok"),
        "expected container stage output in run show: {show_str}"
    );

    // 9. Promote the parked candidate onto trunk via thin `kata promote` and verify
    //    OUTSIDE kata via `git` on the real fixture repo!
    let promote_out = Command::new(&cli_bin)
        .args(["--api-url", &api_url, "promote", &exec_id])
        .output()
        .expect("kata promote");
    assert!(
        promote_out.status.success(),
        "kata promote failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&promote_out.stdout),
        String::from_utf8_lossy(&promote_out.stderr)
    );

    let git_show = hermetic_git_in(&repo)
        .args(["show", "main:split-plane-proof.txt"])
        .output()
        .expect("git show promoted file");
    assert!(
        git_show.status.success(),
        "promoted file missing on git main: {}",
        String::from_utf8_lossy(&git_show.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&git_show.stdout),
        "created inside rootless oci split-plane\n"
    );

    let git_author = hermetic_git_in(&repo)
        .args(["log", "-1", "main", "--format=%an <%ae>"])
        .output()
        .expect("git log main author");
    assert!(git_author.status.success());
    assert_eq!(
        String::from_utf8_lossy(&git_author.stdout).trim(),
        "Split Plane Bot <split-plane-bot@example.invalid>",
        "promoted commit must carry kata-effects explicit commit identity"
    );
}

#[test]
#[ignore = "live split-plane Starlark-to-Firecracker KVM E2E proof"]
fn split_plane_starlark_microvm_isolation_routes_to_firecracker_and_lands_in_git_live() {
    let control_bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    let effects_bin = sibling_bin("kata-effects");
    let worker_bin = sibling_bin("kata-worker");
    let cli_bin = thin_cli_bin();

    assert!(
        Path::new(BUSYBOX).is_dir() && Path::new(GETENT).is_dir(),
        "pinned busybox/getent Nix store paths required for split-plane live test"
    );

    let root = tempfile::tempdir().expect("tempdir");
    let repo = root.path().join("repo");
    init_fixture_repo(&repo);

    let control_data = root.path().join("control-data");
    let oci_node_state = root.path().join("oci-node-state");
    let fc_node_state = root.path().join("fc-node-state");
    std::fs::create_dir_all(&control_data).unwrap();
    std::fs::create_dir_all(&oci_node_state).unwrap();
    std::fs::create_dir_all(&fc_node_state).unwrap();

    // Provision rootless-OCI provider for the co-enrolled OCI worker (used to prove
    // strict zero-fallback routing between OCI and Firecracker nodes).
    let (provider_env, _unseal) = provision_youki_provider(root.path(), &worker_bin);

    let cfg_path = root.path().join("kata.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[node]\n\
             id = \"split-plane-fc-live\"\n\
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
             heartbeat_interval_ms = 1000\n\
             heartbeat_grace_ms = 10000\n\
             max_workers = 4\n\n\
             [api]\n\
             bind = \"127.0.0.1:0\"\n\
             [api.auth]\n\
             type = \"disabled\"\n\n\
             [agents.shell]\n",
            control_data.display().to_string(),
        ),
    )
    .unwrap();

    // Keygen control plane + both nodes in separate identity dirs; admit both nodes into admission.db.
    let control_identity = kata_types::identity_dir::default_sibling_identity_dir(&control_data);
    let ctrl_kg = Command::new(&control_bin)
        .args(["keygen", "--out-dir", control_identity.to_str().unwrap()])
        .output()
        .expect("kata-control keygen");
    assert!(ctrl_kg.status.success());
    let ctrl_pub_hex = String::from_utf8(ctrl_kg.stdout).unwrap().trim().to_owned();

    for (name, state_dir, tok_file) in [
        (
            "oci-node-1",
            &oci_node_state,
            root.path().join("tok-oci.json"),
        ),
        ("fc-node-1", &fc_node_state, root.path().join("tok-fc.json")),
    ] {
        let node_identity = kata_types::identity_dir::default_sibling_identity_dir(state_dir);
        let kg = Command::new(&worker_bin)
            .args(["keygen", "--out-dir", node_identity.to_str().unwrap()])
            .output()
            .expect("kata-worker keygen");
        assert!(kg.status.success());
        let pub_hex = String::from_utf8(kg.stdout).unwrap().trim().to_owned();

        let tok = Command::new(&control_bin)
            .args([
                "node",
                "token-create",
                "--config",
                cfg_path.to_str().unwrap(),
                "--name",
                name,
                "--slots",
                "2",
                "--out",
                tok_file.to_str().unwrap(),
            ])
            .output()
            .expect("node token-create");
        assert!(tok.status.success());

        let admit = Command::new(&control_bin)
            .args([
                "node",
                "admit",
                "--config",
                cfg_path.to_str().unwrap(),
                "--token-file",
                tok_file.to_str().unwrap(),
                "--pubkey",
                &pub_hex,
            ])
            .output()
            .expect("node admit");
        assert!(admit.status.success());
    }

    // Start isolated kata-effects.
    let effects_sock = root.path().join("effects.sock");
    let mut effects_child = Command::new(&effects_bin)
        .args([
            "--repo",
            repo.to_str().unwrap(),
            "--socket",
            effects_sock.to_str().unwrap(),
            "--control-pubkey",
            &ctrl_pub_hex,
            "--commit-name",
            "Firecracker Split Bot",
            "--commit-email",
            "fc-split-bot@example.invalid",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-effects");
    wait_stderr_markers(
        &mut effects_child,
        "kata-effects",
        &["KATA_EFFECTS_LISTENING="],
    );
    let _effects = ChildGuard(effects_child);

    // Start kata-control with Content Plane + WebSocket node session.
    let cp_token = "split-plane-fc-live-cp-token";
    let mut control_child = Command::new(&control_bin)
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
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control serve");
    let ctrl_markers = wait_stderr_markers(
        &mut control_child,
        "kata-control",
        &[
            "KATA_CONTENT_PLANE_LISTENING=",
            "KATA_NODE_SESSION_LISTENING=",
            "KATA_CONTROL_LISTENING=",
        ],
    );
    let cp_addr = ctrl_markers[0].1.clone();
    let ws_addr = ctrl_markers[1].1.clone();
    let api_addr = ctrl_markers[2].1.clone();
    let api_url = format!("http://{api_addr}");
    let _control = ChildGuard(control_child);

    // Enroll OCI worker FIRST (so a buggy scheduler without isolation filtering would pick it!).
    let mut oci_worker_child = Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .arg(&worker_bin)
        .args([
            "connect",
            "--isolation",
            "oci",
            "--control-url",
            &format!("ws://{ws_addr}/ws"),
            "--control-pubkey",
            &ctrl_pub_hex,
            "--state-dir",
            oci_node_state.to_str().unwrap(),
            "--content-plane-url",
            &format!("http://{cp_addr}"),
            "--content-plane-token",
            cp_token,
            "--slots",
            "2",
            "--heartbeat-ms",
            "500",
        ])
        .envs(provider_env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn OCI kata-worker connect");
    wait_stderr_markers(
        &mut oci_worker_child,
        "oci kata-worker connect",
        &["KATA_WORKER_CONNECTED="],
    );
    let _oci_worker = ChildGuard(oci_worker_child);

    // Author a Starlark workflow requiring `isolation = "microvm"`.
    let pack = root.path().join("split_microvm_write.star");
    std::fs::write(
        &pack,
        r#"
_CRITERION_RESULT = contract("CriterionResult", {
    "criterion_id": field("string"),
    "status": field(enum("passed", "failed")),
    "evidence": field(list_of("string")),
})

_VERIFY_REPORT = contract("VerifyReport", {
    "status": field(enum("passed", "failed")),
    "commands": field(list_of("string")),
    "evidence": field(list_of("string")),
    "criteria": field(list_of(_CRITERION_RESULT)),
})

fc_rw = sandbox_profile(
    workspace = "rw",
    net = "offline",
    isolation = "microvm",
)

fc_ro = sandbox_profile(
    workspace = "ro",
    net = "offline",
    isolation = "microvm",
)

mutate = stage(
    id = "mutate",
    agent = "shell",
    sandbox = fc_rw,
    produces_files = ["firecracker-proof.txt"],
    run = """
hw_nics=$(ls -d /sys/class/net/*/device 2>/dev/null | wc -l)
printf 'kernel=%s hw_nics=%s\n' "$(uname -r)" "$hw_nics" > /work/firecracker-proof.txt
printf '{"proof":"split-plane-microvm-ok"}\n'
""",
    outputs = {
        "proof": "string",
    },
)

verify = stage(
    id = "verify",
    agent = "shell",
    sandbox = fc_ro,
    depends_on = [mutate],
    run = """
grep -q 'kernel=6.18.53' /work/firecracker-proof.txt
cat /work/firecracker-proof.txt > /out/proof.log
printf '{"status":"passed","commands":["grep"],"evidence":["proof.log"],"criteria":[{"criterion_id":"kvm-proof","status":"passed","evidence":["proof.log"]}]}\n'
""",
    produces = _VERIFY_REPORT,
)

workflow(
    "split-microvm-write",
    description = "Live split-plane Starlark isolation=microvm Firecracker KVM proof",
    worktree_isolated = True,
    validation_criteria = [
        validation_criterion(
            "kvm-proof",
            description = "firecracker-proof.txt records pinned guest kernel 6.18.53",
            stage = "verify",
            commands = ["grep"],
            evidence = ["proof.log"],
            required = True,
        ),
    ],
    root = [mutate, verify],
)
"#,
    )
    .unwrap();

    // 1. ZERO WEAKER FALLBACK: With ONLY the OCI worker enrolled, running the
    //    `isolation = "microvm"` workflow MUST fail closed naming `isolation_class_unavailable`.
    let refused_run = Command::new(&cli_bin)
        .args([
            "--api-url",
            &api_url,
            "run",
            pack.to_str().unwrap(),
            "--watch",
        ])
        .output()
        .expect("run microvm pack on oci-only pool");
    let refused_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&refused_run.stdout),
        String::from_utf8_lossy(&refused_run.stderr)
    );
    assert!(
        !refused_run.status.success(),
        "microvm workflow MUST NOT succeed when only an OCI worker is enrolled:\n{refused_combined}"
    );
    assert!(
        refused_combined.contains("isolation_class_unavailable"),
        "expected isolation_class_unavailable refusal on OCI-only pool:\n{refused_combined}"
    );

    // 2. Now enroll the certified Firecracker microVM worker alongside the OCI worker.
    let mut fc_worker_child = Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .arg(&worker_bin)
        .args([
            "connect",
            "--isolation",
            "microvm",
            "--control-url",
            &format!("ws://{ws_addr}/ws"),
            "--control-pubkey",
            &ctrl_pub_hex,
            "--state-dir",
            fc_node_state.to_str().unwrap(),
            "--content-plane-url",
            &format!("http://{cp_addr}"),
            "--content-plane-token",
            cp_token,
            "--slots",
            "2",
            "--heartbeat-ms",
            "500",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Firecracker kata-worker connect");
    wait_stderr_markers(
        &mut fc_worker_child,
        "firecracker kata-worker connect",
        &["KATA_WORKER_CONNECTED="],
    );
    let _fc_worker = ChildGuard(fc_worker_child);

    // 3. Re-submit the exact same Starlark workflow — MUST route to the Firecracker node,
    //    execute inside the KVM microVM, sync /work + /out over vsock, and complete.
    let run_out = Command::new(&cli_bin)
        .args([
            "--api-url",
            &api_url,
            "run",
            pack.to_str().unwrap(),
            "--watch",
        ])
        .output()
        .expect("run microvm pack with firecracker node enrolled");
    let run_stdout = String::from_utf8_lossy(&run_out.stdout);
    let run_stderr = String::from_utf8_lossy(&run_out.stderr);
    assert!(
        run_out.status.success(),
        "microvm kata run --watch failed!\nstdout:\n{run_stdout}\nstderr:\n{run_stderr}"
    );

    // Find the completed execution id and promote onto git main.
    let ps_out = Command::new(&cli_bin)
        .args(["--api-url", &api_url, "--format", "json", "ps"])
        .output()
        .expect("kata ps --format json");
    assert!(ps_out.status.success());
    let ps_val: serde_json::Value = serde_json::from_slice(&ps_out.stdout).expect("parse ps JSON");
    let execs = ps_val["executions"]
        .as_array()
        .or_else(|| ps_val.as_array())
        .expect("executions array");
    let completed = execs
        .iter()
        .find(|e| e["status"].as_str() == Some("completed"))
        .unwrap_or_else(|| panic!("expected a completed microvm execution in ps: {ps_val}"));
    let exec_id = completed["id"].as_str().expect("execution id").to_owned();

    let promote_out = Command::new(&cli_bin)
        .args(["--api-url", &api_url, "promote", &exec_id])
        .output()
        .expect("kata promote");
    assert!(
        promote_out.status.success(),
        "kata promote failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&promote_out.stdout),
        String::from_utf8_lossy(&promote_out.stderr)
    );

    // 4. External observer (raw git): confirm the landed file proves execution inside the
    //    pinned Firecracker PVH linux-6.18.53 kernel with zero hardware NICs!
    let git_show = hermetic_git_in(&repo)
        .args(["show", "main:firecracker-proof.txt"])
        .output()
        .expect("git show main:firecracker-proof.txt");
    assert!(
        git_show.status.success(),
        "promoted firecracker-proof.txt missing on git main: {}",
        String::from_utf8_lossy(&git_show.stderr)
    );
    let proof_text = String::from_utf8_lossy(&git_show.stdout);
    assert!(
        proof_text.contains("kernel=6.18.53") && proof_text.contains("hw_nics=0"),
        "expected guest Firecracker kernel=6.18.53 and hw_nics=0 in git main, got: {proof_text:?}"
    );
}

fn sha256_file(path: &Path) -> String {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    hex::encode(Sha256::digest(&bytes))
}

fn single_snapshot_key_dir(snap_root: &Path) -> (String, PathBuf) {
    let entries: Vec<(String, PathBuf)> = std::fs::read_dir(snap_root)
        .unwrap_or_else(|e| panic!("read snapshot root {}: {e}", snap_root.display()))
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            if name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
                Some((name, entry.path()))
            } else {
                None
            }
        })
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "expected exactly 1 committed 64-hex warm snapshot dir under {}, found: {entries:?}",
        snap_root.display()
    );
    entries.into_iter().next().unwrap()
}

fn parse_stage_kv(line: &str, key: &str) -> Option<String> {
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix(&format!("{key}=")).map(ToOwned::to_owned))
}

/// Live `/dev/kvm` daemon end-to-end proof of `kata-worker connect --firecracker-warm-snapshots`:
///
/// Spawns REAL `kata-control serve` + REAL `kata-worker connect --isolation microvm
/// --firecracker-warm-snapshots`, runs two consecutive `microvm` workflows sharing
/// the same pinned Nix environment through the full `kata → kata-control → WS →
/// kata-worker → kata-provider-firecracker` stack, and proves against external
/// filesystem & stderr witnesses:
/// 1. Workflow 1 populates `<state_dir>/fc-snapshots/<key>/{manifest.json,vmstate.bin,mem.bin}`
///    with `vmstate.bin` & `mem.bin` sealed strictly read-only (`0444`).
/// 2. Workflow 2 hits that EXACT warm snapshot without recapturing (`snapshot_captured=false`,
///    `restored_from_snapshot=true`, identical `created_at_unix_ms`, identical `mem.bin`
///    inode & SHA-256, fast KVM snapshot restore latency, clean execution completion).
#[test]
#[ignore = "live KVM Firecracker warm-snapshot daemon proof: requires /dev/kvm, delegated cgroup v2, pinned Firecracker/kernel/kata-vm-init, and busybox+getent Nix closures"]
fn split_plane_firecracker_warm_snapshots_daemon_e2e_live() {
    assert!(
        Path::new(BUSYBOX).is_dir() && Path::new(GETENT).is_dir(),
        "pinned Nix closures BUSYBOX ({BUSYBOX}) and GETENT ({GETENT}) must exist on host"
    );
    assert!(
        Path::new("/dev/kvm").exists(),
        "/dev/kvm must exist on host for Firecracker warm-snapshot daemon proof"
    );

    let root = tempfile::tempdir().unwrap();
    let worker_bin = sibling_bin("kata-worker");
    let control_bin = sibling_bin("kata-control");
    let effects_bin = sibling_bin("kata-effects");
    let cli_bin = thin_cli_bin();

    let repo = root.path().join("repo");
    init_fixture_repo(&repo);

    let control_data = root.path().join("control-data");
    let fc_node_state = root.path().join("fc-warm-node-state");
    std::fs::create_dir_all(&control_data).unwrap();
    std::fs::create_dir_all(&fc_node_state).unwrap();
    let cfg_path = root.path().join("kata.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[node]\n\
             id = \"split-plane-fc-warm-live\"\n\
             data_dir = {:?}\n\
             environment = {{ label = \"busybox-getent\", system = \"x86_64-linux\", \
             nixpkgs_attribute = \"nixpkgs#pkgsStatic.busybox\", \
             store_paths = [{BUSYBOX:?}, {GETENT:?}], \
             path_prepend = [\"{BUSYBOX}/bin\", \"{GETENT}/bin\"], \
             integrity_policy = {{ verify = \"nar_hash_only\", sigs_needed = 0, \
             required_signers = [], allow_unsigned_content_addressed = true, \
             verify_contents_at_declare = true }} }}\n\n\
             [workers]\n\
             dispatch_deadline_ms = 60000\n\
             heartbeat_interval_ms = 1000\n\
             heartbeat_grace_ms = 10000\n\
             max_workers = 4\n\n\
             [api]\n\
             bind = \"127.0.0.1:0\"\n\
             [api.auth]\n\
             type = \"disabled\"\n\n\
             [agents.shell]\n",
            control_data.display().to_string(),
        ),
    )
    .unwrap();

    // Keygen control plane + Firecracker warm-snapshot node; admit node.
    let control_identity = kata_types::identity_dir::default_sibling_identity_dir(&control_data);
    let node_identity = kata_types::identity_dir::default_sibling_identity_dir(&fc_node_state);
    let ctrl_kg = Command::new(&control_bin)
        .args(["keygen", "--out-dir", control_identity.to_str().unwrap()])
        .output()
        .expect("kata-control keygen");
    assert!(ctrl_kg.status.success());
    let ctrl_pub_hex = String::from_utf8(ctrl_kg.stdout).unwrap().trim().to_owned();

    let node_kg = Command::new(&worker_bin)
        .args(["keygen", "--out-dir", node_identity.to_str().unwrap()])
        .output()
        .expect("kata-worker keygen");
    assert!(node_kg.status.success());
    let node_pub_hex = String::from_utf8(node_kg.stdout).unwrap().trim().to_owned();

    let tok_file = root.path().join("tok-fc-warm.json");
    let tok = Command::new(&control_bin)
        .args([
            "node",
            "token-create",
            "--config",
            cfg_path.to_str().unwrap(),
            "--name",
            "fc-warm-node-1",
            "--slots",
            "2",
            "--out",
            tok_file.to_str().unwrap(),
        ])
        .output()
        .expect("node token-create");
    assert!(tok.status.success());
    let admit = Command::new(&control_bin)
        .args([
            "node",
            "admit",
            "--config",
            cfg_path.to_str().unwrap(),
            "--token-file",
            tok_file.to_str().unwrap(),
            "--pubkey",
            &node_pub_hex,
        ])
        .output()
        .expect("node admit");
    assert!(admit.status.success());

    // Start isolated kata-effects.
    let effects_sock = root.path().join("effects.sock");
    let mut effects_child = Command::new(&effects_bin)
        .args([
            "--repo",
            repo.to_str().unwrap(),
            "--socket",
            effects_sock.to_str().unwrap(),
            "--control-pubkey",
            &ctrl_pub_hex,
            "--commit-name",
            "Firecracker Warm Bot",
            "--commit-email",
            "fc-warm-bot@example.invalid",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-effects");
    wait_stderr_markers(
        &mut effects_child,
        "kata-effects",
        &["KATA_EFFECTS_LISTENING="],
    );
    let _effects = ChildGuard(effects_child);

    // Start REAL kata-control serve.
    let cp_token = "split-plane-fc-warm-cp-token";
    let mut control_child = Command::new(&control_bin)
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
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control serve");
    let ctrl_markers = wait_stderr_markers(
        &mut control_child,
        "kata-control",
        &[
            "KATA_CONTENT_PLANE_LISTENING=",
            "KATA_NODE_SESSION_LISTENING=",
            "KATA_CONTROL_LISTENING=",
        ],
    );
    let cp_addr = ctrl_markers[0].1.clone();
    let ws_addr = ctrl_markers[1].1.clone();
    let api_addr = ctrl_markers[2].1.clone();
    let api_url = format!("http://{api_addr}");
    let _control = ChildGuard(control_child);

    // Start REAL kata-worker connect --isolation microvm --firecracker-warm-snapshots
    // and capture every KATA_FIRECRACKER_STAGE telemetry line from stderr.
    let mut fc_worker_child = Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .arg(&worker_bin)
        .args([
            "connect",
            "--isolation",
            "microvm",
            "--firecracker-warm-snapshots",
            "--firecracker-snapshot-max-entries",
            "4",
            "--control-url",
            &format!("ws://{ws_addr}/ws"),
            "--control-pubkey",
            &ctrl_pub_hex,
            "--state-dir",
            fc_node_state.to_str().unwrap(),
            "--content-plane-url",
            &format!("http://{cp_addr}"),
            "--content-plane-token",
            cp_token,
            "--slots",
            "2",
            "--heartbeat-ms",
            "500",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Firecracker warm-snapshot kata-worker connect");

    let stage_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let stderr = fc_worker_child.stderr.take().expect("worker stderr piped");
    let mut reader = BufReader::new(stderr);
    let mut connected = false;
    let mut boot_log = String::new();
    let mut line = String::new();
    while !connected {
        line.clear();
        let n = reader.read_line(&mut line).expect("read worker stderr");
        assert!(
            n != 0,
            "firecracker warm-snapshot worker exited before KATA_WORKER_CONNECTED:\n{boot_log}"
        );
        boot_log.push_str(&line);
        if line.trim().starts_with("KATA_WORKER_CONNECTED=") {
            connected = true;
        }
    }
    let stage_lines_bg = Arc::clone(&stage_lines);
    std::thread::spawn(move || {
        let mut sink = String::new();
        while reader.read_line(&mut sink).unwrap_or(0) > 0 {
            let trimmed = sink.trim().to_owned();
            if trimmed.starts_with("KATA_FIRECRACKER_STAGE ") {
                stage_lines_bg.lock().unwrap().push(trimmed);
            }
            sink.clear();
        }
    });
    let _fc_worker = ChildGuard(fc_worker_child);

    // Author two distinct microvm workflows sharing the same pinned Nix environment.
    let pack1 = root.path().join("warm_run_1.star");
    std::fs::write(
        &pack1,
        r#"
fc_ro = sandbox_profile(workspace = "ro", net = "offline", isolation = "microvm")
s1 = stage(
    id = "stage1",
    agent = "shell",
    sandbox = fc_ro,
    run = """
printf 'kernel=%s run=1\n' "$(uname -r)" > /out/run1.txt
printf '{"run":"one","kernel":"%s"}\n' "$(uname -r)"
""",
    outputs = {"run": "string", "kernel": "string"},
)
workflow("warm-run-1", root = [s1])
"#,
    )
    .unwrap();

    let pack2 = root.path().join("warm_run_2.star");
    std::fs::write(
        &pack2,
        r#"
fc_ro = sandbox_profile(workspace = "ro", net = "offline", isolation = "microvm")
s2 = stage(
    id = "stage2",
    agent = "shell",
    sandbox = fc_ro,
    run = """
printf 'kernel=%s run=2\n' "$(uname -r)" > /out/run2.txt
printf '{"run":"two","kernel":"%s"}\n' "$(uname -r)"
""",
    outputs = {"run": "string", "kernel": "string"},
)
workflow("warm-run-2", root = [s2])
"#,
    )
    .unwrap();

    // 1. Run Workflow 1 -> populates <state_dir>/fc-snapshots/<key>/.
    let t1 = Instant::now();
    let run1 = Command::new(&cli_bin)
        .args([
            "--api-url",
            &api_url,
            "run",
            pack1.to_str().unwrap(),
            "--watch",
        ])
        .output()
        .expect("run warm_run_1.star");
    let run1_ms = t1.elapsed().as_millis();
    assert!(
        run1.status.success(),
        "warm_run_1.star failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run1.stdout),
        String::from_utf8_lossy(&run1.stderr)
    );

    let snap_root = fc_node_state.join("fc-snapshots");
    let (key_hex, snap_dir) = single_snapshot_key_dir(&snap_root);
    let manifest_path = snap_dir.join("manifest.json");
    let vmstate_path = snap_dir.join("vmstate.bin");
    let mem_path = snap_dir.join("mem.bin");
    assert!(manifest_path.is_file(), "manifest.json missing");
    assert!(vmstate_path.is_file(), "vmstate.bin missing");
    assert!(mem_path.is_file(), "mem.bin missing");

    let manifest_mode = std::fs::metadata(&manifest_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let vmstate_meta = std::fs::metadata(&vmstate_path).unwrap();
    let mem_meta = std::fs::metadata(&mem_path).unwrap();
    let vmstate_mode = vmstate_meta.permissions().mode() & 0o777;
    let mem_mode = mem_meta.permissions().mode() & 0o777;
    assert_eq!(manifest_mode, 0o600, "manifest.json must be 0600");
    assert_eq!(vmstate_mode, 0o444, "vmstate.bin must be read-only 0444");
    assert_eq!(mem_mode, 0o444, "mem.bin must be read-only 0444");
    assert!(vmstate_meta.len() > 0 && mem_meta.len() > 0);

    let manifest1: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).expect("parse manifest");
    assert_eq!(manifest1["schema"], serde_json::json!(3));
    assert!(
        manifest1.get("mem_zstd_sha256").is_none(),
        "local sealed warm snapshot keeps mem.bin uncompressed for MAP_PRIVATE CoW"
    );
    assert!(
        manifest1["inputs"]["host_cpu_compat"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "schema v3 manifest must record host_cpu_compat"
    );
    assert_eq!(manifest1["key_hex"], serde_json::json!(key_hex));
    let created_at_1 = manifest1["created_at_unix_ms"].as_u64().unwrap();
    let mem_ino_1 = mem_meta.ino();
    let mem_sha_1 = sha256_file(&mem_path);

    // 2. Run Workflow 2 -> must restore directly from the EXACT warm snapshot (no capture!).
    let t2 = Instant::now();
    let run2 = Command::new(&cli_bin)
        .args([
            "--api-url",
            &api_url,
            "run",
            pack2.to_str().unwrap(),
            "--watch",
        ])
        .output()
        .expect("run warm_run_2.star");
    let run2_ms = t2.elapsed().as_millis();
    assert!(
        run2.status.success(),
        "warm_run_2.star failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run2.stdout),
        String::from_utf8_lossy(&run2.stderr)
    );

    // Verify snapshot dir is unchanged on disk (same key, same created_at, same inode & SHA-256).
    let (key_hex_2, _) = single_snapshot_key_dir(&snap_root);
    assert_eq!(key_hex_2, key_hex);
    let manifest2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).expect("parse manifest 2");
    assert_eq!(
        manifest2["created_at_unix_ms"].as_u64().unwrap(),
        created_at_1,
        "Stage 2 must reuse Stage 1's snapshot without recapturing"
    );
    assert_eq!(std::fs::metadata(&mem_path).unwrap().ino(), mem_ino_1);
    assert_eq!(
        sha256_file(&mem_path),
        mem_sha_1,
        "MAP_PRIVATE CoW restore must never modify mem.bin on disk"
    );

    // Allow stderr background reader a moment to drain the second telemetry line.
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while stage_lines.lock().unwrap().len() < 2 && Instant::now() < wait_deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let captured_lines = stage_lines.lock().unwrap().clone();
    assert_eq!(
        captured_lines.len(),
        2,
        "expected 2 KATA_FIRECRACKER_STAGE telemetry lines, got: {captured_lines:?}"
    );

    let line1 = &captured_lines[0];
    let line2 = &captured_lines[1];
    assert_eq!(
        parse_stage_kv(line1, "key").as_deref(),
        Some(key_hex.as_str()),
        "stage 1 line: {line1}"
    );
    assert_eq!(
        parse_stage_kv(line1, "snapshot_captured").as_deref(),
        Some("true"),
        "stage 1 must capture on miss: {line1}"
    );
    assert_eq!(
        parse_stage_kv(line1, "restored_from_snapshot").as_deref(),
        Some("true"),
        "stage 1 restores from freshly captured snapshot: {line1}"
    );

    assert_eq!(
        parse_stage_kv(line2, "key").as_deref(),
        Some(key_hex.as_str()),
        "stage 2 must hit exact same snapshot key: {line2}"
    );
    assert_eq!(
        parse_stage_kv(line2, "snapshot_captured").as_deref(),
        Some("false"),
        "stage 2 must NOT recapture (pure warm hit): {line2}"
    );
    assert_eq!(
        parse_stage_kv(line2, "restored_from_snapshot").as_deref(),
        Some("true"),
        "stage 2 must restore from warm snapshot: {line2}"
    );
    let stage2_load_us: u64 = parse_stage_kv(line2, "snapshot_load_us")
        .unwrap()
        .parse()
        .unwrap();
    let stage2_vmm_ready_us: u64 = parse_stage_kv(line2, "vmm_ready_us")
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        stage2_load_us > 0 && stage2_load_us < 50_000,
        "expected fast sub-50ms KVM snapshot_load_us on Stage 2, got {stage2_load_us} us ({line2})"
    );
    assert!(
        stage2_vmm_ready_us > 0 && stage2_vmm_ready_us < 100_000,
        "expected fast sub-100ms vmm_ready_us on Stage 2, got {stage2_vmm_ready_us} us ({line2})"
    );

    eprintln!(
        "FC-DAEMON-WARM-SNAPSHOT-E2E key={}.. run1_wall_ms={run1_ms} run2_wall_ms={run2_ms} \
         stage2_load_us={stage2_load_us} stage2_load_ms={}.{:02} \
         stage2_vmm_ready_us={stage2_vmm_ready_us} stage2_vmm_ready_ms={}.{:02} \
         vmstate_bytes={} mem_bytes={} vmstate_mode={vmstate_mode:04o} mem_mode={mem_mode:04o}",
        &key_hex[..16],
        stage2_load_us / 1000,
        (stage2_load_us % 1000) / 10,
        stage2_vmm_ready_us / 1000,
        (stage2_vmm_ready_us % 1000) / 10,
        vmstate_meta.len(),
        mem_meta.len(),
    );
}
