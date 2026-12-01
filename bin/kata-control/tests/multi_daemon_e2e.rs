//! End-to-end multi-daemon integration test spawning ALL FOUR shipped
//! binaries together as separate OS processes:
//! 1. `kata-control keygen` generates an owner-only Ed25519 identity keypair.
//! 2. `kata-effects` binds a Unix domain socket over a real temp git/jj repo,
//!    authorizing ONLY `kata-control`'s Ed25519 public key.
//! 3. `kata-gateway` binds loopback TCP backed by a real SQLite `gateway.db`.
//! 4. `kata-control serve` boots wired to `--effects-socket`, `--gateway-url`,
//!    `--node-session-listen 127.0.0.1:0`, and `--content-plane-listen 127.0.0.1:0`
//!    (and we also prove fail-closed startup when an unauthorized key is used).
//! 5. `kata-cli check --against <control-url>` checks a Starlark pack against
//!    live `kata-control`'s `DeploymentFacts`, `KataClient::run_source_bundle`
//!    compiles a `SourceBundle` in `kata-eval-child`, and `GatewayControlClient`
//!    grants a spend slice against the live `kata-gateway`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kata_client::KataClient;
use kata_gateway::GatewayControlClient;
use kata_gateway_contract::{LoginMode, ModelProtocol, SliceGrantRequest};
use kata_types::bundle::SourceBundle;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    async fn shutdown(mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
        }
    }
}

fn sibling_bin(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_BIN_EXE_kata-control")).with_file_name(name);
    assert!(
        path.is_file(),
        "expected sibling binary `{name}` at {} — build workspace bins first (`cargo build --bins`)",
        path.display()
    );
    path
}

fn init_git_repo(repo_dir: &Path) {
    std::fs::create_dir_all(repo_dir).unwrap();
    let run = |args: &[&str]| {
        let out = StdCommand::new("git")
            .args(["-C", repo_dir.to_str().unwrap()])
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Kata Multi Daemon Test"]);
    run(&["config", "user.email", "multi-daemon@example.invalid"]);
    std::fs::write(repo_dir.join(".gitignore"), ".jj/\nagents/\n").unwrap();
    std::fs::write(repo_dir.join("README.md"), "multi-daemon e2e\n").unwrap();
    run(&["add", ".gitignore", "README.md"]);
    run(&["commit", "-m", "initial commit"]);
}

async fn wait_for_stderr_prefix(
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStderr>>,
    prefix: &str,
    daemon_name: &str,
) -> String {
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut seen = Vec::new();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(val) = line.strip_prefix(prefix) {
                return val.trim().to_owned();
            }
            seen.push(line);
        }
        panic!(
            "{daemon_name} exited without reporting {prefix}; stderr:\n{}",
            seen.join("\n")
        );
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {daemon_name} to report {prefix}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_four_shipped_daemons_boot_authenticate_and_serve_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let control_bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    let effects_bin = sibling_bin("kata-effects");
    let gateway_bin = sibling_bin("kata-gateway");
    let cli_bin = sibling_bin("kata-cli");

    // 1. Generate control-plane Ed25519 identity via `kata-control keygen`.
    let key_dir = dir.path().join("keys");
    let keygen_out = StdCommand::new(&control_bin)
        .args(["keygen", "--out-dir", key_dir.to_str().unwrap()])
        .output()
        .expect("run kata-control keygen");
    assert!(
        keygen_out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );
    let control_pubkey_hex = String::from_utf8_lossy(&keygen_out.stdout)
        .trim()
        .to_owned();
    assert_eq!(control_pubkey_hex.len(), 64);
    let control_key_file = key_dir.join("control.ed25519.key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&control_key_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "control key must be owner-only 0600");
    }

    // 2. Initialize a real git repo and start isolated `kata-effects` on a Unix socket.
    let repo_dir = dir.path().join("repo");
    init_git_repo(&repo_dir);
    let effects_sock = dir.path().join("kata-effects.sock");
    let mut effects_child = Command::new(&effects_bin)
        .args([
            "--repo",
            repo_dir.to_str().unwrap(),
            "--socket",
            effects_sock.to_str().unwrap(),
            "--control-pubkey",
            &control_pubkey_hex,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-effects");
    let mut effects_lines = BufReader::new(effects_child.stderr.take().unwrap()).lines();
    let effects_guard = ChildGuard::new(effects_child);
    let reported_sock = wait_for_stderr_prefix(
        &mut effects_lines,
        "KATA_EFFECTS_LISTENING=",
        "kata-effects",
    )
    .await;
    assert_eq!(PathBuf::from(reported_sock), effects_sock);

    // 3. Start standalone `kata-gateway` on loopback TCP with real SQLite `gateway.db`.
    let gw_db = dir.path().join("gateway.db");
    let gw_token = "gw-control-secret-for-multi-daemon-e2e";
    let mut gw_child = Command::new(&gateway_bin)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--db",
            gw_db.to_str().unwrap(),
            "--control-token",
            gw_token,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-gateway");
    let mut gw_lines = BufReader::new(gw_child.stderr.take().unwrap()).lines();
    let gw_guard = ChildGuard::new(gw_child);
    let gw_addr =
        wait_for_stderr_prefix(&mut gw_lines, "KATA_GATEWAY_LISTENING=", "kata-gateway").await;
    let gw_url = format!("http://{gw_addr}");

    // 4. Write `kata.toml` for `kata-control`.
    let data_dir = dir.path().join("control-data");
    let config_path = dir.path().join("kata.toml");
    std::fs::write(
        &config_path,
        format!(
            "[node]\nid = \"multi-daemon-control\"\ndata_dir = {:?}\n\n\
             [workers]\n\
             transports = [{{ type = \"supervised_node\" }}]\n\
             dispatch_deadline_ms = 5000\n\
             heartbeat_interval_ms = 2500\n\
             heartbeat_grace_ms = 10000\n\
             max_workers = 4\n\n\
             [api]\nbind = \"127.0.0.1:0\"\n\
             [api.auth]\ntype = \"disabled\"\n",
            data_dir.display().to_string()
        ),
    )
    .unwrap();

    // 5. Fail-closed proof: starting `kata-control` with an UNAUTHORIZED key against
    //    `kata-effects` must refuse at boot before binding the API!
    let rogue_key_file = dir.path().join("rogue.key");
    std::fs::write(&rogue_key_file, format!("{}\n", "aa".repeat(32))).unwrap();
    let rogue_boot = StdCommand::new(&control_bin)
        .args([
            "serve",
            "--config",
            config_path.to_str().unwrap(),
            "--control-key-file",
            rogue_key_file.to_str().unwrap(),
            "--effects-socket",
            effects_sock.to_str().unwrap(),
        ])
        .output()
        .expect("run rogue kata-control");
    assert!(
        !rogue_boot.status.success(),
        "unauthorized kata-control must fail closed at boot"
    );

    // 6. Start real `kata-control serve` wired to ALL FOUR seams!
    let cp_token = "cp-bearer-token-e2e";
    let mut control_child = Command::new(&control_bin)
        .args([
            "serve",
            "--config",
            config_path.to_str().unwrap(),
            "--control-key-file",
            control_key_file.to_str().unwrap(),
            "--effects-socket",
            effects_sock.to_str().unwrap(),
            "--gateway-url",
            &gw_url,
            "--gateway-control-token",
            gw_token,
            "--node-session-listen",
            "127.0.0.1:0",
            "--content-plane-listen",
            "127.0.0.1:0",
            "--content-plane-token",
            cp_token,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control");
    let mut control_lines = BufReader::new(control_child.stderr.take().unwrap()).lines();
    let control_guard = ChildGuard::new(control_child);

    let cp_addr = wait_for_stderr_prefix(
        &mut control_lines,
        "KATA_CONTENT_PLANE_LISTENING=",
        "kata-control",
    )
    .await;
    let ws_addr = wait_for_stderr_prefix(
        &mut control_lines,
        "KATA_NODE_SESSION_LISTENING=",
        "kata-control",
    )
    .await;
    let api_addr = wait_for_stderr_prefix(
        &mut control_lines,
        "KATA_CONTROL_LISTENING=",
        "kata-control",
    )
    .await;
    assert!(!cp_addr.is_empty());
    assert!(!ws_addr.is_empty());

    let control_url = format!("http://{api_addr}");

    // 7. Drive real `kata-cli check --against <control-url>` on a Starlark workflow.
    let pack_path = dir.path().join("demo.star");
    std::fs::write(
        &pack_path,
        "s = stage(id = \"s\", run = \"echo multi-daemon\")\n\
         workflow(\"multi-daemon\", root = [s])\n",
    )
    .unwrap();
    let cli_check = StdCommand::new(&cli_bin)
        .args([
            "check",
            pack_path.to_str().unwrap(),
            "--against",
            &control_url,
        ])
        .output()
        .expect("run kata-cli check --against");
    assert!(
        cli_check.status.success(),
        "kata-cli check --against failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cli_check.stdout),
        String::from_utf8_lossy(&cli_check.stderr)
    );

    // 8. Drive `KataClient::run_source_bundle` through `kata-control`'s confined eval child:
    //    a mismatched expected_program_hash is refused by name after confined compilation.
    let kata_client = KataClient::new(&control_url).expect("build KataClient");
    let mut files = BTreeMap::new();
    files.insert(
        "demo.star".to_owned(),
        std::fs::read_to_string(&pack_path).unwrap(),
    );
    let bad_bundle = SourceBundle::new(
        "demo.star".to_owned(),
        files.clone(),
        BTreeMap::new(),
        Some(kata_types::primitives::ContentHash::new([0xCD; 32])),
    )
    .unwrap();
    let hash_err = kata_client
        .run_source_bundle(&bad_bundle)
        .await
        .expect_err("wrong expected_program_hash must be refused");
    assert!(
        hash_err
            .to_string()
            .contains("bundle_program_hash_mismatch"),
        "expected bundle_program_hash_mismatch from confined eval child, got: {hash_err}"
    );
    let good_bundle =
        SourceBundle::new("demo.star".to_owned(), files, BTreeMap::new(), None).unwrap();
    let run_err = kata_client
        .run_source_bundle(&good_bundle)
        .await
        .expect_err("standalone kata-control with no connected node refuses admission with 503");
    assert!(
        run_err.to_string().contains("no worker") || run_err.to_string().contains("503"),
        "expected 503/no worker after confined compile, got: {run_err}"
    );

    // 9. Verify `kata-gateway` live control plane accepts a real spend-slice grant.
    let gw_client = GatewayControlClient::new(&gw_url, gw_token).expect("GatewayControlClient");
    gw_client.healthz().await.expect("gateway healthz");
    let now_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let grant = gw_client
        .grant_slice(&SliceGrantRequest {
            slice_id: "slice-multi-e2e".to_owned(),
            attempt_id: "att-multi-e2e".to_owned(),
            lease_epoch: 1,
            node_id: "node-e2e".to_owned(),
            node_public_key_hex: "11".repeat(32),
            node_incarnation: 1,
            node_generation: 1,
            protocol: ModelProtocol::AnthropicMessages,
            login_mode: LoginMode::ApiKey,
            allowed_models: vec!["claude-sonnet-4".to_owned()],
            deadline_unix_ms: now_ms + 60_000,
            scopes: Vec::new(),
            grant_tokens: Some(1_000),
            grant_cost_micros: None,
        })
        .await
        .expect("grant slice against live kata-gateway");
    assert_eq!(grant.gateway_generation, 1);

    // 10. Cleanly shut down all three daemons.
    control_guard.shutdown().await;
    gw_guard.shutdown().await;
    effects_guard.shutdown().await;
}
