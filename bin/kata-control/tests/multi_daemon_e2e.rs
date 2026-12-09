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
    let cli_bin = sibling_bin("kata");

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
    let gw_db = dir.path().join("gateway/data/gateway.db");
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
            model_rates: std::collections::BTreeMap::new(),
        })
        .await
        .expect("grant slice against live kata-gateway");
    assert!(grant.gateway_generation >= 1);

    // 10. Cleanly shut down all three daemons.
    control_guard.shutdown().await;
    gw_guard.shutdown().await;
    effects_guard.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_node_enrollment_pool_registration_and_revocation_e2e() {
    use kata_crypto::{SigningKey, VerifyingKey};
    use kata_node_session::{HelloMode, NodeSessionClientConfig, RemoteNodeClient};
    use kata_transport::WorkerSideTransport as _;
    use kata_transport::types::{HeartbeatPayload, WorkerMessage};

    let control_bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    let worker_bin = sibling_bin("kata-worker");

    let dir = tempfile::tempdir().expect("tempdir");
    let control_data = dir.path().join("control/data");
    let control_identity = dir.path().join("control/identity");
    let node_state = dir.path().join("node/data");
    let node_identity = dir.path().join("node/identity");
    std::fs::create_dir_all(&control_data).unwrap();
    std::fs::create_dir_all(&node_state).unwrap();

    let cfg_path = dir.path().join("kata-control.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[node]\nid = \"control-node-e2e\"\ndata_dir = {:?}\nidentity_dir = {:?}\n\n\
             [workers]\n\
             dispatch_deadline_ms = 5000\n\
             heartbeat_interval_ms = 2500\n\
             heartbeat_grace_ms = 10000\n\
             max_workers = 4\n\n\
             [api]\nbind = \"127.0.0.1:0\"\n\
             [api.auth]\ntype = \"disabled\"\n",
            control_data.display().to_string(),
            control_identity.display().to_string(),
        ),
    )
    .unwrap();

    // 1. Generate Ed25519 keypairs for both `kata-control` and `kata-worker`
    //    in their separate owner-only identity directories (ADR 0003 §2).
    let ctrl_kg = StdCommand::new(&control_bin)
        .args(["keygen", "--out-dir", control_identity.to_str().unwrap()])
        .output()
        .expect("run kata-control keygen");
    assert!(
        ctrl_kg.status.success(),
        "kata-control keygen failed: {}",
        String::from_utf8_lossy(&ctrl_kg.stderr)
    );
    let ctrl_pub_hex = String::from_utf8(ctrl_kg.stdout).unwrap().trim().to_owned();
    let ctrl_pub_bytes: [u8; 32] = hex::decode(&ctrl_pub_hex).unwrap().try_into().unwrap();
    let pinned_control_key = VerifyingKey::from_bytes(ctrl_pub_bytes).unwrap();

    let worker_kg = StdCommand::new(&worker_bin)
        .args(["keygen", "--out-dir", node_identity.to_str().unwrap()])
        .output()
        .expect("run kata-worker keygen");
    assert!(
        worker_kg.status.success(),
        "kata-worker keygen failed: {}",
        String::from_utf8_lossy(&worker_kg.stderr)
    );
    let node_pub_hex = String::from_utf8(worker_kg.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let node_seed_hex = std::fs::read_to_string(node_identity.join("node.ed25519.key")).unwrap();
    let node_seed: [u8; 32] = hex::decode(node_seed_hex.trim())
        .unwrap()
        .try_into()
        .unwrap();
    let node_signing_key = SigningKey::from_seed(node_seed);

    // 2. Mint a single-use JoinToken and admit the node via `kata-control node`.
    let token_path = dir.path().join("join-token.json");
    let tok_out = StdCommand::new(&control_bin)
        .args([
            "node",
            "token-create",
            "--config",
            cfg_path.to_str().unwrap(),
            "--name",
            "node-alpha",
            "--slots",
            "4",
            "--out",
            token_path.to_str().unwrap(),
        ])
        .output()
        .expect("run kata-control node token-create");
    assert!(
        tok_out.status.success(),
        "token-create failed: {}",
        String::from_utf8_lossy(&tok_out.stderr)
    );

    let admit_out = StdCommand::new(&control_bin)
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
        .expect("run kata-control node admit");
    assert!(
        admit_out.status.success(),
        "node admit failed: {}",
        String::from_utf8_lossy(&admit_out.stderr)
    );
    let admitted: serde_json::Value = serde_json::from_slice(&admit_out.stdout).unwrap();
    let node_id = admitted["node_id"].as_str().unwrap().to_owned();
    assert_eq!(admitted["node_name"], "node-alpha");
    assert_eq!(admitted["state"], "admitted");

    // Replaying the single-use join token must be refused.
    let replay_out = StdCommand::new(&control_bin)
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
        .expect("run replay kata-control node admit");
    assert!(
        !replay_out.status.success(),
        "replayed single-use join token must fail"
    );

    let list_out = StdCommand::new(&control_bin)
        .args(["node", "list", "--config", cfg_path.to_str().unwrap()])
        .output()
        .expect("run kata-control node list");
    assert!(list_out.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);

    // 3. Prove `kata-worker connect` fails closed BEFORE dialing when no OCI provider is declared.
    let uncertified = StdCommand::new(&worker_bin)
        .env_remove("KATA_EXTERNAL_PROVIDER_STORE")
        .env_remove("KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS")
        .env_remove("KATA_EXTERNAL_EXECUTION_PROVIDER")
        .args([
            "connect",
            "--control-url",
            "ws://127.0.0.1:1",
            "--control-pubkey",
            &ctrl_pub_hex,
            "--state-dir",
            node_state.to_str().unwrap(),
            "--main-data-dir",
            control_data.to_str().unwrap(),
        ])
        .output()
        .expect("run kata-worker connect without OCI provider");
    assert!(
        !uncertified.status.success(),
        "kata-worker connect must refuse before dialing when no OCI provider is declared"
    );
    let uncertified_stderr = String::from_utf8_lossy(&uncertified.stderr);
    assert!(
        uncertified_stderr.contains("oci_provider_undeclared"),
        "expected oci_provider_undeclared, got: {uncertified_stderr}"
    );

    // 4. Start `kata-control serve --node-session-listen 127.0.0.1:0`.
    let mut control_child = Command::new(&control_bin)
        .args([
            "serve",
            "--config",
            cfg_path.to_str().unwrap(),
            "--node-session-listen",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control");
    let mut control_lines = BufReader::new(control_child.stderr.take().unwrap()).lines();
    let control_guard = ChildGuard::new(control_child);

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

    let kata_client = KataClient::new(format!("http://{api_addr}")).expect("KataClient");
    let before = kata_client
        .list_workers()
        .await
        .expect("list_workers before");
    assert_eq!(before.len(), 0);

    // 5a. A mismatched BLAKE3 release digest is refused loudly (`release_mismatch`)
    //     naming which side is older (ADR 0003 §9).
    let mismatch_err = RemoteNodeClient::connect(NodeSessionClientConfig {
        control_ws_url: format!("ws://{ws_addr}"),
        node_signing_key: node_signing_key.clone(),
        pinned_control_key,
        generation: 1,
        incarnation: 1,
        release: format!("0.0.0+{}", "00".repeat(32)),
        executor_term_hex: "aa".repeat(32),
        isolation_class: kata_node_session::NodeIsolationClass::Oci,
        availability: kata_node_session::NodeAvailability::AlwaysOn,
        suspend_window_ms: 0,
        containment_certified: true,
        subtree_clean: true,
        slots: 4,
        prior_intake: Vec::new(),
        mode: HelloMode::Hello,
    })
    .await
    .expect_err("mismatched release digest must be refused");
    assert!(
        mismatch_err.to_string().contains("release_mismatch"),
        "expected release_mismatch, got: {mismatch_err}"
    );
    assert!(
        mismatch_err.to_string().contains("older side: node"),
        "expected older side diagnostic, got: {mismatch_err}"
    );

    // 5. Dial `kata-control` outbound as the admitted node over WebSocket.
    let client = RemoteNodeClient::connect(NodeSessionClientConfig {
        control_ws_url: format!("ws://{ws_addr}"),
        node_signing_key: node_signing_key.clone(),
        pinned_control_key,
        generation: 1,
        incarnation: 1,
        release: kata_release_digest::RELEASE_ID.to_owned(),
        executor_term_hex: "aa".repeat(32),
        isolation_class: kata_node_session::NodeIsolationClass::Oci,
        availability: kata_node_session::NodeAvailability::AlwaysOn,
        suspend_window_ms: 0,
        containment_certified: true,
        subtree_clean: true,
        slots: 4,
        prior_intake: Vec::new(),
        mode: HelloMode::Hello,
    })
    .await
    .expect("admitted node must connect over outbound WebSocket");
    assert_eq!(client.welcome().payload.node_id, node_id);
    assert_eq!(client.welcome().payload.node_name, "node-alpha");

    let connected_banner =
        wait_for_stderr_prefix(&mut control_lines, "KATA_NODE_CONNECTED=", "kata-control").await;
    assert_eq!(connected_banner, format!("{node_id}:node-alpha"));

    // Send a live heartbeat through the WebSocket session to prove `ResultReactor` is wired.
    client
        .send_result(WorkerMessage::Heartbeat(HeartbeatPayload {
            active_stages: 0,
            cpu_utilization: 0.0,
            memory_bytes: 0,
            monotonic_nanos: 1,
        }))
        .await
        .expect("send Heartbeat over RemoteNodeClient");

    // Verify `GET /api/v1/workers` now reflects the live remote node.
    let during = kata_client
        .list_workers()
        .await
        .expect("list_workers during");
    assert_eq!(during.len(), 1, "expected 1 live remote worker: {during:?}");
    assert_eq!(during[0].id, format!("remote:node-alpha:{node_id}"));
    assert_eq!(during[0].transport, "remote_ws");
    assert!(during[0].alive);
    // Enrolled with `--slots 4` and advertising 4: registered with 4 slots.
    assert_eq!(during[0].slots, 4);

    // 5b. `kata-control node set-slots` updates granted slots via --name and --pubkey
    //     (both hex and .pub file), persists durably in node_registry.db, and
    //     propagates live to `GET /api/v1/workers` on the next lease renewal.
    let bad_zero = StdCommand::new(&control_bin)
        .args([
            "node",
            "set-slots",
            "--config",
            cfg_path.to_str().unwrap(),
            "--name",
            "node-alpha",
            "--slots",
            "0",
        ])
        .output()
        .expect("run kata-control node set-slots --slots 0");
    assert!(
        !bad_zero.status.success(),
        "node set-slots --slots 0 must fail"
    );

    // Lower live grant from 4 -> 3 by --name.
    let set_by_name = StdCommand::new(&control_bin)
        .args([
            "node",
            "set-slots",
            "--config",
            cfg_path.to_str().unwrap(),
            "--name",
            "node-alpha",
            "--slots",
            "3",
        ])
        .output()
        .expect("run kata-control node set-slots --name");
    assert!(
        set_by_name.status.success(),
        "node set-slots --name failed: {}",
        String::from_utf8_lossy(&set_by_name.stderr)
    );
    let updated_json: serde_json::Value = serde_json::from_slice(&set_by_name.stdout).unwrap();
    assert_eq!(updated_json["node_id"], node_id);
    assert_eq!(updated_json["slots"], 3);

    // Wait up to 8s (one 5s lease-renewal cycle) for `GET /api/v1/workers` to reflect slots=3 live.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        let workers = kata_client.list_workers().await.expect("list_workers");
        if workers.len() == 1 && workers[0].slots == 3 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "live worker slots did not propagate to 3 within lease renewal window: {workers:?}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    // Update by --pubkey (.pub file) back to 4 and assert durable SQLite row via read-only handle.
    let pub_file = node_state.join("node-alpha.pub");
    std::fs::write(&pub_file, format!("{node_pub_hex}\n")).unwrap();
    let set_by_file = StdCommand::new(&control_bin)
        .args([
            "node",
            "set-slots",
            "--config",
            cfg_path.to_str().unwrap(),
            "--pubkey",
            pub_file.to_str().unwrap(),
            "--slots",
            "4",
        ])
        .output()
        .expect("run kata-control node set-slots --pubkey file");
    assert!(
        set_by_file.status.success(),
        "node set-slots --pubkey file failed: {}",
        String::from_utf8_lossy(&set_by_file.stderr)
    );
    let ro = rusqlite::Connection::open_with_flags(
        control_identity.join("admission.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("open admission.db read-only");
    let persisted_slots: i64 = ro
        .query_row(
            "SELECT slots FROM admitted_nodes WHERE node_id = ?1",
            rusqlite::params![&node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(persisted_slots, 4);

    // 6. Revoke the node via `kata-control node revoke`, close session, verify unregister + refusal.
    let revoke_out = StdCommand::new(&control_bin)
        .args([
            "node",
            "revoke",
            "--config",
            cfg_path.to_str().unwrap(),
            "--name",
            "node-alpha",
        ])
        .output()
        .expect("run kata-control node revoke");
    assert!(
        revoke_out.status.success(),
        "node revoke failed: {}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );
    let rev: serde_json::Value = serde_json::from_slice(&revoke_out.stdout).unwrap();
    assert_eq!(rev["node_id"], node_id);
    assert_eq!(rev["outcome"], "committed_pending_mirror");

    // Setting slots on a revoked node is refused loudly.
    let revoked_set = StdCommand::new(&control_bin)
        .args([
            "node",
            "set-slots",
            "--config",
            cfg_path.to_str().unwrap(),
            "--pubkey",
            &node_pub_hex,
            "--slots",
            "2",
        ])
        .output()
        .expect("run set-slots on revoked node");
    assert!(
        !revoked_set.status.success(),
        "set-slots on revoked node must fail"
    );
    assert!(
        String::from_utf8_lossy(&revoked_set.stderr).contains("node_revoked"),
        "expected node_revoked, got: {}",
        String::from_utf8_lossy(&revoked_set.stderr)
    );

    client.shutdown().await.expect("shutdown remote client");
    let disconnected = wait_for_stderr_prefix(
        &mut control_lines,
        "KATA_NODE_DISCONNECTED=",
        "kata-control",
    )
    .await;
    assert_eq!(disconnected, node_id);

    let after = kata_client
        .list_workers()
        .await
        .expect("list_workers after");
    assert_eq!(after.len(), 0);

    // Any reconnect attempt by the revoked node is refused immediately with `node_revoked`.
    let reconnect_err = RemoteNodeClient::connect(NodeSessionClientConfig {
        control_ws_url: format!("ws://{ws_addr}"),
        node_signing_key,
        pinned_control_key,
        generation: 1,
        incarnation: 2,
        release: kata_release_digest::RELEASE_ID.to_owned(),
        executor_term_hex: "aa".repeat(32),
        isolation_class: kata_node_session::NodeIsolationClass::Oci,
        availability: kata_node_session::NodeAvailability::AlwaysOn,
        suspend_window_ms: 0,
        containment_certified: true,
        subtree_clean: true,
        slots: 4,
        prior_intake: Vec::new(),
        mode: HelloMode::Hello,
    })
    .await
    .expect_err("revoked node must be refused on reconnect");
    assert!(
        reconnect_err.to_string().contains("node_revoked"),
        "expected node_revoked, got: {reconnect_err}"
    );

    control_guard.shutdown().await;
}

/// ADR 0003 §2: tampering with `IDENTITY_FORMAT` (or pointing `--identity-dir`
/// at a non-empty legacy directory without `IDENTITY_FORMAT`) refuses
/// `kata-control serve` before opening any durable store.
#[tokio::test]
async fn identity_format_tampering_refuses_control_boot() {
    let dir = tempfile::tempdir().unwrap();
    let control_bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    let data_dir = dir.path().join("control/data");
    let identity_dir = dir.path().join("control/identity");
    std::fs::create_dir_all(&data_dir).unwrap();

    let cfg_path = dir.path().join("kata.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[node]\nid = \"id-format-test\"\ndata_dir = {:?}\nidentity_dir = {:?}\n\n\
             [workers]\ndispatch_deadline_ms = 5000\nheartbeat_interval_ms = 2500\nheartbeat_grace_ms = 10000\nmax_workers = 4\n\n\
             [api]\nbind = \"127.0.0.1:0\"\n\
             [api.auth]\ntype = \"disabled\"\n",
            data_dir.display().to_string(),
            identity_dir.display().to_string(),
        ),
    )
    .unwrap();

    // 1. Keygen initializes IDENTITY_FORMAT = 1 cleanly.
    let kg = StdCommand::new(&control_bin)
        .args(["keygen", "--out-dir", identity_dir.to_str().unwrap()])
        .output()
        .expect("run kata-control keygen");
    assert!(
        kg.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&kg.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(identity_dir.join("IDENTITY_FORMAT"))
            .unwrap()
            .trim(),
        "1"
    );

    // 2. Tamper IDENTITY_FORMAT -> boot must refuse cleanly.
    std::fs::write(identity_dir.join("IDENTITY_FORMAT"), "99\n").unwrap();
    let tampered = StdCommand::new(&control_bin)
        .args(["serve", "--config", cfg_path.to_str().unwrap()])
        .output()
        .expect("run serve with tampered IDENTITY_FORMAT");
    assert!(
        !tampered.status.success(),
        "serve must refuse tampered IDENTITY_FORMAT"
    );
    let err = String::from_utf8_lossy(&tampered.stderr);
    assert!(
        err.contains("identity_format_mismatch") && err.contains("found 99, expected 1"),
        "expected identity_format_mismatch error, got: {err}"
    );
    assert!(
        !data_dir.join("main-identity.json").exists(),
        "refused boot must not initialize data_dir"
    );
}

/// ADR 0003 §2 & `Restore.tla` (M0 F4/F6):
/// 1. `kata-control backup` snapshots `identity/admission.db` and NEVER includes
///    any `.key` private key material.
/// 2. A revocation committed AFTER backup and mirrored to `kata-gateway` survives
///    `kata-control restore`:
///    - Restoring without `--no-gateway-mirror` latches `restore_adoption_pending = 1`
///      and mints a fresh `control_generation`.
///    - Booting the restored control plane WITHOUT `--gateway-url` refuses cleanly.
///    - Booting WITH `--gateway-url` adopts the post-backup revocation BEFORE
///      opening the node-session listener, so the revoked node is refused with
///      `node_revoked` while a non-revoked node connects cleanly.
/// 3. `kata-control restore --no-gateway-mirror` drops all admitted keys,
///    preserves revocations, mints a fresh `control_generation`, and boots
///    without a gateway while refusing previously admitted nodes.
#[tokio::test]
async fn backup_restore_gateway_mirror_adoption_and_no_mirror_mode() {
    use kata_crypto::{SigningKey, VerifyingKey};
    use kata_node_session::{HelloMode, NodeSessionClientConfig, RemoteNodeClient};
    use kata_transport::WorkerSideTransport as _;

    let dir = tempfile::tempdir().unwrap();
    let control_bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    let gateway_bin = sibling_bin("kata-gateway");

    // 1. Start a live `kata-gateway` holding `admission_mirror.db` in its own identity_dir.
    let gw_db = dir.path().join("gateway/data/gateway.db");
    let gw_identity = dir.path().join("gateway/identity");
    let gw_token = "restore-mirror-e2e-token";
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

    // 2. Set up source `kata-control` with separated data/ and identity/, admit two nodes.
    let src_data = dir.path().join("src/data");
    let src_identity = dir.path().join("src/identity");
    std::fs::create_dir_all(&src_data).unwrap();
    let src_cfg = dir.path().join("src.toml");
    std::fs::write(
        &src_cfg,
        format!(
            "[node]\nid = \"restore-src\"\ndata_dir = {:?}\nidentity_dir = {:?}\n\n\
             [workers]\ndispatch_deadline_ms = 5000\nheartbeat_interval_ms = 2500\nheartbeat_grace_ms = 10000\nmax_workers = 4\n\n\
             [api]\nbind = \"127.0.0.1:0\"\n\
             [api.auth]\ntype = \"disabled\"\n",
            src_data.display().to_string(),
            src_identity.display().to_string(),
        ),
    )
    .unwrap();

    let kg = StdCommand::new(&control_bin)
        .args(["keygen", "--out-dir", src_identity.to_str().unwrap()])
        .output()
        .expect("keygen");
    assert!(kg.status.success());
    let ctrl_pub_hex = String::from_utf8(kg.stdout).unwrap().trim().to_owned();
    let ctrl_pub_bytes: [u8; 32] = hex::decode(&ctrl_pub_hex).unwrap().try_into().unwrap();
    let pinned_control_key = VerifyingKey::from_bytes(ctrl_pub_bytes).unwrap();

    // Boot source control once (with gateway) so operational.db/cas.db/main-identity.json exist
    // cleanly, then stop gracefully via SIGTERM.
    let mut src_child = Command::new(&control_bin)
        .args([
            "serve",
            "--config",
            src_cfg.to_str().unwrap(),
            "--gateway-url",
            &gw_url,
            "--gateway-control-token",
            gw_token,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn source kata-control");
    let mut src_lines = BufReader::new(src_child.stderr.take().unwrap()).lines();
    let _ = wait_for_stderr_prefix(&mut src_lines, "KATA_CONTROL_LISTENING=", "src-control").await;
    let src_pid = nix::unistd::Pid::from_raw(i32::try_from(src_child.id().unwrap()).unwrap());
    let _ = nix::sys::signal::kill(src_pid, nix::sys::signal::Signal::SIGTERM);
    let src_status = tokio::time::timeout(Duration::from_secs(5), src_child.wait())
        .await
        .expect("src shutdown timeout")
        .expect("src wait");
    assert!(src_status.success(), "src shutdown failed: {src_status}");

    let keep_sk = SigningKey::from_seed([0x31; 32]);
    let keep_pub_hex = hex::encode(keep_sk.verifying_key().to_bytes());
    let revoked_sk = SigningKey::from_seed([0x32; 32]);
    let revoked_pub_hex = hex::encode(revoked_sk.verifying_key().to_bytes());

    for (name, pub_hex) in [("node-keep", &keep_pub_hex), ("node-rev", &revoked_pub_hex)] {
        let tok_path = dir.path().join(format!("{name}.tok.json"));
        let tc = StdCommand::new(&control_bin)
            .args([
                "node",
                "token-create",
                "--config",
                src_cfg.to_str().unwrap(),
                "--name",
                name,
                "--slots",
                "2",
                "--out",
                tok_path.to_str().unwrap(),
            ])
            .output()
            .expect("token-create");
        assert!(
            tc.status.success(),
            "token-create {name}: {}",
            String::from_utf8_lossy(&tc.stderr)
        );
        let ad = StdCommand::new(&control_bin)
            .args([
                "node",
                "admit",
                "--config",
                src_cfg.to_str().unwrap(),
                "--token-file",
                tok_path.to_str().unwrap(),
                "--pubkey",
                pub_hex,
            ])
            .output()
            .expect("admit");
        assert!(
            ad.status.success(),
            "admit {name}: {}",
            String::from_utf8_lossy(&ad.stderr)
        );
    }

    // 3. Take backup BEFORE revoking `node-rev`.
    let backup_dir = dir.path().join("backup-artifact");
    let bkp = StdCommand::new(&control_bin)
        .args([
            "backup",
            "--config",
            src_cfg.to_str().unwrap(),
            "--out",
            backup_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run backup");
    assert!(
        bkp.status.success(),
        "backup failed: {}",
        String::from_utf8_lossy(&bkp.stderr)
    );
    assert!(
        backup_dir.join("identity/admission.db").is_file(),
        "backup must snapshot identity/admission.db"
    );
    // Independent filesystem observer: verify ZERO private `.key` files exist anywhere in backup.
    let mut stack = vec![backup_dir.clone()];
    while let Some(cur) = stack.pop() {
        for entry in std::fs::read_dir(&cur).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let name = path.file_name().unwrap().to_string_lossy();
                assert!(
                    !name.ends_with(".key"),
                    "backup artifact MUST NEVER contain private key file: {}",
                    path.display()
                );
            }
        }
    }

    // 4. AFTER backup, revoke `node-rev` and mirror to the live gateway.
    let rev = StdCommand::new(&control_bin)
        .args([
            "node",
            "revoke",
            "--config",
            src_cfg.to_str().unwrap(),
            "--name",
            "node-rev",
            "--gateway-url",
            &gw_url,
            "--gateway-control-token",
            gw_token,
        ])
        .output()
        .expect("revoke node-rev");
    assert!(
        rev.status.success(),
        "revoke node-rev failed: {}",
        String::from_utf8_lossy(&rev.stderr)
    );

    // 5. Restore into a fresh control directory with the same control keypair (simulating host
    //    rebuild from backup + out-of-band identity key backup).
    let rst_data = dir.path().join("rst/data");
    let rst_identity = dir.path().join("rst/identity");
    std::fs::create_dir_all(&rst_identity).unwrap();
    std::fs::copy(
        src_identity.join("IDENTITY_FORMAT"),
        rst_identity.join("IDENTITY_FORMAT"),
    )
    .unwrap();
    std::fs::copy(
        src_identity.join("control.ed25519.key"),
        rst_identity.join("control.ed25519.key"),
    )
    .unwrap();
    std::fs::copy(
        src_identity.join("control.ed25519.pub"),
        rst_identity.join("control.ed25519.pub"),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&rst_identity, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            rst_identity.join("control.ed25519.key"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }

    let rst_cfg = dir.path().join("rst.toml");
    std::fs::write(
        &rst_cfg,
        format!(
            "[node]\nid = \"restore-dst\"\ndata_dir = {:?}\nidentity_dir = {:?}\n\n\
             [workers]\ndispatch_deadline_ms = 5000\nheartbeat_interval_ms = 2500\nheartbeat_grace_ms = 10000\nmax_workers = 4\n\n\
             [api]\nbind = \"127.0.0.1:0\"\n\
             [api.auth]\ntype = \"disabled\"\n",
            rst_data.display().to_string(),
            rst_identity.display().to_string(),
        ),
    )
    .unwrap();

    let rst = StdCommand::new(&control_bin)
        .args([
            "restore",
            "--from",
            backup_dir.to_str().unwrap(),
            "--config",
            rst_cfg.to_str().unwrap(),
        ])
        .output()
        .expect("run restore");
    assert!(
        rst.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&rst.stderr)
    );

    // External SQLite observer: control_generation minted fresh (distinct from source) &
    // restore_adoption_pending == 1.
    {
        use rusqlite::OptionalExtension as _;
        let src_op_ro = rusqlite::Connection::open_with_flags(
            src_data.join("operational.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let src_gen: Option<i64> = src_op_ro
            .query_row(
                "SELECT control_generation FROM control_plane_meta WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap();
        let op_ro = rusqlite::Connection::open_with_flags(
            format!(
                "file:{}?immutable=1",
                rst_data.join("operational.db").display()
            ),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )
        .unwrap();
        let (gen_val, inc_val): (i64, i64) = op_ro
            .query_row(
                "SELECT control_generation, control_incarnation FROM control_plane_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(gen_val > 0, "restored control_generation must be positive");
        if let Some(prev) = src_gen {
            assert_ne!(
                gen_val, prev,
                "restore must mint fresh control_generation distinct from source {prev}"
            );
        }
        assert_eq!(inc_val, 1, "restore resets control_incarnation to 1");

        let adm_ro = rusqlite::Connection::open_with_flags(
            rst_identity.join("admission.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let pending: i64 = adm_ro
            .query_row(
                "SELECT restore_adoption_pending FROM registry_meta WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pending, 1, "restore must latch restore_adoption_pending");
    }

    // 6. Booting restored control WITHOUT --gateway-url MUST REFUSE.
    let refuse_no_gw = StdCommand::new(&control_bin)
        .args(["serve", "--config", rst_cfg.to_str().unwrap()])
        .output()
        .expect("serve restored without gateway");
    assert!(
        !refuse_no_gw.status.success(),
        "restored control must refuse boot without --gateway-url while adoption is pending"
    );
    let refuse_err = String::from_utf8_lossy(&refuse_no_gw.stderr);
    assert!(
        refuse_err.contains("post-restore gateway mirror adoption"),
        "expected restore adoption refusal, got: {refuse_err}"
    );

    // 7. Boot restored control WITH --gateway-url -> adopts post-backup revocation BEFORE node-session.
    let mut rst_child = Command::new(&control_bin)
        .args([
            "serve",
            "--config",
            rst_cfg.to_str().unwrap(),
            "--gateway-url",
            &gw_url,
            "--gateway-control-token",
            gw_token,
            "--node-session-listen",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn restored kata-control");
    let mut rst_lines = BufReader::new(rst_child.stderr.take().unwrap()).lines();
    let rst_guard = ChildGuard::new(rst_child);
    let rst_ws = wait_for_stderr_prefix(
        &mut rst_lines,
        "KATA_NODE_SESSION_LISTENING=",
        "rst-control",
    )
    .await;
    let _ = wait_for_stderr_prefix(&mut rst_lines, "KATA_CONTROL_LISTENING=", "rst-control").await;

    // Revoked node MUST be refused with `node_revoked` (post-backup revocation survived restore!).
    let rev_err = RemoteNodeClient::connect(NodeSessionClientConfig {
        control_ws_url: format!("ws://{rst_ws}"),
        node_signing_key: revoked_sk,
        pinned_control_key,
        generation: 1,
        incarnation: 1,
        release: kata_release_digest::RELEASE_ID.to_owned(),
        executor_term_hex: "bb".repeat(32),
        isolation_class: kata_node_session::NodeIsolationClass::Oci,
        availability: kata_node_session::NodeAvailability::AlwaysOn,
        suspend_window_ms: 0,
        containment_certified: true,
        subtree_clean: true,
        slots: 2,
        prior_intake: Vec::new(),
        mode: HelloMode::Hello,
    })
    .await
    .expect_err("post-backup revoked node MUST be refused after restore");
    assert!(
        rev_err.to_string().contains("node_revoked"),
        "expected node_revoked, got: {rev_err}"
    );

    // Non-revoked node connects cleanly.
    let keep_client = RemoteNodeClient::connect(NodeSessionClientConfig {
        control_ws_url: format!("ws://{rst_ws}"),
        node_signing_key: keep_sk.clone(),
        pinned_control_key,
        generation: 1,
        incarnation: 1,
        release: kata_release_digest::RELEASE_ID.to_owned(),
        executor_term_hex: "bb".repeat(32),
        isolation_class: kata_node_session::NodeIsolationClass::Oci,
        availability: kata_node_session::NodeAvailability::AlwaysOn,
        suspend_window_ms: 0,
        containment_certified: true,
        subtree_clean: true,
        slots: 2,
        prior_intake: Vec::new(),
        mode: HelloMode::Hello,
    })
    .await
    .expect("non-revoked node must connect after mirror adoption");
    keep_client.shutdown().await.unwrap();
    rst_guard.shutdown().await;

    // 8. `--no-gateway-mirror` restore drops all admitted keys and boots without a gateway.
    let nom_data = dir.path().join("nom/data");
    let nom_identity = dir.path().join("nom/identity");
    let nom_cfg = dir.path().join("nom.toml");
    std::fs::write(
        &nom_cfg,
        format!(
            "[node]\nid = \"restore-no-mirror\"\ndata_dir = {:?}\nidentity_dir = {:?}\n\n\
             [workers]\ndispatch_deadline_ms = 5000\nheartbeat_interval_ms = 2500\nheartbeat_grace_ms = 10000\nmax_workers = 4\n\n\
             [api]\nbind = \"127.0.0.1:0\"\n\
             [api.auth]\ntype = \"disabled\"\n",
            nom_data.display().to_string(),
            nom_identity.display().to_string(),
        ),
    )
    .unwrap();
    let nom_rst = StdCommand::new(&control_bin)
        .args([
            "restore",
            "--from",
            backup_dir.to_str().unwrap(),
            "--config",
            nom_cfg.to_str().unwrap(),
            "--no-gateway-mirror",
        ])
        .output()
        .expect("run restore --no-gateway-mirror");
    assert!(
        nom_rst.status.success(),
        "restore --no-gateway-mirror failed: {}",
        String::from_utf8_lossy(&nom_rst.stderr)
    );
    {
        let adm_ro = rusqlite::Connection::open_with_flags(
            nom_identity.join("admission.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let admitted_cnt: i64 = adm_ro
            .query_row(
                "SELECT COUNT(*) FROM admitted_nodes WHERE state = 'admitted'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let pending: i64 = adm_ro
            .query_row(
                "SELECT restore_adoption_pending FROM registry_meta WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            admitted_cnt, 0,
            "--no-gateway-mirror must drop all admitted keys"
        );
        assert_eq!(pending, 0, "--no-gateway-mirror clears pending flag");
    }

    // Booting --no-gateway-mirror target WITHOUT gateway succeeds cleanly and refuses old keys.
    let mut nom_child = Command::new(&control_bin)
        .args([
            "serve",
            "--config",
            nom_cfg.to_str().unwrap(),
            "--node-session-listen",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn no-mirror kata-control");
    let mut nom_lines = BufReader::new(nom_child.stderr.take().unwrap()).lines();
    let nom_guard = ChildGuard::new(nom_child);
    let nom_pub_hex =
        wait_for_stderr_prefix(&mut nom_lines, "KATA_CONTROL_PUBKEY=", "nom-control").await;
    let nom_ws = wait_for_stderr_prefix(
        &mut nom_lines,
        "KATA_NODE_SESSION_LISTENING=",
        "nom-control",
    )
    .await;
    let _ = wait_for_stderr_prefix(&mut nom_lines, "KATA_CONTROL_LISTENING=", "nom-control").await;
    let nom_pub_bytes: [u8; 32] = hex::decode(&nom_pub_hex).unwrap().try_into().unwrap();
    let nom_control_key = VerifyingKey::from_bytes(nom_pub_bytes).unwrap();
    let dropped_err = RemoteNodeClient::connect(NodeSessionClientConfig {
        control_ws_url: format!("ws://{nom_ws}"),
        node_signing_key: keep_sk,
        pinned_control_key: nom_control_key,
        generation: 1,
        incarnation: 1,
        release: kata_release_digest::RELEASE_ID.to_owned(),
        executor_term_hex: "cc".repeat(32),
        isolation_class: kata_node_session::NodeIsolationClass::Oci,
        availability: kata_node_session::NodeAvailability::AlwaysOn,
        suspend_window_ms: 0,
        containment_certified: true,
        subtree_clean: true,
        slots: 2,
        prior_intake: Vec::new(),
        mode: HelloMode::Hello,
    })
    .await
    .expect_err("dropped key must be refused after --no-gateway-mirror restore");
    assert!(
        dropped_err.to_string().contains("unknown_node"),
        "expected unknown_node, got: {dropped_err}"
    );

    nom_guard.shutdown().await;
    gw_guard.shutdown().await;
}

/// Regression test for the daemon startup `SIGTERM` race: each of
/// `kata-gateway`, `kata-effects` (Unix socket + TCP), and `kata-control serve`
/// must install its `SIGTERM` handler BEFORE printing `KATA_*_LISTENING=` and
/// calling `sd_notify(READY=1)`. Sending `SIGTERM` the instant the listening
/// marker appears on stderr must always trigger graceful shutdown (exit 0,
/// `READY=1` followed by `STOPPING=1` on `$NOTIFY_SOCKET`), never default
/// signal termination (`SIG_DFL`).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_three_daemons_catch_sigterm_immediately_upon_listening_and_exit_zero() {
    use std::os::unix::net::UnixDatagram;
    use std::os::unix::process::ExitStatusExt as _;

    async fn assert_immediate_sigterm_exits_cleanly(
        label: &str,
        bin: &Path,
        args: &[&str],
        extra_env: &[(&str, &str)],
        marker: &str,
        notify_sock_path: &Path,
    ) {
        let _ = std::fs::remove_file(notify_sock_path);
        let notify = UnixDatagram::bind(notify_sock_path).expect("bind notify socket");
        notify
            .set_nonblocking(true)
            .expect("set notify socket nonblocking");

        let mut cmd = Command::new(bin);
        cmd.args(args)
            .env("NOTIFY_SOCKET", notify_sock_path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap_or_else(|e| panic!("spawn {label}: {e}"));
        let mut lines = BufReader::new(child.stderr.take().expect("stderr")).lines();
        let mut guard = ChildGuard::new(child);

        let _ = wait_for_stderr_prefix(&mut lines, marker, label).await;
        let mut running = guard.0.take().expect("running child");
        let pid = nix::unistd::Pid::from_raw(
            i32::try_from(running.id().expect("child pid")).expect("pid fits i32"),
        );
        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM)
            .unwrap_or_else(|e| panic!("{label}: send SIGTERM: {e}"));

        let drain = tokio::spawn(async move {
            let mut rest = String::new();
            while let Ok(Some(line)) = lines.next_line().await {
                rest.push_str(&line);
                rest.push('\n');
            }
            rest
        });

        let status = tokio::time::timeout(Duration::from_secs(10), running.wait())
            .await
            .unwrap_or_else(|_| panic!("{label}: timed out waiting for graceful SIGTERM exit"))
            .unwrap_or_else(|e| panic!("{label}: wait failed: {e}"));
        let tail = tokio::time::timeout(Duration::from_secs(2), drain)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();

        assert!(
            status.success(),
            "{label}: expected graceful exit 0 on immediate SIGTERM after {marker}, got status={status:?} (signal={:?}); stderr tail:\n{tail}",
            status.signal()
        );

        let mut datagrams = Vec::new();
        let mut buf = [0u8; 256];
        while let Ok(n) = notify.recv(&mut buf) {
            datagrams.push(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
        let ready_pos = datagrams.iter().position(|s| s == "READY=1");
        let stopping_pos = datagrams.iter().position(|s| s == "STOPPING=1");
        assert!(
            matches!((ready_pos, stopping_pos), (Some(r), Some(s)) if r < s),
            "{label}: expected READY=1 before STOPPING=1 on NOTIFY_SOCKET, got {datagrams:?}"
        );
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let control_bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    let effects_bin = sibling_bin("kata-effects");
    let gateway_bin = sibling_bin("kata-gateway");

    let repo_dir = dir.path().join("repo");
    init_git_repo(&repo_dir);
    let dummy_pubkey = "00".repeat(32);

    for i in 0..5 {
        let gw_db = dir.path().join(format!("gw-{i}/gateway.db"));
        let gw_notify = dir.path().join(format!("gw-{i}.notify.sock"));
        assert_immediate_sigterm_exits_cleanly(
            &format!("kata-gateway[{i}]"),
            &gateway_bin,
            &[
                "--listen",
                "127.0.0.1:0",
                "--db",
                gw_db.to_str().unwrap(),
                "--control-token",
                "sigterm-test-token",
            ],
            &[],
            "KATA_GATEWAY_LISTENING=",
            &gw_notify,
        )
        .await;

        let eff_sock = dir.path().join(format!("eff-{i}.sock"));
        let eff_unix_notify = dir.path().join(format!("eff-unix-{i}.notify.sock"));
        assert_immediate_sigterm_exits_cleanly(
            &format!("kata-effects-unix[{i}]"),
            &effects_bin,
            &[
                "--repo",
                repo_dir.to_str().unwrap(),
                "--socket",
                eff_sock.to_str().unwrap(),
                "--control-pubkey",
                &dummy_pubkey,
            ],
            &[("TOKIO_WORKER_THREADS", "1"), ("RUST_LOG", "info")],
            "KATA_EFFECTS_LISTENING=",
            &eff_unix_notify,
        )
        .await;
        assert!(
            !eff_sock.exists(),
            "kata-effects-unix[{i}] must remove its unix socket on graceful SIGTERM shutdown"
        );

        let eff_tcp_notify = dir.path().join(format!("eff-tcp-{i}.notify.sock"));
        assert_immediate_sigterm_exits_cleanly(
            &format!("kata-effects-tcp[{i}]"),
            &effects_bin,
            &[
                "--repo",
                repo_dir.to_str().unwrap(),
                "--listen",
                "127.0.0.1:0",
                "--control-pubkey",
                &dummy_pubkey,
            ],
            &[("TOKIO_WORKER_THREADS", "1"), ("RUST_LOG", "info")],
            "KATA_EFFECTS_LISTENING=",
            &eff_tcp_notify,
        )
        .await;

        let ctrl_data = dir.path().join(format!("ctrl-data-{i}"));
        let ctrl_cfg = dir.path().join(format!("ctrl-{i}.toml"));
        std::fs::write(
            &ctrl_cfg,
            format!(
                "[node]\nid = \"sigterm-ctrl-{i}\"\ndata_dir = {:?}\n\n\
                 [workers]\n\
                 dispatch_deadline_ms = 5000\n\
                 heartbeat_interval_ms = 2500\n\
                 heartbeat_grace_ms = 10000\n\
                 max_workers = 4\n\n\
                 [api]\nbind = \"127.0.0.1:0\"\n\
                 [api.auth]\ntype = \"disabled\"\n",
                ctrl_data.display().to_string(),
            ),
        )
        .expect("write ctrl config");
        let ctrl_notify = dir.path().join(format!("ctrl-{i}.notify.sock"));
        assert_immediate_sigterm_exits_cleanly(
            &format!("kata-control[{i}]"),
            &control_bin,
            &["serve", "--config", ctrl_cfg.to_str().unwrap()],
            &[],
            "KATA_CONTROL_LISTENING=",
            &ctrl_notify,
        )
        .await;
    }
}
