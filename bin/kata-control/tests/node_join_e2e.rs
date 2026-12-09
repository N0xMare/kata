//! End-to-end integration test exercising the real `kata-control` binary:
//! 1. Starts `kata-control serve --node-session-listen 127.0.0.1:0`.
//! 2. Runs `kata-control node join-token --config ... --name remote-1 --control-url ws://... --json`.
//! 3. Verifies tamper & expiration refusal locally against the minted signed token.
//! 4. Enrolls live against the running `kata-control serve` over WebSocket,
//!    asserts `KATA_NODE_ENROLLED=` and `kata-control node list` confirms durable admission.
//! 5. Confirms single-use token replay is refused by the live server.
//! 6. Connects over WebSocket with mutual-Ed25519 `Hello`/`Welcome` and asserts
//!    `KATA_NODE_CONNECTED=` on `kata-control`'s stderr.

use std::process::Stdio;
use std::time::Duration;

use kata_crypto::SigningKey;
use kata_node_session::{
    HelloMode, NodeIsolationClass, NodeSessionClientConfig, RemoteNodeClient, SignedJoinToken,
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

#[tokio::test]
async fn kata_control_node_join_token_enrolls_and_handshakes_against_live_server() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let config_path = dir.path().join("kata.toml");
    std::fs::write(
        &config_path,
        format!(
            "[node]\nid = \"control-join-e2e\"\ndata_dir = {:?}\n\n\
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
    .expect("write kata.toml");

    let bin = env!("CARGO_BIN_EXE_kata-control");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--config",
            config_path.to_str().unwrap(),
            "--node-session-listen",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control serve");

    let stderr = child.stderr.take().expect("stderr pipe");
    let mut lines = BufReader::new(stderr).lines();
    let (ws_addr, _api_addr) = tokio::time::timeout(Duration::from_secs(20), async {
        let mut ws = None;
        let mut api = None;
        let mut seen = Vec::new();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(a) = line.strip_prefix("KATA_NODE_SESSION_LISTENING=") {
                ws = Some(a.trim().to_owned());
            }
            if let Some(a) = line.strip_prefix("KATA_CONTROL_LISTENING=") {
                api = Some(a.trim().to_owned());
            }
            seen.push(line);
            if let (Some(w), Some(a)) = (&ws, &api) {
                return (w.clone(), a.clone());
            }
        }
        panic!(
            "kata-control exited before listening; stderr:\n{}",
            seen.join("\n")
        );
    })
    .await
    .expect("timed out waiting for kata-control listeners");

    let ws_url = format!("ws://{ws_addr}");

    // Mint a signed join token via the real `kata-control node join-token` CLI.
    let token_out = std::process::Command::new(bin)
        .args([
            "node",
            "join-token",
            "--config",
            config_path.to_str().unwrap(),
            "--name",
            "remote-node-1",
            "--control-url",
            &ws_url,
            "--slots",
            "4",
            "--ttl-secs",
            "300",
            "--json",
        ])
        .output()
        .expect("run kata-control node join-token");
    assert!(
        token_out.status.success(),
        "node join-token failed: {}",
        String::from_utf8_lossy(&token_out.stderr)
    );
    let minted_json: serde_json::Value =
        serde_json::from_slice(&token_out.stdout).expect("parse join-token json");
    let raw_token = minted_json["token"].as_str().expect("token string");
    assert!(raw_token.starts_with("kata-join-v1."));

    let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
    let (signed, pinned_control_vk) =
        SignedJoinToken::decode_and_verify(raw_token, now).expect("verify minted token");
    assert_eq!(signed.payload.node_name, "remote-node-1");
    assert_eq!(signed.payload.slots, 4);

    // Tampered token refused fail-closed.
    let mut tampered = signed.clone();
    tampered.payload.node_name = "hijacked".to_owned();
    let tampered_raw = tampered.encode().unwrap();
    assert!(SignedJoinToken::decode_and_verify(&tampered_raw, now).is_err());

    // Expired token refused fail-closed.
    assert!(
        SignedJoinToken::decode_and_verify(raw_token, signed.payload.expires_at_unix + 1).is_err()
    );

    // Enroll live against the running `kata-control serve`.
    let node_sk = SigningKey::from_seed([0x5A; 32]);
    let accepted = RemoteNodeClient::enroll(
        &signed.payload.control_url,
        &pinned_control_vk,
        &node_sk,
        &signed.payload.token_id,
        &signed.payload.secret_hex,
        kata_release_digest::RELEASE_ID,
    )
    .await
    .expect("live enroll against kata-control serve");
    assert_eq!(accepted.payload.node_name, "remote-node-1");
    assert_eq!(accepted.payload.slots, 4);

    // Confirm `KATA_NODE_ENROLLED=` emitted by live `kata-control serve`.
    let enrolled_marker = format!(
        "KATA_NODE_ENROLLED={}:remote-node-1",
        accepted.payload.node_id
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(line)) = lines.next_line().await {
            if line.contains(&enrolled_marker) {
                return;
            }
        }
        panic!("missing {enrolled_marker} on kata-control stderr");
    })
    .await
    .expect("timed out waiting for KATA_NODE_ENROLLED");

    // Verify `kata-control node list` sees the admitted node in `admission.db`.
    let list_out = std::process::Command::new(bin)
        .args(["node", "list", "--config", config_path.to_str().unwrap()])
        .output()
        .expect("run kata-control node list");
    assert!(list_out.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&list_out.stdout).expect("parse list");
    let nodes = listed.as_array().expect("array");
    assert!(
        nodes.iter().any(|n| {
            n["node_id"] == accepted.payload.node_id
                && n["node_name"] == "remote-node-1"
                && n["state"] == "admitted"
        }),
        "admitted node missing from node list: {listed}"
    );

    // Replaying the same single-use token is refused by the live server.
    let replay_sk = SigningKey::from_seed([0x5B; 32]);
    let replay_err = RemoteNodeClient::enroll(
        &signed.payload.control_url,
        &pinned_control_vk,
        &replay_sk,
        &signed.payload.token_id,
        &signed.payload.secret_hex,
        kata_release_digest::RELEASE_ID,
    )
    .await
    .expect_err("replayed join token must be refused");
    assert!(
        replay_err.to_string().contains("already consumed"),
        "unexpected replay err: {replay_err}"
    );

    // Complete a live mutual-Ed25519 Hello/Welcome handshake against the running `kata-control serve`.
    let _client = RemoteNodeClient::connect(NodeSessionClientConfig {
        control_ws_url: ws_url,
        pinned_control_key: pinned_control_vk,
        node_signing_key: node_sk,
        generation: 1,
        incarnation: 1,
        release: kata_release_digest::RELEASE_ID.to_owned(),
        executor_term_hex: "cc".repeat(32),
        isolation_class: NodeIsolationClass::Oci,
        availability: kata_node_session::NodeAvailability::AlwaysOn,
        suspend_window_ms: 0,
        containment_certified: true,
        subtree_clean: true,
        slots: 2,
        prior_intake: Vec::new(),
        mode: HelloMode::Hello,
    })
    .await
    .expect("newly joined node connects to live kata-control");

    let connected_marker = format!(
        "KATA_NODE_CONNECTED={}:remote-node-1",
        accepted.payload.node_id
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(line)) = lines.next_line().await {
            if line.contains(&connected_marker) {
                return;
            }
        }
        panic!("missing {connected_marker} on kata-control stderr");
    })
    .await
    .expect("timed out waiting for KATA_NODE_CONNECTED");

    let _ = child.kill().await;
    let _ = child.wait().await;
}

#[test]
fn kata_control_node_join_token_out_writes_owner_only_0600_atomically() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    let config_path = dir.path().join("kata.toml");
    std::fs::write(
        &config_path,
        format!(
            "[node]\nid = \"control-join-out-test\"\ndata_dir = {:?}\n\n\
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
    .expect("write kata.toml");

    let out_dir = dir.path().join("tokens");
    let out_path = out_dir.join("worker-1.token");
    let bin = env!("CARGO_BIN_EXE_kata-control");
    let output = std::process::Command::new(bin)
        .args([
            "node",
            "join-token",
            "--config",
            config_path.to_str().unwrap(),
            "--name",
            "worker-out-1",
            "--control-url",
            "ws://127.0.0.1:9443",
            "--slots",
            "2",
            "--out",
            out_path.to_str().unwrap(),
        ])
        .output()
        .expect("run kata-control node join-token --out");
    assert!(
        output.status.success(),
        "join-token --out failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "stdout should be empty when --out is specified"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&out_path)
            .expect("stat token file")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "join-token --out file must have 0600 mode");
    }

    // No temp files left behind in out_dir.
    let entries: Vec<_> = std::fs::read_dir(&out_dir)
        .expect("read out_dir")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["worker-1.token".to_owned()]);

    let raw = std::fs::read_to_string(&out_path).expect("read written token");
    let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
    let (signed, _vk) =
        SignedJoinToken::decode_and_verify(raw.trim(), now).expect("written token verifies");
    assert_eq!(signed.payload.node_name, "worker-out-1");
    assert_eq!(signed.payload.slots, 2);
}
