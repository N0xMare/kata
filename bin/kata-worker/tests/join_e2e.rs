//! End-to-end integration tests for `kata-worker join <token>`.
//!
//! Spawns a real `RemoteNodeSessionServer` backed by a SQLite `NodeRegistry`,
//! executes the compiled `kata-worker` binary (`CARGO_BIN_EXE_kata-worker`),
//! verifies fail-closed refusal on malformed/tampered/expired/replayed tokens,
//! verifies `0700`/`0600` file permissions and `node.toml`/`node.env`/`kata-worker.service`
//! contents, confirms durable admission via a second `NodeRegistry::open` handle,
//! and completes a real mutual-Ed25519 `RemoteNodeClient::connect` handshake
//! using the joined node's written identity files.

use std::process::Command;
use std::sync::Arc;

use kata_crypto::SigningKey;
use kata_node_session::{
    ControlSessionConfig, HelloMode, IncomingNodeStream, NodeIsolationClass, NodeRegistry,
    NodeSessionClientConfig, RemoteNodeClient, RemoteNodeSessionServer, SignedJoinToken,
    SignedJoinTokenParams,
};
use kata_worker_bin::join::{JoinMode, JoinReport, JoinedNodeConfig};

fn now_unix() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0)
}

#[tokio::test]
async fn kata_worker_join_cli_refuses_bad_tokens_enrolls_live_and_completes_handshake() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("admission.db");
    let registry = Arc::new(NodeRegistry::open(&db_path).expect("open registry"));
    let control_sk = SigningKey::from_seed([0x31; 32]);

    let server = Arc::new(
        RemoteNodeSessionServer::bind(
            "127.0.0.1:0",
            Arc::clone(&registry),
            ControlSessionConfig {
                control_signing_key: control_sk.clone(),
                control_incarnation: 1,
                control_generation: 1,
                expected_release: kata_release_digest::RELEASE_ID.to_owned(),
                expected_executor_term_hex: None,
                lease_ttl_ms: 20_000,
                renew_interval_ms: 5_000,
                kill_bound_ms: 500,
                settlement_slack_ms: 500,
            },
        )
        .await
        .expect("bind session server"),
    );
    let ws_url = format!("ws://{}", server.local_addr());

    let srv = Arc::clone(&server);
    let server_task = tokio::spawn(async move {
        let mut sessions = Vec::new();
        // Expect: (1) user-mode enroll ok, (2) fresh-dir replay refused,
        // (3) existing-dir rejected enroll refused, (4) Hello ok, (5) system-mode enroll ok.
        for _ in 0..5 {
            let stream = srv.accept_tcp().await.expect("accept tcp");
            if let Ok(IncomingNodeStream::Session(sess)) = srv.accept_or_enroll_stream(stream).await
            {
                sessions.push(sess);
            }
        }
        sessions
    });

    let bin = env!("CARGO_BIN_EXE_kata-worker");
    let now = now_unix();

    // 1. Malformed token is refused BEFORE touching --data-dir.
    let bad_dir = dir.path().join("malformed-data");
    let out = Command::new(bin)
        .args([
            "join",
            "not-a-valid-token",
            "--data-dir",
            bad_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run kata-worker join malformed");
    assert!(!out.status.success(), "malformed token must fail");
    assert!(
        !bad_dir.exists(),
        "malformed token must not create --data-dir"
    );

    // 2. Tampered token is refused BEFORE touching --data-dir.
    let valid_token = SignedJoinToken::mint_and_sign(
        &registry,
        &control_sk,
        SignedJoinTokenParams {
            node_name: "edge-gpu-1".to_owned(),
            node_id: None,
            slots: 4,
            control_url: ws_url.clone(),
            content_plane_url: Some("https://content.example.test".to_owned()),
            gateway_url: Some("https://gw.example.test".to_owned()),
            gateway_key: None,
            r2_endpoint: Some("https://acct.r2.cloudflarestorage.com".to_owned()),
            r2_bucket: Some("kata-erofs".to_owned()),
            ttl_secs: 600,
        },
        now,
    )
    .expect("mint token");
    let mut tampered = valid_token.clone();
    tampered.payload.slots = 99;
    let tampered_encoded = tampered.encode().expect("encode tampered");
    let tampered_dir = dir.path().join("tampered-data");
    let out = Command::new(bin)
        .args([
            "join",
            &tampered_encoded,
            "--data-dir",
            tampered_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run kata-worker join tampered");
    assert!(!out.status.success(), "tampered token must fail");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("signature verification failed"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !tampered_dir.exists(),
        "tampered token must not create --data-dir"
    );

    // 3. Expired token is refused BEFORE touching --data-dir.
    let expired_token = SignedJoinToken::mint_and_sign(
        &registry,
        &control_sk,
        SignedJoinTokenParams {
            node_name: "expired-node".to_owned(),
            node_id: None,
            slots: 2,
            control_url: ws_url.clone(),
            content_plane_url: None,
            gateway_url: None,
            gateway_key: None,
            r2_endpoint: None,
            r2_bucket: None,
            ttl_secs: 10,
        },
        now.saturating_sub(3600),
    )
    .expect("mint expired token");
    let expired_encoded = expired_token.encode().expect("encode expired");
    let expired_dir = dir.path().join("expired-data");
    let out = Command::new(bin)
        .args([
            "join",
            &expired_encoded,
            "--data-dir",
            expired_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run kata-worker join expired");
    assert!(!out.status.success(), "expired token must fail");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("expired"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !expired_dir.exists(),
        "expired token must not create --data-dir"
    );

    // 4. Real live `kata-worker join <token>` succeeds, writes 0600 keypair & config,
    //    and admits the node durably in `admission.db`.
    let encoded_valid = valid_token.encode().expect("encode valid");
    let node_data = dir.path().join("worker-node");
    let bin_path = bin.to_owned();
    let encoded_clone = encoded_valid.clone();
    let node_data_clone = node_data.clone();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(&bin_path)
            .args([
                "join",
                &encoded_clone,
                "--data-dir",
                node_data_clone.to_str().unwrap(),
                "--slots",
                "2",
                "--mode",
                "user",
                "--format",
                "json",
            ])
            .output()
            .expect("run kata-worker join valid")
    })
    .await
    .expect("join blocking task");
    assert!(
        out.status.success(),
        "valid join failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let report: JoinReport = serde_json::from_slice(&out.stdout).expect("parse JoinReport JSON");
    assert_eq!(report.node_name, "edge-gpu-1");
    assert_eq!(report.slots, 2);
    assert_eq!(report.granted_slots, 4);
    assert_eq!(report.mode, JoinMode::User);
    assert_eq!(report.control_url, ws_url);

    // Verify owner-only permissions on unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let key_mode = std::fs::metadata(node_data.join("identity/node.ed25519.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600, "node key must be 0600");
        let cfg_mode = std::fs::metadata(&report.config_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cfg_mode, 0o600, "node.toml must be 0600");
        let env_mode = std::fs::metadata(&report.env_file_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(env_mode, 0o600, "node.env must be 0600");
    }

    let persisted_cfg: JoinedNodeConfig =
        toml::from_str(&std::fs::read_to_string(&report.config_path).unwrap())
            .expect("parse written node.toml");
    assert_eq!(persisted_cfg.node_id, report.node_id);
    assert_eq!(persisted_cfg.slots, 2);
    assert_eq!(
        persisted_cfg.content_plane_url.as_deref(),
        Some("https://content.example.test")
    );
    assert_eq!(persisted_cfg.r2_bucket.as_deref(), Some("kata-erofs"));

    let unit_text = std::fs::read_to_string(&report.service_unit_path).unwrap();
    assert!(unit_text.contains("WantedBy=default.target"));
    assert!(unit_text.contains("EnvironmentFile="));

    // Verify durable admission via a SECOND independent SQLite handle.
    let second_registry = NodeRegistry::open(&db_path).expect("second registry handle");
    let admitted = second_registry
        .list_nodes()
        .expect("list nodes")
        .into_iter()
        .find(|n| n.node_id == report.node_id)
        .expect("joined node must exist in admission.db");
    assert_eq!(admitted.public_key_hex, report.node_pubkey);
    assert_eq!(admitted.slots, 4);

    // 5. Replaying the exact same single-use token is refused by the live server.
    let replay_dir = dir.path().join("replay-node");
    let bin_path = bin.to_owned();
    let encoded_clone = encoded_valid.clone();
    let replay_dir_clone = replay_dir.clone();
    let replay_out = tokio::task::spawn_blocking(move || {
        Command::new(&bin_path)
            .args([
                "join",
                &encoded_clone,
                "--data-dir",
                replay_dir_clone.to_str().unwrap(),
            ])
            .output()
            .expect("run replay join")
    })
    .await
    .expect("replay blocking task");
    assert!(!replay_out.status.success(), "replayed token must fail");
    assert!(
        String::from_utf8_lossy(&replay_out.stderr).contains("already consumed"),
        "stderr={}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    assert!(
        !replay_dir.exists(),
        "rejected/replayed enroll must not create --data-dir or partial key files"
    );

    // 5b. A failed/rejected enroll targeting an EXISTING --data-dir (even with a
    //     different control pubkey in the token) MUST NOT overwrite control.ed25519.pub,
    //     node.ed25519.key, node.toml, or node.env.
    let orig_control_pub =
        std::fs::read(node_data.join("identity/control.ed25519.pub")).expect("read control pub");
    let orig_node_key =
        std::fs::read(node_data.join("identity/node.ed25519.key")).expect("read node key");
    let orig_node_toml = std::fs::read(&report.config_path).expect("read node.toml");
    let orig_node_env = std::fs::read(&report.env_file_path).expect("read node.env");

    let rogue_control_sk = SigningKey::from_seed([0x99; 32]);
    let rogue_registry = NodeRegistry::open(dir.path().join("rogue.db")).expect("rogue registry");
    let rogue_token = SignedJoinToken::mint_and_sign(
        &rogue_registry,
        &rogue_control_sk,
        SignedJoinTokenParams {
            node_name: "edge-gpu-1".to_owned(),
            node_id: None,
            slots: 4,
            control_url: ws_url.clone(),
            content_plane_url: None,
            gateway_url: None,
            gateway_key: None,
            r2_endpoint: None,
            r2_bucket: None,
            ttl_secs: 600,
        },
        now,
    )
    .expect("mint rogue token");
    let rogue_encoded = rogue_token.encode().expect("encode rogue token");
    let bin_path = bin.to_owned();
    let existing_dir = node_data.clone();
    let rogue_out = tokio::task::spawn_blocking(move || {
        Command::new(&bin_path)
            .args([
                "join",
                &rogue_encoded,
                "--data-dir",
                existing_dir.to_str().unwrap(),
            ])
            .output()
            .expect("run rejected join on existing dir")
    })
    .await
    .expect("rogue join blocking task");
    assert!(
        !rogue_out.status.success(),
        "enroll with unknown token against existing dir must fail"
    );
    assert_eq!(
        std::fs::read(node_data.join("identity/control.ed25519.pub")).unwrap(),
        orig_control_pub,
        "failed enroll must not overwrite existing control.ed25519.pub"
    );
    assert_eq!(
        std::fs::read(node_data.join("identity/node.ed25519.key")).unwrap(),
        orig_node_key,
        "failed enroll must not mutate existing node.ed25519.key"
    );
    assert_eq!(
        std::fs::read(&report.config_path).unwrap(),
        orig_node_toml,
        "failed enroll must not mutate existing node.toml"
    );
    assert_eq!(
        std::fs::read(&report.env_file_path).unwrap(),
        orig_node_env,
        "failed enroll must not mutate existing node.env"
    );

    // 6. Immediately connect using the written keypair + pinned control pubkey and verify Hello/Welcome!
    let loaded_sk = kata_worker::remote_node::load_or_create_node_key(&persisted_cfg.node_key_file)
        .expect("load written node key");
    let pinned_control = kata_worker::remote_node::parse_verifying_key_or_file(
        persisted_cfg.control_pubkey_file.to_str().unwrap(),
    )
    .expect("load written control pubkey");
    let client = RemoteNodeClient::connect(NodeSessionClientConfig {
        control_ws_url: persisted_cfg.control_url.clone(),
        pinned_control_key: pinned_control,
        node_signing_key: loaded_sk,
        generation: 1,
        incarnation: 1,
        release: kata_release_digest::RELEASE_ID.to_owned(),
        executor_term_hex: "bb".repeat(32),
        isolation_class: NodeIsolationClass::Oci,
        availability: kata_node_session::NodeAvailability::AlwaysOn,
        suspend_window_ms: 0,
        containment_certified: true,
        subtree_clean: true,
        slots: persisted_cfg.slots,
        prior_intake: Vec::new(),
        mode: HelloMode::Hello,
    })
    .await
    .expect("joined node completes live Hello/Welcome handshake");
    assert_eq!(client.welcome().payload.node_id, report.node_id);

    // 7. System-mode join via `--token-file` writes `WantedBy=multi-user.target`.
    let sys_token = SignedJoinToken::mint_and_sign(
        &registry,
        &control_sk,
        SignedJoinTokenParams {
            node_name: "sys-worker-1".to_owned(),
            node_id: None,
            slots: 2,
            control_url: ws_url.clone(),
            content_plane_url: None,
            gateway_url: None,
            gateway_key: None,
            r2_endpoint: None,
            r2_bucket: None,
            ttl_secs: 600,
        },
        now,
    )
    .expect("mint sys token");
    let token_file = dir.path().join("sys.token");
    std::fs::write(&token_file, sys_token.encode().unwrap()).unwrap();
    let sys_dir = dir.path().join("sys-node");
    let bin_path = bin.to_owned();
    let sys_dir_clone = sys_dir.clone();
    let sys_out = tokio::task::spawn_blocking(move || {
        Command::new(&bin_path)
            .args([
                "join",
                "--token-file",
                token_file.to_str().unwrap(),
                "--data-dir",
                sys_dir_clone.to_str().unwrap(),
                "--mode",
                "system",
                "--format",
                "json",
            ])
            .output()
            .expect("run system join")
    })
    .await
    .expect("sys join task");
    assert!(
        sys_out.status.success(),
        "system join failed: {}",
        String::from_utf8_lossy(&sys_out.stderr)
    );
    let sys_unit = std::fs::read_to_string(sys_dir.join("kata-worker.service")).unwrap();
    assert!(sys_unit.contains("WantedBy=multi-user.target"));

    let sessions = server_task.await.expect("server task finished");
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].node.node_id, report.node_id);
    assert_eq!(sessions[0].slots, 2);
}
