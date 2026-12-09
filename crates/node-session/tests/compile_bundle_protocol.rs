//! Digest-verified Starlark `CompileBundle` / `BundleCompiled` wire protocol
//! and WebSocket transport tests (ADR 0009 Part 2).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use kata_crypto::SigningKey;
use kata_node_session::{
    CompileBundleRequest, CompileBundleResult, ControlSessionConfig, ControlToNodeFrame, HelloMode,
    JOIN_TOKEN_TTL_SECS, MAX_COMPILE_BUNDLE_TOTAL_BYTES, NodeAvailability, NodeIsolationClass,
    NodeRegistry, NodeSessionClientConfig, NodeToControlFrame, RemoteNodeClient,
    RemoteNodeSessionServer, compute_bundle_digest, compute_bundle_digest_full,
    validate_compile_bundle,
};

#[test]
fn compute_bundle_digest_is_deterministic_and_validate_refuses_tampering_and_bad_paths() {
    let mut files = BTreeMap::new();
    files.insert("helpers/a.star".to_owned(), "x = 1\n".to_owned());
    files.insert("main.star".to_owned(), "y = 2\n".to_owned());

    let digest = compute_bundle_digest(&files, "main.star");
    assert_eq!(digest.len(), 64);
    assert_eq!(digest, compute_bundle_digest(&files, "main.star"));
    validate_compile_bundle(&files, "main.star", &digest).expect("valid bundle passes");

    // Tampered digest refused.
    let err = validate_compile_bundle(&files, "main.star", &"00".repeat(32))
        .expect_err("wrong digest must refuse");
    assert!(err.contains("bundle_digest_mismatch"), "got: {err}");

    // Path traversal refused.
    let mut bad_trav = BTreeMap::new();
    bad_trav.insert("../escape.star".to_owned(), "x = 1\n".to_owned());
    let bad_digest = compute_bundle_digest(&bad_trav, "../escape.star");
    let err = validate_compile_bundle(&bad_trav, "../escape.star", &bad_digest)
        .expect_err("traversal must refuse");
    assert!(err.contains("bundle_invalid_path"), "got: {err}");

    // Absolute path refused.
    let mut bad_abs = BTreeMap::new();
    bad_abs.insert("/etc/passwd".to_owned(), "x = 1\n".to_owned());
    let abs_digest = compute_bundle_digest(&bad_abs, "/etc/passwd");
    let err = validate_compile_bundle(&bad_abs, "/etc/passwd", &abs_digest)
        .expect_err("absolute path must refuse");
    assert!(err.contains("bundle_invalid_path"), "got: {err}");

    // NUL byte in path or content refused.
    let mut bad_nul = BTreeMap::new();
    bad_nul.insert("main.star".to_owned(), "bad\0nul".to_owned());
    let nul_digest = compute_bundle_digest(&bad_nul, "main.star");
    let err = validate_compile_bundle(&bad_nul, "main.star", &nul_digest)
        .expect_err("NUL byte must refuse");
    assert!(err.contains("NUL"), "got: {err}");

    // Oversized > 4 MiB refused.
    let mut huge = BTreeMap::new();
    huge.insert(
        "main.star".to_owned(),
        "a".repeat(MAX_COMPILE_BUNDLE_TOTAL_BYTES + 1),
    );
    let huge_digest = compute_bundle_digest(&huge, "main.star");
    let err = validate_compile_bundle(&huge, "main.star", &huge_digest)
        .expect_err("oversized bundle must refuse");
    assert!(err.contains("bundle_total_bytes_exceeded"), "got: {err}");
}

#[test]
fn compile_bundle_frames_roundtrip_json_wire_tags() {
    let mut files = BTreeMap::new();
    files.insert(
        "main.star".to_owned(),
        "workflow(\"x\", root=[])\n".to_owned(),
    );
    let digest = compute_bundle_digest(&files, "main.star");

    let req_frame = ControlToNodeFrame::CompileBundle {
        request_id: "req-1".to_owned(),
        bundle_digest_hex: digest.clone(),
        source_files: files,
        entry_file: "main.star".to_owned(),
        inputs_json: serde_json::json!({"env": "ci"}),
        subworkflows: BTreeMap::new(),
        expected_program_hash: None,
        deployment_facts_json: None,
    };
    let encoded = serde_json::to_string(&req_frame).unwrap();
    assert!(encoded.contains("\"frame\":\"compile_bundle\""));
    assert!(!encoded.contains("subworkflows"));
    assert!(!encoded.contains("expected_program_hash"));
    assert!(!encoded.contains("deployment_facts_json"));
    let decoded: ControlToNodeFrame = serde_json::from_str(&encoded).unwrap();
    assert!(matches!(
        decoded,
        ControlToNodeFrame::CompileBundle { ref request_id, .. } if request_id == "req-1"
    ));

    let resp_frame = NodeToControlFrame::BundleCompiled {
        request_id: "req-1".to_owned(),
        bundle_digest_hex: digest,
        program_digest_hex: Some("aa".repeat(32)),
        program_json: Some("{}".to_owned()),
        error: None,
        signature_hex: Some("bb".repeat(64)),
    };
    let encoded_resp = serde_json::to_string(&resp_frame).unwrap();
    assert!(encoded_resp.contains("\"frame\":\"bundle_compiled\""));
    assert!(encoded_resp.contains("\"signature_hex\":"));
    let decoded_resp: NodeToControlFrame = serde_json::from_str(&encoded_resp).unwrap();
    assert!(matches!(
        decoded_resp,
        NodeToControlFrame::BundleCompiled {
            ref request_id,
            error: None,
            signature_hex: Some(_),
            ..
        } if request_id == "req-1"
    ));
}

#[tokio::test]
async fn compile_bundle_roundtrips_over_live_node_session_websocket() {
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(NodeRegistry::open(dir.path().join("admission.db")).unwrap());
    let control_sk = SigningKey::from_seed([0x71; 32]);
    let node_sk = SigningKey::from_seed([0x72; 32]);

    let token = registry
        .create_join_token(
            "eval-node",
            2,
            &control_sk.verifying_key(),
            None,
            None,
            1_700_000_000,
            JOIN_TOKEN_TTL_SECS,
        )
        .unwrap();
    registry
        .admit_node(
            &token.token_id,
            &token.secret_hex,
            &node_sk.verifying_key(),
            1_700_000_001,
        )
        .unwrap();

    let server = Arc::new(
        RemoteNodeSessionServer::bind(
            "127.0.0.1:0",
            Arc::clone(&registry),
            ControlSessionConfig {
                control_signing_key: control_sk.clone(),
                control_incarnation: 1,
                control_generation: 1,
                expected_release: "0.0.2-test".to_owned(),
                expected_executor_term_hex: None,
                lease_ttl_ms: 20_000,
                renew_interval_ms: 5_000,
                kill_bound_ms: 200,
                settlement_slack_ms: 200,
            },
        )
        .await
        .unwrap(),
    );

    let accept_task = tokio::spawn({
        let s = Arc::clone(&server);
        async move { s.accept_one().await.unwrap() }
    });

    let verifying_key = node_sk.verifying_key();
    let responder_sk = node_sk.clone();

    let client = Arc::new(
        RemoteNodeClient::connect(NodeSessionClientConfig {
            control_ws_url: server.ws_url(),
            node_signing_key: node_sk,
            pinned_control_key: control_sk.verifying_key(),
            generation: 1,
            incarnation: 1,
            release: "0.0.2-test".to_owned(),
            executor_term_hex: "cc".repeat(32),
            isolation_class: NodeIsolationClass::Oci,
            availability: NodeAvailability::AlwaysOn,
            suspend_window_ms: 0,
            containment_certified: true,
            subtree_clean: true,
            slots: 2,
            prior_intake: Vec::new(),
            mode: HelloMode::Hello,
        })
        .await
        .unwrap(),
    );

    let session = accept_task.await.unwrap();

    let mut files = BTreeMap::new();
    files.insert("demo.star".to_owned(), "x = 1\n".to_owned());
    files.insert("sub/child.star".to_owned(), "y = 2\n".to_owned());
    let mut subworkflows = BTreeMap::new();
    subworkflows.insert("child".to_owned(), "sub/child.star".to_owned());
    let expected_hash = "ab".repeat(32);
    let facts_json = "{\"schema_version\":1}".to_owned();
    let digest = compute_bundle_digest_full(
        &files,
        "demo.star",
        &subworkflows,
        Some(&expected_hash),
        Some(&facts_json),
    );

    let responder_client = Arc::clone(&client);
    let expected_hash_for_responder = expected_hash.clone();
    let facts_for_responder = facts_json.clone();
    let responder = tokio::spawn(async move {
        let req = responder_client.recv_compile_request().await.unwrap();
        assert_eq!(req.request_id, "compile-42");
        assert_eq!(req.entry_file, "demo.star");
        assert_eq!(
            req.subworkflows.get("child").map(String::as_str),
            Some("sub/child.star")
        );
        assert_eq!(
            req.expected_program_hash.as_deref(),
            Some(expected_hash_for_responder.as_str())
        );
        assert_eq!(
            req.deployment_facts_json.as_deref(),
            Some(facts_for_responder.as_str())
        );
        let mut reply = CompileBundleResult {
            request_id: req.request_id,
            bundle_digest_hex: req.bundle_digest_hex,
            program_digest_hex: Some("ee".repeat(32)),
            program_json: Some("{\"ok\":true}".to_owned()),
            error: None,
            signature_hex: None,
        };
        reply.sign(&responder_sk);
        responder_client.send_bundle_compiled(reply).await.unwrap();
    });

    let result = session
        .transport
        .compile_bundle(CompileBundleRequest {
            request_id: "compile-42".to_owned(),
            bundle_digest_hex: digest.clone(),
            source_files: files,
            entry_file: "demo.star".to_owned(),
            inputs_json: serde_json::json!({}),
            subworkflows,
            expected_program_hash: Some(expected_hash),
            deployment_facts_json: Some(facts_json),
        })
        .await
        .unwrap();

    responder.await.unwrap();
    kata_transport::WorkerSideTransport::shutdown(client.as_ref())
        .await
        .unwrap();
    assert_eq!(result.request_id, "compile-42");
    assert_eq!(result.bundle_digest_hex, digest);
    assert_eq!(
        result.program_digest_hex.as_deref(),
        Some(&*"ee".repeat(32))
    );
    assert_eq!(result.error, None);
    result
        .verify_signature(&verifying_key)
        .expect("signed BundleCompiled must verify against node key");
}

#[test]
fn worker_control_steer_wire_json_matches_control_do_edge_format() {
    use kata_node_session::protocol::ControlToNodeFrame;
    use kata_transport::WorkerControl;

    let edge_json = r#"{"frame":"control","kind":"steer","data":{"attempt_id":"att-1","seq":2,"guidance":"keep tests deterministic"}}"#;
    let decoded: ControlToNodeFrame =
        serde_json::from_str(edge_json).expect("ControlDO WorkerControl::Steer JSON must parse");
    match decoded {
        ControlToNodeFrame::Control(WorkerControl::Steer {
            attempt_id,
            seq,
            guidance,
        }) => {
            assert_eq!(attempt_id, "att-1");
            assert_eq!(seq, 2);
            assert_eq!(guidance, "keep tests deterministic");
        }
        other => panic!("expected Control(Steer), got {other:?}"),
    }

    let roundtrip = serde_json::to_value(ControlToNodeFrame::Control(WorkerControl::Steer {
        attempt_id: "att-1".to_owned(),
        seq: 2,
        guidance: "keep tests deterministic".to_owned(),
    }))
    .unwrap();
    assert_eq!(
        roundtrip,
        serde_json::json!({
            "frame": "control",
            "kind": "steer",
            "data": {
                "attempt_id": "att-1",
                "seq": 2,
                "guidance": "keep tests deterministic"
            }
        })
    );
}
