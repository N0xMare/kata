//! End-to-end tests for the Remote Node Session protocol (ADR 0003 S2, ADR 0005 Layer 3).

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

use kata_crypto::SigningKey;
use kata_node_session::enrollment::{JOIN_TOKEN_TTL_SECS, NodeRegistry, SessionError};
use kata_node_session::intake::{
    IntakeEntry, IntakeRecordState, NodeIntakeJournal, SettlementVerdict,
};
use kata_node_session::protocol::{
    HelloMode, MAX_SUSPEND_WINDOW_MS, NodeAvailability, SettledAttempt,
};
use kata_node_session::ws_transport::{
    ControlSessionConfig, NodeSessionClientConfig, PriorOpenAttempt, RemoteNodeClient,
    RemoteNodeSessionServer,
};
use kata_transport::transport::{WorkerSideTransport as _, WorkerTransport as _};
use kata_transport::types::{HeartbeatPayload, WorkerControl, WorkerMessage};

fn test_control_config(
    control_sk: SigningKey,
    control_gen: u64,
    control_inc: u64,
) -> ControlSessionConfig {
    ControlSessionConfig {
        control_signing_key: control_sk,
        control_incarnation: control_inc,
        control_generation: control_gen,
        expected_release: "0.0.1".to_owned(),
        expected_executor_term_hex: Some("ab".repeat(32)),
        lease_ttl_ms: 4_000,
        renew_interval_ms: 40,
        kill_bound_ms: 200,
        settlement_slack_ms: 500,
    }
}

fn base_client_config(
    ws_url: String,
    node_sk: SigningKey,
    pinned_control_key: kata_crypto::VerifyingKey,
) -> NodeSessionClientConfig {
    NodeSessionClientConfig {
        control_ws_url: ws_url,
        node_signing_key: node_sk,
        pinned_control_key,
        generation: 1,
        incarnation: 1,
        release: "0.0.1".to_owned(),
        executor_term_hex: "ab".repeat(32),
        isolation_class: kata_node_session::NodeIsolationClass::Oci,
        availability: NodeAvailability::AlwaysOn,
        suspend_window_ms: 0,
        containment_certified: true,
        subtree_clean: true,
        slots: 4,
        prior_intake: Vec::new(),
        mode: HelloMode::Hello,
    }
}

#[tokio::test]
async fn outbound_ws_session_mutually_authenticates_renews_leases_and_carries_frames() {
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(NodeRegistry::open(dir.path().join("nodes.db")).unwrap());
    let control_sk = SigningKey::from_seed([1u8; 32]);
    let node_sk = SigningKey::from_seed([2u8; 32]);

    let token = registry
        .create_join_token(
            "nix-node-1",
            4,
            &control_sk.verifying_key(),
            None,
            None,
            1_700_000_000,
            JOIN_TOKEN_TTL_SECS,
        )
        .unwrap();
    let admitted = registry
        .admit_node(
            &token.token_id,
            &token.secret_hex,
            &node_sk.verifying_key(),
            1_700_000_005,
        )
        .unwrap();

    let server = Arc::new(
        RemoteNodeSessionServer::bind(
            "127.0.0.1:0",
            Arc::clone(&registry),
            test_control_config(control_sk.clone(), 1, 1),
        )
        .await
        .unwrap(),
    );

    let srv = Arc::clone(&server);
    let accept_task = tokio::spawn(async move { srv.accept_one().await.unwrap() });

    let client = RemoteNodeClient::connect(base_client_config(
        server.ws_url(),
        node_sk.clone(),
        control_sk.verifying_key(),
    ))
    .await
    .unwrap();

    let connected = accept_task.await.unwrap();
    assert_eq!(connected.node.node_id, admitted.node_id);
    assert_eq!(connected.slots, 4);
    assert_eq!(connected.transport.kind(), "remote_ws");
    assert_eq!(connected.transport.peer_pid(), None);
    assert!(connected.transport.is_alive());
    assert!(client.is_alive());

    // 1. Observe monotonic CLOCK_BOOTTIME lease renewal arriving on the watch channel.
    let initial_deadline = client.current_lease_deadline_ns();
    let mut lease_rx = client.subscribe_lease_deadlines();
    tokio::time::timeout(Duration::from_secs(2), lease_rx.changed())
        .await
        .expect("lease renewal must advance within 2s")
        .unwrap();
    let renewed_deadline = *lease_rx.borrow();
    assert!(
        renewed_deadline > initial_deadline,
        "renewed CLOCK_BOOTTIME deadline ({renewed_deadline}) must exceed initial ({initial_deadline})"
    );

    // 2. Round-trip WorkerControl::Stop (main -> node) and WorkerMessage::Heartbeat (node -> main).
    let stop_ctrl = WorkerControl::Stop {
        assignment_id: ulid::Ulid::new(),
        fence: kata_transport::types::AttemptFence {
            protocol_version: kata_transport::ATTEMPT_PROTOCOL_VERSION,
            lease_epoch: 3,
            worker_id: "nix-node-1".into(),
            node_incarnation: 0,
            control_generation: 0,
            control_incarnation: 0,
        },
        reason: "operator cancel".to_owned(),
    };
    connected
        .transport
        .send_control(stop_ctrl.clone())
        .await
        .unwrap();
    let recv_ctrl = tokio::time::timeout(Duration::from_secs(2), client.recv_control())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recv_ctrl, stop_ctrl);

    let hb = WorkerMessage::Heartbeat(HeartbeatPayload {
        active_stages: 1,
        cpu_utilization: 0.25,
        memory_bytes: 64 * 1024 * 1024,
        monotonic_nanos: 123_456_789,
    });
    client.send_result(hb.clone()).await.unwrap();
    let recv_msg = tokio::time::timeout(Duration::from_secs(2), connected.transport.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recv_msg, hb);

    // 3. Live revocation cuts off the next renewal AND refuses fresh Hello with `node_revoked`.
    registry.revoke_node("nix-node-1", 1_700_000_100).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while client.is_alive() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("revoked node session must close on next renewal");

    let srv2 = Arc::clone(&server);
    let reject_task = tokio::spawn(async move { srv2.accept_one().await });
    let mut retry_cfg = base_client_config(server.ws_url(), node_sk, control_sk.verifying_key());
    retry_cfg.incarnation = 2;
    let err = RemoteNodeClient::connect(retry_cfg).await.unwrap_err();
    assert!(
        matches!(err, SessionError::HandshakeRefused { ref code, .. } if code == "node_revoked"),
        "expected node_revoked, got {err:?}"
    );
    assert!(reject_task.await.unwrap().is_err());
}

#[tokio::test]
async fn hello_settles_prior_intake_and_refuses_resume_across_restore_and_uncertified_containment()
{
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(NodeRegistry::open(dir.path().join("nodes.db")).unwrap());
    let intake = NodeIntakeJournal::open(dir.path().join("intake.db")).unwrap();

    let control_sk = SigningKey::from_seed([3u8; 32]);
    let node_sk = SigningKey::from_seed([4u8; 32]);
    let token = registry
        .create_join_token(
            "nix-node-2",
            2,
            &control_sk.verifying_key(),
            None,
            None,
            1_700_000_000,
            JOIN_TOKEN_TTL_SECS,
        )
        .unwrap();
    let admitted = registry
        .admit_node(
            &token.token_id,
            &token.secret_hex,
            &node_sk.verifying_key(),
            1_700_000_001,
        )
        .unwrap();

    // Persist intake for incarnation 1: att-acc accepted only, att-run started.
    intake.record_accepted("att-acc", 1, 1, 1, 1000).unwrap();
    intake.record_accepted("att-run", 1, 1, 2, 1001).unwrap();
    intake.record_started("att-run", 1, 1, 2, 1002).unwrap();
    let snap: Vec<IntakeEntry> = intake.snapshot().unwrap();
    assert_eq!(snap.len(), 2);
    assert_eq!(
        snap[0].state,
        IntakeRecordState::Accepted { lease_epoch: 1 }
    );
    assert_eq!(snap[1].state, IntakeRecordState::Started { lease_epoch: 2 });

    let server = Arc::new(
        RemoteNodeSessionServer::bind(
            "127.0.0.1:0",
            Arc::clone(&registry),
            test_control_config(control_sk.clone(), 1, 1),
        )
        .await
        .unwrap(),
    );

    // 1. Containment uncertified (SKIP is a FAILURE) -> refused by name.
    let srv = Arc::clone(&server);
    let t1 = tokio::spawn(async move { srv.accept_one().await });
    let mut bad_contain =
        base_client_config(server.ws_url(), node_sk.clone(), control_sk.verifying_key());
    bad_contain.containment_certified = false;
    let err = RemoteNodeClient::connect(bad_contain).await.unwrap_err();
    assert!(
        matches!(err, SessionError::HandshakeRefused { ref code, .. } if code == "containment_uncertified"),
        "{err:?}"
    );
    assert!(t1.await.unwrap().is_err());

    // 2. Dirty cgroup subtree on Hello -> refused by name.
    let srv = Arc::clone(&server);
    let t2 = tokio::spawn(async move { srv.accept_one().await });
    let mut dirty =
        base_client_config(server.ws_url(), node_sk.clone(), control_sk.verifying_key());
    dirty.subtree_clean = false;
    let err = RemoteNodeClient::connect(dirty).await.unwrap_err();
    assert!(
        matches!(err, SessionError::HandshakeRefused { ref code, .. } if code == "subtree_not_clean"),
        "{err:?}"
    );
    assert!(t2.await.unwrap().is_err());

    // 3. Valid Hello settles att-acc (ProvenNotPerformed), att-run (ProvenAmbiguous),
    //    att-offline (LostWithoutExternalEffect), and att-mark (DeferToMarks) atomically!
    server.set_prior_open_attempts(
        &admitted.node_id,
        vec![
            PriorOpenAttempt {
                attempt_id: "att-acc".to_owned(),
                uses_gateway_marks: false,
                has_external_effects: true,
                frame_written: true,
            },
            PriorOpenAttempt {
                attempt_id: "att-run".to_owned(),
                uses_gateway_marks: false,
                has_external_effects: true,
                frame_written: true,
            },
            PriorOpenAttempt {
                attempt_id: "att-offline".to_owned(),
                uses_gateway_marks: false,
                has_external_effects: false,
                frame_written: true,
            },
            PriorOpenAttempt {
                attempt_id: "att-mark".to_owned(),
                uses_gateway_marks: true,
                has_external_effects: true,
                frame_written: true,
            },
        ],
    );
    let mut full_intake = snap;
    full_intake.push(IntakeEntry {
        attempt_id: "att-offline".to_owned(),
        incarnation: 1,
        generation: 1,
        state: IntakeRecordState::Started { lease_epoch: 3 },
        updated_at_ms: 1003,
        has_external_effects: false,
    });
    full_intake.push(IntakeEntry {
        attempt_id: "att-mark".to_owned(),
        incarnation: 1,
        generation: 1,
        state: IntakeRecordState::Started { lease_epoch: 4 },
        updated_at_ms: 1004,
        has_external_effects: true,
    });

    let srv = Arc::clone(&server);
    let t3 = tokio::spawn(async move { srv.accept_one().await.unwrap() });
    let mut hello_cfg =
        base_client_config(server.ws_url(), node_sk.clone(), control_sk.verifying_key());
    hello_cfg.incarnation = 2;
    hello_cfg.prior_intake = full_intake;
    let client = RemoteNodeClient::connect(hello_cfg).await.unwrap();
    let connected = t3.await.unwrap();
    // The node advertises 4 slots against an enrolled grant of 2: admitted, clamped to 2.
    assert_eq!(connected.slots, 2);

    assert_eq!(
        connected.settled_attempts,
        vec![
            SettledAttempt {
                attempt_id: "att-acc".to_owned(),
                verdict: SettlementVerdict::ProvenNotPerformed,
            },
            SettledAttempt {
                attempt_id: "att-run".to_owned(),
                verdict: SettlementVerdict::ProvenAmbiguous,
            },
            SettledAttempt {
                attempt_id: "att-offline".to_owned(),
                verdict: SettlementVerdict::LostWithoutExternalEffect,
            },
            SettledAttempt {
                attempt_id: "att-mark".to_owned(),
                verdict: SettlementVerdict::DeferToMarks,
            },
        ]
    );
    assert_eq!(
        client.welcome().payload.settled_attempts,
        connected.settled_attempts
    );
    client.shutdown().await.unwrap();
    connected.transport.shutdown().await.unwrap();

    // 4. Resume against same control generation & incarnation succeeds.
    let srv = Arc::clone(&server);
    let t4 = tokio::spawn(async move { srv.accept_one().await.unwrap() });
    let mut resume_cfg =
        base_client_config(server.ws_url(), node_sk.clone(), control_sk.verifying_key());
    resume_cfg.incarnation = 2;
    resume_cfg.subtree_clean = false; // holding live capsules across Resume!
    resume_cfg.mode = HelloMode::Resume {
        held_attempts: vec!["att-live".to_owned()],
        expected_control_incarnation: 1,
        expected_control_generation: 1,
    };
    let resumed_client = RemoteNodeClient::connect(resume_cfg).await.unwrap();
    let resumed_conn = t4.await.unwrap();
    assert!(resumed_conn.settled_attempts.is_empty());
    resumed_client.shutdown().await.unwrap();
    resumed_conn.transport.shutdown().await.unwrap();

    // 5. After a control-plane restore (control_generation bumped 1 -> 2), Resume
    //    targeting generation 1 MUST be refused with `lease_lapsed` (ADR 0003 §4).
    let restored_server = Arc::new(
        RemoteNodeSessionServer::bind(
            "127.0.0.1:0",
            Arc::clone(&registry),
            test_control_config(control_sk.clone(), 2, 1),
        )
        .await
        .unwrap(),
    );
    let rsrv = Arc::clone(&restored_server);
    let t5 = tokio::spawn(async move { rsrv.accept_one().await });
    let mut stale_resume = base_client_config(
        restored_server.ws_url(),
        node_sk.clone(),
        control_sk.verifying_key(),
    );
    stale_resume.incarnation = 2;
    stale_resume.mode = HelloMode::Resume {
        held_attempts: vec!["att-live".to_owned()],
        expected_control_incarnation: 1,
        expected_control_generation: 1,
    };
    let err = RemoteNodeClient::connect(stale_resume).await.unwrap_err();
    assert!(
        matches!(err, SessionError::HandshakeRefused { ref code, .. } if code == "lease_lapsed"),
        "Resume across restore must fail lease_lapsed, got {err:?}"
    );
    assert!(t5.await.unwrap().is_err());

    // 6. Wiped node generation (generation bumped 1 -> 2) with EMPTY intake MUST
    //    NOT trust the empty intake table for an attempt whose frame was written!
    restored_server.set_prior_open_attempts(
        &admitted.node_id,
        vec![PriorOpenAttempt {
            attempt_id: "att-wiped-node".to_owned(),
            uses_gateway_marks: false,
            has_external_effects: true,
            frame_written: true,
        }],
    );
    let rsrv = Arc::clone(&restored_server);
    let t6 = tokio::spawn(async move { rsrv.accept_one().await.unwrap() });
    let mut wiped_hello = base_client_config(
        restored_server.ws_url(),
        node_sk,
        control_sk.verifying_key(),
    );
    wiped_hello.generation = 2;
    wiped_hello.incarnation = 1;
    wiped_hello.prior_intake = Vec::new();
    let wiped_client = RemoteNodeClient::connect(wiped_hello).await.unwrap();
    let wiped_conn = t6.await.unwrap();
    assert_eq!(
        wiped_conn.settled_attempts,
        vec![SettledAttempt {
            attempt_id: "att-wiped-node".to_owned(),
            verdict: SettlementVerdict::ProvenAmbiguous,
        }]
    );
    wiped_client.shutdown().await.unwrap();
    wiped_conn.transport.shutdown().await.unwrap();
}

#[tokio::test]
async fn connected_session_slots_are_advertised_slots_clamped_to_enrolled_grant() {
    // (advertised in NodeHello, enrolled grant, expected registered slots)
    let cases: [(u32, u32, u32); 4] = [(2, 4, 2), (4, 4, 4), (8, 4, 4), (0, 4, 1)];
    for (index, (advertised, granted, expected)) in cases.into_iter().enumerate() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(NodeRegistry::open(dir.path().join("nodes.db")).unwrap());
        let control_sk = SigningKey::from_seed([40u8; 32]);
        let seed = 41u8 + u8::try_from(index).unwrap();
        let node_sk = SigningKey::from_seed([seed; 32]);
        let node_name = format!("slots-node-{index}");

        let token = registry
            .create_join_token(
                &node_name,
                granted,
                &control_sk.verifying_key(),
                None,
                None,
                1_700_000_000,
                JOIN_TOKEN_TTL_SECS,
            )
            .unwrap();
        let admitted = registry
            .admit_node(
                &token.token_id,
                &token.secret_hex,
                &node_sk.verifying_key(),
                1_700_000_005,
            )
            .unwrap();
        assert_eq!(admitted.slots, granted);

        let server = Arc::new(
            RemoteNodeSessionServer::bind(
                "127.0.0.1:0",
                Arc::clone(&registry),
                test_control_config(control_sk.clone(), 1, 1),
            )
            .await
            .unwrap(),
        );
        let srv = Arc::clone(&server);
        let accept_task = tokio::spawn(async move { srv.accept_one().await.unwrap() });
        let mut cfg = base_client_config(server.ws_url(), node_sk, control_sk.verifying_key());
        cfg.slots = advertised;
        let client = RemoteNodeClient::connect(cfg).await.unwrap();
        let connected = accept_task.await.unwrap();

        assert_eq!(
            connected.slots, expected,
            "advertised {advertised} against grant {granted} must register {expected} slots"
        );
        assert_eq!(connected.node.slots, granted);

        client.shutdown().await.unwrap();
        connected.transport.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn live_slot_ceiling_update_propagates_on_lease_renewal_and_stays_clamped_to_advertised() {
    let registry = Arc::new(NodeRegistry::open_in_memory().unwrap());
    let control_sk = SigningKey::from_seed([81u8; 32]);
    let node_sk = SigningKey::from_seed([82u8; 32]);

    let token = registry
        .create_join_token(
            "live-slots-node",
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
            1_700_000_005,
        )
        .unwrap();

    let mut srv_cfg = test_control_config(control_sk.clone(), 1, 1);
    srv_cfg.renew_interval_ms = 40;
    srv_cfg.lease_ttl_ms = 500;
    let server = Arc::new(
        RemoteNodeSessionServer::bind("127.0.0.1:0", Arc::clone(&registry), srv_cfg)
            .await
            .unwrap(),
    );
    let srv = Arc::clone(&server);
    let accept_task = tokio::spawn(async move { srv.accept_one().await.unwrap() });
    let mut cfg = base_client_config(server.ws_url(), node_sk, control_sk.verifying_key());
    cfg.slots = 4;
    let client = RemoteNodeClient::connect(cfg).await.unwrap();
    let connected = accept_task.await.unwrap();

    // Initially clamped to granted = 2 (< advertised 4).
    assert_eq!(connected.slots, 2);
    assert_eq!(connected.transport.effective_slots(), 2);
    let mut slots_rx = connected.transport.subscribe_effective_slots();
    assert_eq!(*slots_rx.borrow_and_update(), 2);

    // Raise grant to 4 -> next renewal propagates 4 live.
    registry.set_node_slots("live-slots-node", 4).unwrap();
    tokio::time::timeout(Duration::from_secs(2), slots_rx.changed())
        .await
        .expect("slot update timed out")
        .expect("slots watch channel closed");
    assert_eq!(*slots_rx.borrow_and_update(), 4);
    assert_eq!(connected.transport.effective_slots(), 4);

    // Raising grant to 6 must stay clamped to advertised 4 (never over-dispatches worker).
    registry.set_node_slots("live-slots-node", 6).unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(connected.transport.effective_slots(), 4);

    // Lowering grant to 1 propagates immediately on next renewal.
    registry.set_node_slots("live-slots-node", 1).unwrap();
    tokio::time::timeout(Duration::from_secs(2), slots_rx.changed())
        .await
        .expect("slot lower timed out")
        .expect("slots watch channel closed");
    assert_eq!(*slots_rx.borrow_and_update(), 1);
    assert_eq!(connected.transport.effective_slots(), 1);

    client.shutdown().await.unwrap();
    connected.transport.shutdown().await.unwrap();
}

#[tokio::test]
async fn resume_succeeds_across_control_restart_and_refuses_lapsed_incarnation() {
    use kata_node_session::SessionAuthorityHook;
    use parking_lot::Mutex;

    struct RecordingHook {
        lapsed: Mutex<Vec<(String, u64, u64)>>,
        open: Mutex<Vec<PriorOpenAttempt>>,
        committed: Mutex<Vec<SettledAttempt>>,
    }

    #[async_trait::async_trait]
    impl SessionAuthorityHook for RecordingHook {
        fn is_incarnation_lapsed(
            &self,
            node_id: &str,
            node_generation: u64,
            node_incarnation: u64,
        ) -> Result<bool, String> {
            Ok(self
                .lapsed
                .lock()
                .iter()
                .any(|(n, g, i)| n == node_id && *g == node_generation && *i == node_incarnation))
        }

        fn open_attempts_for_node(
            &self,
            _node_id: &str,
            _node_name: &str,
            _prev_generation: u64,
            _prev_incarnation: u64,
        ) -> Result<Vec<PriorOpenAttempt>, String> {
            Ok(std::mem::take(&mut *self.open.lock()))
        }

        async fn commit_hello_settlement(
            &self,
            node_id: &str,
            _node_name: &str,
            prev_generation: u64,
            prev_incarnation: u64,
            settled: &[SettledAttempt],
        ) -> Result<(), String> {
            if prev_incarnation > 0 {
                self.lapsed
                    .lock()
                    .push((node_id.to_owned(), prev_generation, prev_incarnation));
            }
            self.committed.lock().extend_from_slice(settled);
            Ok(())
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(NodeRegistry::open(dir.path().join("admission.db")).unwrap());
    let control_sk = SigningKey::from_seed([61u8; 32]);
    let node_sk = SigningKey::from_seed([62u8; 32]);

    let token = registry
        .create_join_token(
            "resume-node",
            2,
            &control_sk.verifying_key(),
            None,
            None,
            1_700_000_000,
            600,
        )
        .unwrap();
    let admitted = registry
        .admit_node(
            &token.token_id,
            &token.secret_hex,
            &node_sk.verifying_key(),
            1_700_000_001,
        )
        .unwrap();

    let hook = Arc::new(RecordingHook {
        lapsed: Mutex::new(Vec::new()),
        open: Mutex::new(Vec::new()),
        committed: Mutex::new(Vec::new()),
    });

    // 1. Initial Hello against control (gen=1, inc=1).
    let srv1 = Arc::new(
        RemoteNodeSessionServer::bind(
            "127.0.0.1:0",
            Arc::clone(&registry),
            test_control_config(control_sk.clone(), 1, 1),
        )
        .await
        .unwrap()
        .with_authority_hook(Arc::clone(&hook) as Arc<dyn SessionAuthorityHook>),
    );
    let a1 = tokio::spawn({
        let s = Arc::clone(&srv1);
        async move { s.accept_one().await.unwrap() }
    });
    let c1 = RemoteNodeClient::connect(base_client_config(
        srv1.ws_url(),
        node_sk.clone(),
        control_sk.verifying_key(),
    ))
    .await
    .unwrap();
    let s1 = a1.await.unwrap();
    assert!(!s1.is_resume);
    c1.shutdown().await.unwrap();
    s1.transport.shutdown().await.unwrap();

    // 2. Control restarts cleanly -> control (gen=1, inc=2). Resume targeting (gen=1, inc=1) MUST SUCCEED!
    let srv2 = Arc::new(
        RemoteNodeSessionServer::bind(
            "127.0.0.1:0",
            Arc::clone(&registry),
            test_control_config(control_sk.clone(), 1, 2),
        )
        .await
        .unwrap()
        .with_authority_hook(Arc::clone(&hook) as Arc<dyn SessionAuthorityHook>),
    );
    let a2 = tokio::spawn({
        let s = Arc::clone(&srv2);
        async move { s.accept_one().await.unwrap() }
    });
    let mut resume_cfg =
        base_client_config(srv2.ws_url(), node_sk.clone(), control_sk.verifying_key());
    resume_cfg.subtree_clean = false;
    resume_cfg.mode = HelloMode::Resume {
        held_attempts: vec!["att-live-1".to_owned()],
        expected_control_generation: 1,
        expected_control_incarnation: 1,
    };
    let c2 = RemoteNodeClient::connect(resume_cfg).await.unwrap();
    let s2 = a2.await.unwrap();
    assert!(s2.is_resume);
    assert_eq!(s2.held_attempts, vec!["att-live-1"]);
    assert_eq!(c2.welcome().payload.control_incarnation, 2);
    c2.shutdown().await.unwrap();
    s2.transport.shutdown().await.unwrap();

    // 3. Once incarnation (1, 1) is durably marked lapsed, late Resume MUST be refused `lease_lapsed`.
    hook.lapsed.lock().push((admitted.node_id.clone(), 1, 1));
    let a3 = tokio::spawn({
        let s = Arc::clone(&srv2);
        async move { s.accept_one().await }
    });
    let mut late_resume =
        base_client_config(srv2.ws_url(), node_sk.clone(), control_sk.verifying_key());
    late_resume.subtree_clean = false;
    late_resume.mode = HelloMode::Resume {
        held_attempts: vec!["att-live-1".to_owned()],
        expected_control_generation: 1,
        expected_control_incarnation: 2,
    };
    let err = RemoteNodeClient::connect(late_resume).await.unwrap_err();
    assert!(
        matches!(err, SessionError::HandshakeRefused { ref code, .. } if code == "lease_lapsed"),
        "lapsed incarnation Resume must be refused lease_lapsed, got {err:?}"
    );
    assert!(a3.await.unwrap().is_err());

    // 4. Fresh Hello with incarnation=2 invokes `commit_hello_settlement` BEFORE Welcome!
    hook.open.lock().push(PriorOpenAttempt {
        attempt_id: "att-prior-1".to_owned(),
        uses_gateway_marks: false,
        has_external_effects: true,
        frame_written: true,
    });
    let a4 = tokio::spawn({
        let s = Arc::clone(&srv2);
        async move { s.accept_one().await.unwrap() }
    });
    let mut fresh = base_client_config(srv2.ws_url(), node_sk, control_sk.verifying_key());
    fresh.incarnation = 2;
    let c4 = RemoteNodeClient::connect(fresh).await.unwrap();
    let s4 = a4.await.unwrap();
    assert!(!s4.is_resume);
    assert_eq!(hook.committed.lock().len(), 1);
    assert_eq!(hook.committed.lock()[0].attempt_id, "att-prior-1");
    assert_eq!(
        hook.committed.lock()[0].verdict,
        SettlementVerdict::ProvenNotPerformed
    );
    c4.shutdown().await.unwrap();
    s4.transport.shutdown().await.unwrap();
}

#[tokio::test]
async fn live_revocation_during_lease_renewal_flushes_revoked_frame_to_node() {
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(NodeRegistry::open(dir.path().join("admission.db")).unwrap());
    let control_sk = SigningKey::from_seed([81u8; 32]);
    let node_sk = SigningKey::from_seed([82u8; 32]);

    let token = registry
        .create_join_token(
            "node-live-revoke",
            2,
            &control_sk.verifying_key(),
            None,
            None,
            1_700_000_000,
            3600,
        )
        .unwrap();
    let _admitted = registry
        .admit_node(
            &token.token_id,
            &token.secret_hex,
            &node_sk.verifying_key(),
            1_700_000_001,
        )
        .unwrap();

    let mut cfg = test_control_config(control_sk.clone(), 1, 1);
    cfg.lease_ttl_ms = 5_000;
    cfg.renew_interval_ms = 50;
    let server = Arc::new(
        RemoteNodeSessionServer::bind("127.0.0.1:0", Arc::clone(&registry), cfg)
            .await
            .unwrap(),
    );
    let accept = tokio::spawn({
        let s = Arc::clone(&server);
        async move { s.accept_one().await.unwrap() }
    });
    let client = RemoteNodeClient::connect(base_client_config(
        server.ws_url(),
        node_sk,
        control_sk.verifying_key(),
    ))
    .await
    .unwrap();
    let session = accept.await.unwrap();

    // Revoke live in admission.db: the next 50ms LeaseRenew MUST flush `Revoked`
    // directly on the WebSocket sink so the client observes `is_revoked() == true`.
    registry
        .revoke_node("node-live-revoke", 1_700_000_002)
        .unwrap();

    let closed = client.closed_notify();
    if client.is_alive() {
        tokio::time::timeout(Duration::from_secs(2), closed.notified())
            .await
            .expect("client must close upon live revocation");
    }
    assert!(
        client.is_revoked(),
        "live revocation during LeaseRenew must deliver ControlToNodeFrame::Revoked before closing"
    );
    client.shutdown().await.unwrap();
    session.transport.shutdown().await.unwrap();
}

#[tokio::test]
async fn client_shutdown_wakes_pending_slice_refill_and_preserves_unconfirmed_durable_messages() {
    use kata_transport::WorkerSideTransport as _;
    use kata_transport::types::{AttemptFence, WorkerMessage};

    struct BlockingRefiller;
    #[async_trait::async_trait]
    impl kata_node_session::GatewaySliceRefiller for BlockingRefiller {
        async fn refill_slice(
            &self,
            _node: &kata_node_session::AdmittedNode,
            _slice_id: &str,
            _attempt_id: &str,
            _requested_tokens: Option<u64>,
            _requested_cost_micros: Option<u64>,
        ) -> kata_node_session::SliceRefillOutcome {
            // Hold open until test shuts down client.
            tokio::time::sleep(Duration::from_secs(30)).await;
            kata_node_session::SliceRefillOutcome::Denied {
                code: "timeout".to_owned(),
                reason: "test".to_owned(),
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(NodeRegistry::open(dir.path().join("admission.db")).unwrap());
    let control_sk = SigningKey::from_seed([83u8; 32]);
    let node_sk = SigningKey::from_seed([84u8; 32]);
    let token = registry
        .create_join_token(
            "node-shutdown-drain",
            2,
            &control_sk.verifying_key(),
            None,
            None,
            1_700_000_000,
            3600,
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

    let mut cfg = test_control_config(control_sk.clone(), 1, 1);
    cfg.lease_ttl_ms = 20_000;
    cfg.renew_interval_ms = 10_000;
    let server = Arc::new(
        RemoteNodeSessionServer::bind("127.0.0.1:0", Arc::clone(&registry), cfg)
            .await
            .unwrap(),
    );
    let accept = tokio::spawn({
        let s = Arc::clone(&server);
        async move { s.accept_one().await.unwrap() }
    });
    let client = RemoteNodeClient::connect(base_client_config(
        server.ws_url(),
        node_sk,
        control_sk.verifying_key(),
    ))
    .await
    .unwrap();
    let session = accept.await.unwrap();
    session
        .transport
        .set_slice_refiller(Arc::new(BlockingRefiller));

    // Enqueue a durable Failed message (without any subsequent LeaseGranted).
    let att_id = ulid::Ulid::new();
    client
        .send_result(WorkerMessage::Failed {
            assignment_id: att_id,
            reason: "pre-drop terminal".to_owned(),
            fence: AttemptFence::commanding(1, "remote:node-shutdown-drain:id".into()),
            verdict: kata_types::effect::DeliveryFailureProvenance::ProvenAmbiguous,
            usage: None,
            provider_failure: None,
        })
        .await
        .unwrap();

    // Start an in-flight SliceRefill request, then immediately call shutdown().
    let handle = client.slice_refill_handle();
    let refill_task = tokio::spawn(async move {
        handle
            .request_slice_refill("slice-1".to_owned(), att_id.to_string(), Some(100), None)
            .await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    client.shutdown().await.unwrap();

    let refill_res = tokio::time::timeout(Duration::from_secs(2), refill_task)
        .await
        .expect("RemoteNodeClient::shutdown must wake in-flight request_slice_refill without deadlocking")
        .unwrap();
    assert!(refill_res.is_err());

    let unflushed = client.take_unflushed_messages();
    assert!(
        unflushed.iter().any(
            |m| matches!(m, WorkerMessage::Failed { assignment_id, .. } if *assignment_id == att_id)
        ),
        "unconfirmed durable WorkerMessage must be retained across shutdown for Resume replay, got {unflushed:?}"
    );
    session.transport.shutdown().await.unwrap();
}

#[tokio::test]
async fn failed_hello_settlement_does_not_advance_admission_incarnation() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FailOnceHook {
        fail_first: AtomicBool,
    }

    #[async_trait::async_trait]
    impl kata_node_session::SessionAuthorityHook for FailOnceHook {
        fn is_incarnation_lapsed(
            &self,
            _node_id: &str,
            _node_generation: u64,
            _node_incarnation: u64,
        ) -> Result<bool, String> {
            Ok(false)
        }

        fn open_attempts_for_node(
            &self,
            _node_id: &str,
            _node_name: &str,
            _prev_generation: u64,
            _prev_incarnation: u64,
        ) -> Result<Vec<PriorOpenAttempt>, String> {
            Ok(Vec::new())
        }

        async fn commit_hello_settlement(
            &self,
            _node_id: &str,
            _node_name: &str,
            _prev_generation: u64,
            _prev_incarnation: u64,
            _settled: &[SettledAttempt],
        ) -> Result<(), String> {
            if self.fail_first.swap(false, Ordering::AcqRel) {
                return Err("transient db busy".to_owned());
            }
            Ok(())
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(NodeRegistry::open(dir.path().join("admission.db")).unwrap());
    let control_sk = SigningKey::from_seed([85u8; 32]);
    let node_sk = SigningKey::from_seed([86u8; 32]);
    let token = registry
        .create_join_token(
            "node-retry-inc",
            2,
            &control_sk.verifying_key(),
            None,
            None,
            1_700_000_000,
            3600,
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

    let hook = Arc::new(FailOnceHook {
        fail_first: AtomicBool::new(true),
    });
    let server = Arc::new(
        RemoteNodeSessionServer::bind(
            "127.0.0.1:0",
            Arc::clone(&registry),
            test_control_config(control_sk.clone(), 1, 1),
        )
        .await
        .unwrap()
        .with_authority_hook(hook),
    );

    // First Hello with incarnation=1 fails in commit_hello_settlement -> refused,
    // and admission.db MUST remain at incarnation 0.
    let a1 = tokio::spawn({
        let s = Arc::clone(&server);
        async move { s.accept_one().await }
    });
    let first = RemoteNodeClient::connect(base_client_config(
        server.ws_url(),
        node_sk.clone(),
        control_sk.verifying_key(),
    ))
    .await;
    assert!(first.is_err());
    assert!(a1.await.unwrap().is_err());

    // Retry with the exact SAME incarnation=1 MUST succeed (not hit StaleIncarnation)!
    let a2 = tokio::spawn({
        let s = Arc::clone(&server);
        async move { s.accept_one().await.unwrap() }
    });
    let second = RemoteNodeClient::connect(base_client_config(
        server.ws_url(),
        node_sk,
        control_sk.verifying_key(),
    ))
    .await
    .expect("retry Hello with same incarnation after failed settlement must succeed");
    let s2 = a2.await.unwrap();
    assert_eq!(s2.node.current_incarnation, 1);
    second.shutdown().await.unwrap();
    s2.transport.shutdown().await.unwrap();
}

#[tokio::test]
async fn handshake_validates_availability_and_suspend_window_fail_closed_and_propagates_session() {
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(NodeRegistry::open(dir.path().join("admission.db")).unwrap());
    let control_sk = SigningKey::from_seed([91u8; 32]);
    let node_sk = SigningKey::from_seed([92u8; 32]);

    let token = registry
        .create_join_token(
            "laptop-node",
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
            test_control_config(control_sk.clone(), 1, 1),
        )
        .await
        .unwrap(),
    );

    // 1. AlwaysOn with suspend_window_ms > 0 -> refused invalid_availability.
    for (label, availability, suspend_window_ms) in [
        (
            "always_on with nonzero window",
            NodeAvailability::AlwaysOn,
            1_000,
        ),
        (
            "intermittent with zero window",
            NodeAvailability::Intermittent,
            0,
        ),
        (
            "intermittent above 24h cap",
            NodeAvailability::Intermittent,
            MAX_SUSPEND_WINDOW_MS + 1,
        ),
    ] {
        let srv = Arc::clone(&server);
        let accept = tokio::spawn(async move { srv.accept_one().await });
        let mut cfg =
            base_client_config(server.ws_url(), node_sk.clone(), control_sk.verifying_key());
        cfg.availability = availability;
        cfg.suspend_window_ms = suspend_window_ms;
        let err = RemoteNodeClient::connect(cfg)
            .await
            .expect_err("invalid availability must be refused");
        assert!(
            matches!(err, SessionError::HandshakeRefused { ref code, .. } if code == "invalid_availability"),
            "{label}: expected invalid_availability, got {err:?}"
        );
        assert!(accept.await.unwrap().is_err());
    }

    // 2. Valid Intermittent node propagates availability & suspend_window_ms and extends
    //    ControlLeaseTracker settle_after_ns by the suspend window.
    let srv = Arc::clone(&server);
    let accept = tokio::spawn(async move { srv.accept_one().await.unwrap() });
    let mut valid_cfg = base_client_config(server.ws_url(), node_sk, control_sk.verifying_key());
    valid_cfg.availability = NodeAvailability::Intermittent;
    valid_cfg.suspend_window_ms = 60_000;
    let before_ns = kata_node_session::boottime_ns();
    let client = RemoteNodeClient::connect(valid_cfg)
        .await
        .expect("valid intermittent node must connect");
    let connected = accept.await.unwrap();
    assert_eq!(connected.availability, NodeAvailability::Intermittent);
    assert_eq!(connected.suspend_window_ms, 60_000);
    let settle_after = connected.transport.lease_tracker().settle_after_ns();
    // Base L=4_000ms + S=60_000ms + drift + K=200ms + slack=500ms >= 64_700ms.
    assert!(
        settle_after >= before_ns + 64_700 * 1_000_000,
        "intermittent ControlLeaseTracker must include suspend_window_ms: settle_after={settle_after}, before={before_ns}"
    );
    client.shutdown().await.unwrap();
    connected.transport.shutdown().await.unwrap();
}

#[tokio::test]
async fn resume_refuses_mid_incarnation_availability_or_suspend_window_change() {
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(NodeRegistry::open(dir.path().join("admission.db")).unwrap());
    let control_sk = SigningKey::from_seed([95u8; 32]);
    let node_always_sk = SigningKey::from_seed([96u8; 32]);
    let node_interm_sk = SigningKey::from_seed([97u8; 32]);
    for (name, node_sk) in [
        ("always-on-node", &node_always_sk),
        ("interm-node", &node_interm_sk),
    ] {
        let tok = registry
            .create_join_token(
                name,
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
                &tok.token_id,
                &tok.secret_hex,
                &node_sk.verifying_key(),
                1_700_000_001,
            )
            .unwrap();
    }

    let server = Arc::new(
        RemoteNodeSessionServer::bind(
            "127.0.0.1:0",
            Arc::clone(&registry),
            test_control_config(control_sk.clone(), 1, 1),
        )
        .await
        .unwrap(),
    );

    // 1. AlwaysOn Hello -> Resume attempting to switch to Intermittent MUST be refused.
    let srv = Arc::clone(&server);
    let accept1 = tokio::spawn(async move { srv.accept_one().await.unwrap() });
    let cfg_always = base_client_config(
        server.ws_url(),
        node_always_sk.clone(),
        control_sk.verifying_key(),
    );
    let c1 = RemoteNodeClient::connect(cfg_always).await.unwrap();
    let s1 = accept1.await.unwrap();
    c1.shutdown().await.unwrap();
    s1.transport.shutdown().await.unwrap();

    let srv = Arc::clone(&server);
    let accept_bad1 = tokio::spawn(async move { srv.accept_one().await });
    let mut cfg_stretch = base_client_config(
        server.ws_url(),
        node_always_sk.clone(),
        control_sk.verifying_key(),
    );
    cfg_stretch.availability = NodeAvailability::Intermittent;
    cfg_stretch.suspend_window_ms = 60_000;
    cfg_stretch.mode = HelloMode::Resume {
        held_attempts: Vec::new(),
        expected_control_generation: 1,
        expected_control_incarnation: 1,
    };
    let err = RemoteNodeClient::connect(cfg_stretch)
        .await
        .expect_err("AlwaysOn incarnation MUST NOT Resume as Intermittent");
    assert!(
        matches!(err, SessionError::HandshakeRefused { ref code, .. } if code == "invalid_availability"),
        "expected invalid_availability, got {err:?}"
    );
    assert!(accept_bad1.await.unwrap().is_err());

    // 2. Intermittent(60_000) Hello -> Resume as AlwaysOn OR Intermittent(120_000) MUST be refused,
    //    while Resume with exact pinned Intermittent(60_000) SUCCEEDS.
    let srv = Arc::clone(&server);
    let accept2 = tokio::spawn(async move { srv.accept_one().await.unwrap() });
    let mut cfg_interm = base_client_config(
        server.ws_url(),
        node_interm_sk.clone(),
        control_sk.verifying_key(),
    );
    cfg_interm.availability = NodeAvailability::Intermittent;
    cfg_interm.suspend_window_ms = 60_000;
    let c2 = RemoteNodeClient::connect(cfg_interm).await.unwrap();
    let s2 = accept2.await.unwrap();
    c2.shutdown().await.unwrap();
    s2.transport.shutdown().await.unwrap();

    for (label, avail, window) in [
        ("downgrade to AlwaysOn", NodeAvailability::AlwaysOn, 0),
        (
            "stretch suspend_window_ms",
            NodeAvailability::Intermittent,
            120_000,
        ),
    ] {
        let srv = Arc::clone(&server);
        let accept_bad = tokio::spawn(async move { srv.accept_one().await });
        let mut cfg_bad = base_client_config(
            server.ws_url(),
            node_interm_sk.clone(),
            control_sk.verifying_key(),
        );
        cfg_bad.availability = avail;
        cfg_bad.suspend_window_ms = window;
        cfg_bad.mode = HelloMode::Resume {
            held_attempts: Vec::new(),
            expected_control_generation: 1,
            expected_control_incarnation: 1,
        };
        let err = RemoteNodeClient::connect(cfg_bad)
            .await
            .expect_err("mutating availability/window on Resume must be refused");
        assert!(
            matches!(err, SessionError::HandshakeRefused { ref code, .. } if code == "invalid_availability"),
            "{label}: expected invalid_availability, got {err:?}"
        );
        assert!(accept_bad.await.unwrap().is_err());
    }

    // Exact match succeeds.
    let srv = Arc::clone(&server);
    let accept_ok = tokio::spawn(async move { srv.accept_one().await.unwrap() });
    let mut cfg_ok =
        base_client_config(server.ws_url(), node_interm_sk, control_sk.verifying_key());
    cfg_ok.availability = NodeAvailability::Intermittent;
    cfg_ok.suspend_window_ms = 60_000;
    cfg_ok.mode = HelloMode::Resume {
        held_attempts: Vec::new(),
        expected_control_generation: 1,
        expected_control_incarnation: 1,
    };
    let c_ok = RemoteNodeClient::connect(cfg_ok)
        .await
        .expect("matching pinned Intermittent Resume must succeed");
    let s_ok = accept_ok.await.unwrap();
    assert!(s_ok.is_resume);
    assert_eq!(s_ok.availability, NodeAvailability::Intermittent);
    assert_eq!(s_ok.suspend_window_ms, 60_000);
    c_ok.shutdown().await.unwrap();
    s_ok.transport.shutdown().await.unwrap();
}
