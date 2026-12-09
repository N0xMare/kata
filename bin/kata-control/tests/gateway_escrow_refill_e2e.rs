//! End-to-end proof of ADR 0003 §5 (`SliceBudget.tla`) control-plane bounded-scope
//! escrow, automatic `SliceRefill` over the node-session WebSocket, sibling escrow
//! wakeups (`WaitForSibling`), frozen-scope refusal after `Unknown` / `lost`, and
//! 4-bucket `model_rates` cost-bound enforcement against a live in-process
//! `kata-gateway` server.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::routing::post;
use kata_core::operational::{
    AdoptedMarkTerminal, AttemptClaimSpec, AttemptLifecycle, CommandSpec, EscrowSliceOutcome,
    EscrowSliceRequest, GatewayScopeSpec, InvocationKind, InvocationRecord, NewAdoptedGatewayMark,
    OccurrenceBinding, OperationalDb, ProgramRecord, RefillEscrowOutcome, SubmitOutcome,
};
use kata_crypto::SigningKey;
use kata_gateway::{
    GatewayControlClient, GatewayJournal, GatewayServerConfig, GatewayServerState,
    UpstreamProvider, gateway_router,
};
use kata_gateway_contract::{
    GatewayErrorBody, GatewayRefusalCode, HEADER_ATTEMPT_ID, HEADER_LOGIN_MODE,
    HEADER_NODE_INCARNATION, HEADER_NODE_PUBKEY, HEADER_NODE_SIG, HEADER_NODE_TIMESTAMP,
    HEADER_SLICE_ID, HEADER_SLICE_LOW_WATER, LoginMode, ModelPricingRate, ModelProtocol,
    ScopeBound, SliceGrantRequest, SliceRefillRequest, node_request_signing_bytes,
};
use kata_node_session::{
    AdmittedNode, ControlSessionConfig, GatewaySliceRefiller, HelloMode, NodeIsolationClass,
    NodeRegistry, NodeSessionClientConfig, RemoteNodeClient, RemoteNodeSessionServer,
    SliceRefillOutcome,
};
use kata_types::execution_contract::{OccurrenceRef, OperationContractId, OperationPath};
use kata_types::identity_algebra::AdmissionDigest;
use kata_types::primitives::ContentHash;
use sha2::Digest as _;
use tokio::sync::Notify;
use ulid::Ulid;

fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(0)
}

fn sign_gateway_post(
    client: &reqwest::Client,
    url: &str,
    canonical_path: &str,
    slice_id: &str,
    attempt_id: &str,
    incarnation: u64,
    sk: &SigningKey,
    body: &[u8],
) -> reqwest::RequestBuilder {
    let ts = now_unix_ms();
    let body_sha = hex::encode(sha2::Sha256::digest(body));
    let preimage = node_request_signing_bytes(
        "POST",
        canonical_path,
        slice_id,
        attempt_id,
        incarnation,
        ts,
        &body_sha,
    );
    let sig = sk.sign(&preimage);
    client
        .post(url)
        .header("content-type", "application/json")
        .header(
            HEADER_NODE_PUBKEY,
            hex::encode(sk.verifying_key().to_bytes()),
        )
        .header(HEADER_NODE_SIG, hex::encode(sig.to_bytes()))
        .header(HEADER_NODE_TIMESTAMP, ts.to_string())
        .header(HEADER_SLICE_ID, slice_id)
        .header(HEADER_ATTEMPT_ID, attempt_id)
        .header(HEADER_NODE_INCARNATION, incarnation.to_string())
        .header(HEADER_LOGIN_MODE, "api_key")
        .body(body.to_vec())
}

fn seed_execution_and_attempts(db: &OperationalDb, count: usize) -> (Ulid, Vec<Ulid>) {
    let exec_id = Ulid::new();
    let program = ProgramRecord {
        program_hash: ContentHash::new([0x31; 32]),
        schema_version: 11,
        program_json: br#"{"schema_version":11}"#.to_vec(),
    };
    let invocation = InvocationRecord {
        schema_version: 3,
        kind: InvocationKind::Workflow,
        admission_digest: AdmissionDigest(ContentHash::new([0x32; 32])),
        invocation_json: br#"{"schema_version":3}"#.to_vec(),
    };
    match db.submit_execution(exec_id, &program, &invocation).unwrap() {
        SubmitOutcome::Submitted { .. } | SubmitOutcome::AlreadySubmitted => {}
    }
    db.mark_running(exec_id).unwrap();

    let mut attempts = Vec::with_capacity(count);
    for idx in 0..count {
        let attempt_id = Ulid::new();
        let spec = AttemptClaimSpec {
            stage_id: format!("stage-{idx}"),
            run_ordinal: 0,
            worker_id: Some("worker-1".into()),
            initial_state: AttemptLifecycle::Pending.as_str().into(),
            assignment_json: br#"{"capsule":{"stage":"s"}}"#.to_vec(),
            occurrence: OccurrenceBinding::new(
                OccurrenceRef::new(
                    kata_types::workflow::ExecutionId(exec_id),
                    ContentHash::new([0x31; 32]),
                    OperationContractId(ContentHash::new([u8::try_from(idx + 1).unwrap(); 32])),
                    OperationPath(vec![u32::try_from(idx).unwrap()]),
                ),
                None,
                None,
            ),
        };
        db.dispatch_attempt(
            exec_id,
            attempt_id,
            Ulid::new(),
            &spec,
            &CommandSpec {
                command_json: br#"{"dispatch":"capsule"}"#.to_vec(),
            },
        )
        .unwrap();
        attempts.push(attempt_id);
    }
    (exec_id, attempts)
}

struct TestControlRefiller {
    db: Arc<OperationalDb>,
    gw_client: Arc<GatewayControlClient>,
    escrow_returned: Arc<Notify>,
    chunk_tokens: u64,
    chunk_cost_micros: u64,
}

#[async_trait::async_trait]
impl GatewaySliceRefiller for TestControlRefiller {
    async fn refill_slice(
        &self,
        node: &AdmittedNode,
        slice_id: &str,
        _attempt_id: &str,
        _requested_tokens: Option<u64>,
        _requested_cost_micros: Option<u64>,
    ) -> SliceRefillOutcome {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match self
                .db
                .escrow_gateway_slice_refill(
                    slice_id,
                    &node.node_id,
                    node.current_incarnation,
                    self.chunk_tokens,
                    self.chunk_cost_micros,
                )
                .unwrap()
            {
                RefillEscrowOutcome::Granted {
                    added_tokens,
                    added_cost_micros,
                    new_grant_tokens,
                    new_grant_cost_micros,
                } => {
                    self.gw_client
                        .refill_slice(
                            slice_id,
                            &SliceRefillRequest {
                                add_tokens: added_tokens,
                                add_cost_micros: added_cost_micros,
                                target_grant_tokens: new_grant_tokens,
                                target_grant_cost_micros: new_grant_cost_micros,
                            },
                        )
                        .await
                        .expect("gateway refill_slice succeeds");
                    return SliceRefillOutcome::Granted {
                        granted_tokens: (added_tokens > 0).then_some(added_tokens),
                        granted_cost_micros: (added_cost_micros > 0).then_some(added_cost_micros),
                    };
                }
                RefillEscrowOutcome::WaitForSibling { scope_id } => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "timed out waiting for sibling escrow in {scope_id}"
                    );
                    let _ = tokio::time::timeout(
                        Duration::from_millis(100),
                        self.escrow_returned.notified(),
                    )
                    .await;
                }
                RefillEscrowOutcome::Exhausted { reason, .. } => {
                    return SliceRefillOutcome::Denied {
                        code: "bound_exhausted".to_owned(),
                        reason,
                    };
                }
                RefillEscrowOutcome::Frozen { reason, .. } => {
                    return SliceRefillOutcome::Denied {
                        code: "scope_frozen".to_owned(),
                        reason,
                    };
                }
                RefillEscrowOutcome::Fenced { reason } => {
                    return SliceRefillOutcome::Denied {
                        code: "slice_fenced".to_owned(),
                        reason,
                    };
                }
            }
        }
    }
}

#[tokio::test]
async fn chunked_escrow_ws_slice_refill_wait_for_sibling_and_cost_rates_e2e() {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(OperationalDb::open(dir.path().join("operational.db")).unwrap());
    let (exec_id, attempts) = seed_execution_and_attempts(&db, 3);
    let (att_a, att_b, att_cost) = (attempts[0], attempts[1], attempts[2]);

    // 1. Mock upstream Anthropic endpoint returning 200 tokens per request
    //    (150 input + 50 output).
    let upstream_router = Router::new().route(
        "/v1/messages",
        post(|| async {
            (
                axum::http::StatusCode::OK,
                [("content-type", "application/json")],
                serde_json::json!({
                    "id": "msg_test",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-sonnet-4-6",
                    "content": [{"type": "text", "text": "ok"}],
                    "usage": {
                        "input_tokens": 150,
                        "output_tokens": 50
                    }
                })
                .to_string(),
            )
        }),
    );
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    // 2. Real in-process `kata-gateway` server backed by SQLite `GatewayJournal`.
    let journal =
        Arc::new(GatewayJournal::open(dir.path().join("gateway.db"), now_unix_ms()).unwrap());
    let mut upstreams = HashMap::new();
    upstreams.insert(
        ModelProtocol::AnthropicMessages,
        UpstreamProvider {
            base_url: format!("http://{upstream_addr}"),
            credential: "sk-ant-test-server-secret".to_owned(),
            auth_header_name: "x-api-key".to_owned(),
            auth_header_prefix: String::new(),
        },
    );
    let gw_state = Arc::new(
        GatewayServerState::new(
            Arc::clone(&journal),
            GatewayServerConfig {
                control_bearer_token: "ctrl-token".to_owned(),
                upstreams,
                max_auth_skew_ms: 60_000,
            },
        )
        .unwrap(),
    );
    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let gw_base_url = format!("http://{gw_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(gw_listener, gateway_router(gw_state)).await;
    });
    let gw_client = Arc::new(GatewayControlClient::new(&gw_base_url, "ctrl-token").unwrap());

    // 3. Real `RemoteNodeSessionServer` + `RemoteNodeClient` with `TestControlRefiller`.
    let registry = Arc::new(NodeRegistry::open(dir.path().join("admission.db")).unwrap());
    let control_sk = SigningKey::from_seed([41u8; 32]);
    let node_sk = SigningKey::from_seed([42u8; 32]);
    let token = registry
        .create_join_token(
            "refill-node",
            2,
            &control_sk.verifying_key(),
            None,
            Some(gw_base_url.clone()),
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

    let session_server = RemoteNodeSessionServer::bind(
        "127.0.0.1:0",
        Arc::clone(&registry),
        ControlSessionConfig {
            control_signing_key: control_sk.clone(),
            control_incarnation: 1,
            control_generation: 1,
            expected_release: "test-rel".to_owned(),
            expected_executor_term_hex: None,
            lease_ttl_ms: 20_000,
            renew_interval_ms: 5_000,
            kill_bound_ms: 2_000,
            settlement_slack_ms: 3_000,
        },
    )
    .await
    .unwrap();
    let ws_url = format!("ws://{}/ws", session_server.local_addr());

    let escrow_returned = Arc::new(Notify::new());
    let refiller = Arc::new(TestControlRefiller {
        db: Arc::clone(&db),
        gw_client: Arc::clone(&gw_client),
        escrow_returned: Arc::clone(&escrow_returned),
        chunk_tokens: 200,
        chunk_cost_micros: 1_000,
    });

    let accept_task = tokio::spawn(async move {
        let connected = session_server.accept_one().await.unwrap();
        connected.transport.set_slice_refiller(refiller);
        connected
    });
    let node_client = RemoteNodeClient::connect(NodeSessionClientConfig {
        control_ws_url: ws_url,
        node_signing_key: node_sk.clone(),
        pinned_control_key: control_sk.verifying_key(),
        generation: 1,
        incarnation: 1,
        release: "test-rel".to_owned(),
        executor_term_hex: "00".repeat(32),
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
    .unwrap();
    let _server_conn = accept_task.await.unwrap();
    let refill_handle = node_client.slice_refill_handle();

    // 4. Token-bounded scope `exec:<exec_id>` with limit = 400 tokens, chunk = 200.
    //    Escrow BOTH sibling slices A (200) and B (200) -> remaining = 0!
    let scope_id = format!("exec:{exec_id}");
    let slice_a = format!("slice-{att_a}");
    let slice_b = format!("slice-{att_b}");
    let deadline_ms = now_unix_ms().saturating_add(60_000);
    for (slice_id, att_id) in [(&slice_a, att_a), (&slice_b, att_b)] {
        let out = db
            .escrow_gateway_slice(&EscrowSliceRequest {
                slice_id: slice_id.clone(),
                execution_id: exec_id,
                attempt_id: att_id,
                node_id: admitted.node_id.clone(),
                node_public_key_hex: admitted.public_key_hex.clone(),
                node_incarnation: 1,
                gateway_id: gw_base_url.clone(),
                protocol: "anthropic_messages".into(),
                login_mode: "api_key".into(),
                scopes: vec![GatewayScopeSpec {
                    scope_id: scope_id.clone(),
                    token_limit: Some(400),
                    cost_limit_micros: None,
                }],
                desired_chunk_tokens: 200,
                desired_chunk_cost_micros: 0,
                deadline_unix_ms: i64::try_from(deadline_ms).unwrap(),
            })
            .unwrap();
        let EscrowSliceOutcome::Escrowed(row) = out else {
            panic!("expected Escrowed, got {out:?}");
        };
        assert_eq!(row.grant_tokens, Some(200));
        let granted = gw_client
            .grant_slice(&SliceGrantRequest {
                slice_id: slice_id.clone(),
                attempt_id: att_id.to_string(),
                lease_epoch: 1,
                node_id: admitted.node_id.clone(),
                node_public_key_hex: admitted.public_key_hex.clone(),
                node_incarnation: 1,
                node_generation: 1,
                protocol: ModelProtocol::AnthropicMessages,
                login_mode: LoginMode::ApiKey,
                allowed_models: vec!["claude-sonnet-4-6".into()],
                deadline_unix_ms: deadline_ms,
                scopes: vec![ScopeBound {
                    scope_id: scope_id.clone(),
                    max_tokens: Some(400),
                    max_cost_micros: None,
                }],
                grant_tokens: Some(200),
                grant_cost_micros: None,
                model_rates: BTreeMap::new(),
            })
            .await
            .unwrap();
        db.confirm_gateway_slice_open(slice_id, granted.gateway_generation)
            .unwrap();
    }

    // 5. Slice A sends 1st request (spends 200/200 tokens) -> 200 OK with low-water header!
    let http = reqwest::Client::new();
    let req_body = serde_json::json!({
        "model": "claude-sonnet-4-6",
        "max_tokens": 64,
        "messages": [{"role": "user", "content": "hi"}]
    })
    .to_string()
    .into_bytes();
    let r1 = sign_gateway_post(
        &http,
        &format!("{gw_base_url}/v1/messages"),
        "/v1/messages",
        &slice_a,
        &att_a.to_string(),
        1,
        &node_sk,
        &req_body,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r1.status().as_u16(), 200);
    assert_eq!(
        r1.headers()
            .get(HEADER_SLICE_LOW_WATER)
            .and_then(|v| v.to_str().ok()),
        Some("true"),
        "slice A at 200/200 must carry x-kata-slice-low-water: true"
    );

    // 6. Slice A's 2nd request hits 429 SliceGrantExhausted (should_retry: true) because
    //    slice A's 200-token chunk is spent while scope still has 200 remaining!
    let r2 = sign_gateway_post(
        &http,
        &format!("{gw_base_url}/v1/messages"),
        "/v1/messages",
        &slice_a,
        &att_a.to_string(),
        1,
        &node_sk,
        &req_body,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r2.status().as_u16(), 429);
    let err_body: GatewayErrorBody = r2.json().await.unwrap();
    assert_eq!(err_body.code, GatewayRefusalCode::SliceGrantExhausted);
    assert!(err_body.should_retry);

    // 7. Slice A requests automatic WS SliceRefill while sibling B holds the remaining 200.
    //    Refiller waits in WaitForSibling until sibling B closes with 0 spent and returns 200!
    let slice_a_for_task = slice_a.clone();
    let att_a_str = att_a.to_string();
    let refill_task = tokio::spawn(async move {
        refill_handle
            .request_slice_refill(slice_a_for_task, att_a_str, None, None)
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !refill_task.is_finished(),
        "slice A refill must wait while sibling B still holds all remaining escrow"
    );

    // Close sibling B with 0 spent -> returns 200 tokens and wakes slice A immediately!
    let closed_b = gw_client
        .revoke_slice(&slice_b, "sibling_done")
        .await
        .unwrap();
    let commit_b = db
        .complete_gateway_slice_close(
            att_b,
            &slice_b,
            closed_b.gateway_generation,
            &[],
            0,
            0,
            false,
        )
        .unwrap();
    assert!(commit_b.escrow_returned);
    escrow_returned.notify_waiters();

    let refill_outcome = tokio::time::timeout(Duration::from_secs(3), refill_task)
        .await
        .expect("sibling close must wake waiting refill")
        .unwrap();
    assert_eq!(
        refill_outcome,
        SliceRefillOutcome::Granted {
            granted_tokens: Some(200),
            granted_cost_micros: None,
        }
    );

    // 8. Slice A retries its 2nd request -> now succeeds with HTTP 200 (400/400 scope total)!
    let r3 = sign_gateway_post(
        &http,
        &format!("{gw_base_url}/v1/messages"),
        "/v1/messages",
        &slice_a,
        &att_a.to_string(),
        1,
        &node_sk,
        &req_body,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r3.status().as_u16(), 200);

    // 9. Slice A's 3rd request hits scope ceiling (400/400) -> 429 BoundExhausted (should_retry: false)!
    let r4 = sign_gateway_post(
        &http,
        &format!("{gw_base_url}/v1/messages"),
        "/v1/messages",
        &slice_a,
        &att_a.to_string(),
        1,
        &node_sk,
        &req_body,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(r4.status().as_u16(), 429);
    let err_scope: GatewayErrorBody = r4.json().await.unwrap();
    assert_eq!(err_scope.code, GatewayRefusalCode::BoundExhausted);
    assert!(!err_scope.should_retry);

    // 10. Verify cost-bound enforcement using `model_rates`:
    //     At $3/MTok input + $15/MTok output:
    //     150 input * 3_000_000 + 50 output * 15_000_000 = 1_200_000_000 / 1_000_000 = 1_200 micro-USD per call.
    //     With cost_limit_micros = 1_200, 1st call succeeds (1_200 spent) and 2nd is BoundExhausted!
    let cost_scope = format!("stage:{exec_id}:costed");
    let cost_slice = format!("slice-{att_cost}");
    let mut rates = BTreeMap::new();
    rates.insert(
        "claude-sonnet-4-6".to_owned(),
        ModelPricingRate {
            input_micro_usd_per_mtok: 3_000_000,
            output_micro_usd_per_mtok: 15_000_000,
            cache_read_micro_usd_per_mtok: 300_000,
            cache_write_micro_usd_per_mtok: 3_750_000,
        },
    );
    let cost_escrow = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: cost_slice.clone(),
            execution_id: exec_id,
            attempt_id: att_cost,
            node_id: admitted.node_id.clone(),
            node_public_key_hex: admitted.public_key_hex.clone(),
            node_incarnation: 1,
            gateway_id: gw_base_url.clone(),
            protocol: "anthropic_messages".into(),
            login_mode: "api_key".into(),
            scopes: vec![GatewayScopeSpec {
                scope_id: cost_scope.clone(),
                token_limit: None,
                cost_limit_micros: Some(1_200),
            }],
            desired_chunk_tokens: 0,
            desired_chunk_cost_micros: 1_200,
            deadline_unix_ms: i64::try_from(deadline_ms).unwrap(),
        })
        .unwrap();
    assert!(matches!(cost_escrow, EscrowSliceOutcome::Escrowed(_)));
    let cost_granted = gw_client
        .grant_slice(&SliceGrantRequest {
            slice_id: cost_slice.clone(),
            attempt_id: att_cost.to_string(),
            lease_epoch: 1,
            node_id: admitted.node_id.clone(),
            node_public_key_hex: admitted.public_key_hex.clone(),
            node_incarnation: 1,
            node_generation: 1,
            protocol: ModelProtocol::AnthropicMessages,
            login_mode: LoginMode::ApiKey,
            allowed_models: vec!["claude-sonnet-4-6".into()],
            deadline_unix_ms: deadline_ms,
            scopes: vec![ScopeBound {
                scope_id: cost_scope.clone(),
                max_tokens: None,
                max_cost_micros: Some(1_200),
            }],
            grant_tokens: None,
            grant_cost_micros: Some(1_200),
            model_rates: rates,
        })
        .await
        .unwrap();
    db.confirm_gateway_slice_open(&cost_slice, cost_granted.gateway_generation)
        .unwrap();

    let c1 = sign_gateway_post(
        &http,
        &format!("{gw_base_url}/v1/messages"),
        "/v1/messages",
        &cost_slice,
        &att_cost.to_string(),
        1,
        &node_sk,
        &req_body,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(c1.status().as_u16(), 200);

    let c2 = sign_gateway_post(
        &http,
        &format!("{gw_base_url}/v1/messages"),
        "/v1/messages",
        &cost_slice,
        &att_cost.to_string(),
        1,
        &node_sk,
        &req_body,
    )
    .send()
    .await
    .unwrap();
    assert_eq!(c2.status().as_u16(), 429);
    let cost_err: GatewayErrorBody = c2.json().await.unwrap();
    assert_eq!(cost_err.code, GatewayRefusalCode::BoundExhausted);
    assert!(!cost_err.should_retry);

    // 11. Frozen scope refusal after Unknown mark (`SliceBudget.tla::NoRefillWhenFrozen`).
    db.complete_gateway_slice_close(
        att_a,
        &slice_a,
        1,
        &[NewAdoptedGatewayMark {
            gateway_id: gw_base_url.clone(),
            gateway_generation: 1,
            mark_seq: 99,
            slice_id: slice_a.clone(),
            model: "claude-sonnet-4-6".into(),
            protocol: "anthropic_messages".into(),
            opened_at_ms: now_unix_ms(),
            closed_at_ms: Some(now_unix_ms()),
            terminal: AdoptedMarkTerminal::Unknown {
                reason: "stream_cut".into(),
                delivered: true,
            },
        }],
        400,
        0,
        true,
    )
    .unwrap();
    let frozen = db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-after-unknown".into(),
            execution_id: exec_id,
            attempt_id: Ulid::new(),
            node_id: admitted.node_id.clone(),
            node_public_key_hex: admitted.public_key_hex.clone(),
            node_incarnation: 1,
            gateway_id: gw_base_url.clone(),
            protocol: "anthropic_messages".into(),
            login_mode: "api_key".into(),
            scopes: vec![GatewayScopeSpec {
                scope_id: scope_id.clone(),
                token_limit: Some(10_000),
                cost_limit_micros: None,
            }],
            desired_chunk_tokens: 200,
            desired_chunk_cost_micros: 0,
            deadline_unix_ms: i64::try_from(deadline_ms).unwrap(),
        })
        .unwrap();
    assert!(
        matches!(frozen, EscrowSliceOutcome::ScopeFrozen { .. }),
        "scope poisoned by adopted Unknown mark must refuse new slices, got {frozen:?}"
    );
}
