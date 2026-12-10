//! End-to-end conformance suite for the Model Gateway (ADR 0003 §5, ADR 0005 Layer 4).
//!
//! Verifies every gateway invariant against external observers:
//! 1. Independent mock upstream LLM server recording exact wire headers & bodies
//!    (proving client-supplied auth headers are DROPPED and gateway credentials
//!    are injected — zero credentials ever sent to or from nodes).
//! 2. Second `SQLITE_OPEN_READ_ONLY` handle on `gateway.db` verifying fsync'd
//!    `OPEN`/`CLOSED`/`UNKNOWN` marks, `gateway_generation`, and restart crash
//!    recovery (`gateway_lost`).
//! 3. Every ADR 0003 §5 refusal code: `attempt_fenced`, `node_revoked`,
//!    `model_undeclared`, `login_mode_mismatch`, `endpoint_outside_protocol`,
//!    `deadline_passed`, `bound_exhausted` (including M0 F2 cross-slice sibling
//!    scope exhaustion!), `bound_unprovable_after_unknown_usage`, `invalid_signature`.
//! 4. `x-should-retry: false` on every `Unknown` 5xx upstream failure (M0 F3).
//! 5. Single-refresher OAuth lock mutual exclusion.
//! 6. `SliceRevoke` -> `SliceClosed` returning all marks & unspent grant +
//!    exact ADR 0003 §5 `evaluate_slice_effect_verdict`.
//! 7. Schema parity check against `cloudflare/generated/gateway-schemas.json`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use kata_crypto::SigningKey;
use kata_gateway::{
    ADMISSION_MIRROR_SCHEMA_VERSION, AdmissionMirror, AdmissionMirrorSyncRequest,
    AdmissionMirrorSyncResponse, GATEWAY_JOURNAL_SCHEMA_VERSION, GatewayContractError,
    GatewayControlClient, GatewayJournal, GatewayNodeClient, GatewayRefusalCode,
    GatewayServerConfig, GatewayServerState, LoginMode, MarkTerminal, MirroredAdmittedNode,
    MirroredRevocation, ModelPricingRate, ModelProtocol, NodeRevocationSyncRequest,
    OAuthRefreshLockRequest, ScopeBound, SliceEffectVerdict, SliceGrantRequest, SliceRefillRequest,
    UpstreamProvider, evaluate_slice_effect_verdict, export_gateway_schemas, gateway_router,
    unix_now_ms,
};
use parking_lot::Mutex;
use tokio::net::TcpListener;

const CONTROL_TOKEN: &str = "kata-gw-control-test-token";
const UPSTREAM_ANTHROPIC_KEY: &str = "kata-test-upstream-anthropic-cred";
const UPSTREAM_OPENAI_KEY: &str = "kata-test-upstream-openai-cred";

#[derive(Clone, Debug)]
struct ObservedUpstreamCall {
    path: String,
    headers: BTreeMap<String, String>,
    body: String,
}

#[derive(Default)]
struct MockUpstreamState {
    calls: Mutex<Vec<ObservedUpstreamCall>>,
    next_status: Mutex<Option<u16>>,
    next_tokens: Mutex<(u64, u64)>,
}

impl MockUpstreamState {
    fn set_next_status(&self, status: Option<u16>) {
        *self.next_status.lock() = status;
    }

    fn set_next_tokens(&self, input: u64, output: u64) {
        *self.next_tokens.lock() = (input, output);
    }

    fn calls(&self) -> Vec<ObservedUpstreamCall> {
        self.calls.lock().clone()
    }
}

async fn mock_upstream_handler(
    State(state): State<Arc<MockUpstreamState>>,
    path: axum::extract::OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut hmap = BTreeMap::new();
    for (k, v) in &headers {
        if let Ok(val) = v.to_str() {
            hmap.insert(k.as_str().to_ascii_lowercase(), val.to_owned());
        }
    }
    state.calls.lock().push(ObservedUpstreamCall {
        path: path.0.path().to_owned(),
        headers: hmap,
        body: String::from_utf8_lossy(&body).into_owned(),
    });

    if let Some(status) = state.next_status.lock().take() {
        return (
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            serde_json::to_vec(&serde_json::json!({ "error": format!("simulated HTTP {status}") }))
                .unwrap(),
        )
            .into_response();
    }

    let (input_tokens, output_tokens) = *state.next_tokens.lock();
    let payload = serde_json::json!({
        "id": "msg_mock_01",
        "content": [{ "type": "text", "text": "hello from mock upstream" }],
        "usage": {
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "cost_micros": (input_tokens + output_tokens) * 10
        }
    });
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        serde_json::to_vec(&payload).unwrap(),
    )
        .into_response()
}

async fn spawn_router(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn gateway_enforces_credentials_marks_cross_slice_bounds_revocation_and_crash_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("gateway.db");

    // 1. Start mock upstream LLM server (also tests custom base path like Cloudflare AI Gateway!).
    let upstream_state = Arc::new(MockUpstreamState::default());
    upstream_state.set_next_tokens(40, 20);
    let upstream_router = Router::new()
        .route("/cf-aig/anthropic/v1/messages", post(mock_upstream_handler))
        .route("/v1/responses", post(mock_upstream_handler))
        .with_state(Arc::clone(&upstream_state));
    let (upstream_url, upstream_handle) = spawn_router(upstream_router).await;

    // 2. Start live Linux Model Gateway.
    let journal = Arc::new(GatewayJournal::open(&db_path, unix_now_ms()).unwrap());
    let mut upstreams = HashMap::new();
    upstreams.insert(
        ModelProtocol::AnthropicMessages,
        UpstreamProvider::anthropic_api_key(
            format!("{upstream_url}/cf-aig/anthropic"),
            UPSTREAM_ANTHROPIC_KEY,
        ),
    );
    upstreams.insert(
        ModelProtocol::OpenAiResponses,
        UpstreamProvider::bearer(&upstream_url, UPSTREAM_OPENAI_KEY),
    );

    let gw_state = Arc::new(
        GatewayServerState::new(
            Arc::clone(&journal),
            GatewayServerConfig {
                control_bearer_token: CONTROL_TOKEN.to_owned(),
                upstreams,
                max_auth_skew_ms: 30_000,
            },
        )
        .unwrap(),
    );
    let (gw_url, gw_handle) = spawn_router(gateway_router(gw_state)).await;

    let control = GatewayControlClient::new(&gw_url, CONTROL_TOKEN).unwrap();
    let alpha_sk = SigningKey::from_seed([11u8; 32]);
    let beta_sk = SigningKey::from_seed([22u8; 32]);
    let node_a = GatewayNodeClient::new(&gw_url, alpha_sk.clone()).unwrap();
    let node_b = GatewayNodeClient::new(&gw_url, beta_sk.clone()).unwrap();

    let alpha_pub = hex::encode(alpha_sk.verifying_key().to_bytes());
    let beta_pub = hex::encode(beta_sk.verifying_key().to_bytes());
    let future_deadline = unix_now_ms() + 60_000;

    // 3. Grant two sibling slices sharing ONE bounded scope (`scope-run-1`, max_tokens = 100)
    //    to prove M0 F2 (cross-slice summed usage stops a sibling whose own grant is still open!).
    let grant_a = control
        .grant_slice(&SliceGrantRequest {
            slice_id: "slice-a".to_owned(),
            attempt_id: "att-a".to_owned(),
            lease_epoch: 1,
            node_id: "node-a".to_owned(),
            node_public_key_hex: alpha_pub.clone(),
            node_incarnation: 1,
            node_generation: 1,
            protocol: ModelProtocol::AnthropicMessages,
            login_mode: LoginMode::ApiKey,
            allowed_models: vec!["claude-sonnet-4".to_owned()],
            deadline_unix_ms: future_deadline,
            scopes: vec![ScopeBound {
                scope_id: "scope-run-1".to_owned(),
                max_tokens: Some(100),
                max_cost_micros: None,
            }],
            grant_tokens: Some(200),
            grant_cost_micros: None,
            model_rates: BTreeMap::new(),
        })
        .await
        .unwrap();
    assert!(grant_a.gateway_generation >= 1);

    control
        .grant_slice(&SliceGrantRequest {
            slice_id: "slice-b".to_owned(),
            attempt_id: "att-b".to_owned(),
            lease_epoch: 1,
            node_id: "node-b".to_owned(),
            node_public_key_hex: beta_pub.clone(),
            node_incarnation: 1,
            node_generation: 1,
            protocol: ModelProtocol::OpenAiResponses,
            login_mode: LoginMode::ApiKey,
            allowed_models: vec!["gpt-5".to_owned()],
            deadline_unix_ms: future_deadline,
            scopes: vec![ScopeBound {
                scope_id: "scope-run-1".to_owned(),
                max_tokens: Some(100),
                max_cost_micros: None,
            }],
            grant_tokens: Some(200),
            grant_cost_micros: None,
            model_rates: BTreeMap::new(),
        })
        .await
        .unwrap();

    // 4. Node A calls Anthropic Messages while sneaking a rogue `x-api-key` and `authorization`:
    //    gateway MUST drop client auth headers, inject `UPSTREAM_ANTHROPIC_KEY`, and record 60 tokens.
    let body_a = serde_json::to_vec(&serde_json::json!({
        "model": "claude-sonnet-4",
        "messages": [{"role": "user", "content": "hi"}]
    }))
    .unwrap();
    let resp = node_a
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "slice-a",
            "att-a",
            1,
            Some(LoginMode::ApiKey),
            &[
                ("anthropic-version", "2023-06-01"),
                ("x-api-key", "rogue-node-key"),
                ("authorization", "Bearer rogue-token"),
            ],
            body_a.clone(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status_code, 200);

    // External observer 1: inspect mock upstream's recorded headers.
    let calls = upstream_state.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].path, "/cf-aig/anthropic/v1/messages");
    assert!(calls[0].body.contains("claude-sonnet-4"));
    assert_eq!(
        calls[0].headers.get("x-api-key").map(String::as_str),
        Some(UPSTREAM_ANTHROPIC_KEY),
        "gateway must strip rogue client key and inject gateway-held credential"
    );
    assert!(
        !calls[0].headers.contains_key("authorization"),
        "rogue client authorization header must be dropped"
    );
    assert_eq!(
        calls[0]
            .headers
            .get("anthropic-version")
            .map(String::as_str),
        Some("2023-06-01"),
        "allowlisted header must pass through"
    );

    // 5. Verify exact ADR 0003 §5 refusal codes BEFORE forwarding (upstream call count stays 1!).
    // 5a. Wrong incarnation -> AttemptFenced.
    assert!(matches!(
        node_a
            .post_model_request(
                ModelProtocol::AnthropicMessages,
                "slice-a",
                "att-a",
                99,
                None,
                &[],
                body_a.clone(),
            )
            .await,
        Err(GatewayContractError::Refused {
            code: GatewayRefusalCode::AttemptFenced,
            ..
        })
    ));
    // 5b. Wrong endpoint protocol -> EndpointOutsideProtocol.
    assert!(matches!(
        node_a
            .post_model_request(
                ModelProtocol::OpenAiResponses,
                "slice-a",
                "att-a",
                1,
                None,
                &[],
                body_a.clone(),
            )
            .await,
        Err(GatewayContractError::Refused {
            code: GatewayRefusalCode::EndpointOutsideProtocol,
            ..
        })
    ));
    // 5c. Undeclared model -> ModelUndeclared.
    let bad_model =
        serde_json::to_vec(&serde_json::json!({ "model": "claude-opus-secret" })).unwrap();
    assert!(matches!(
        node_a
            .post_model_request(
                ModelProtocol::AnthropicMessages,
                "slice-a",
                "att-a",
                1,
                None,
                &[],
                bad_model,
            )
            .await,
        Err(GatewayContractError::Refused {
            code: GatewayRefusalCode::ModelUndeclared,
            ..
        })
    ));
    // 5d. Login mode mismatch -> LoginModeMismatch.
    assert!(matches!(
        node_a
            .post_model_request(
                ModelProtocol::AnthropicMessages,
                "slice-a",
                "att-a",
                1,
                Some(LoginMode::ChatGptOAuth),
                &[],
                body_a.clone(),
            )
            .await,
        Err(GatewayContractError::Refused {
            code: GatewayRefusalCode::LoginModeMismatch,
            ..
        })
    ));
    assert_eq!(
        upstream_state.calls().len(),
        1,
        "refused calls must never reach upstream"
    );

    // 6. M0 F2 cross-slice scope bound: Node B uses 50 tokens (total across scope-run-1 = 60 + 50 = 110 >= 100).
    //    Node A's own grant still has 140/200 remaining, yet Node A's next call MUST be refused `BoundExhausted`!
    upstream_state.set_next_tokens(30, 20);
    let body_b = serde_json::to_vec(&serde_json::json!({ "model": "gpt-5" })).unwrap();
    let resp_b = node_b
        .post_model_request(
            ModelProtocol::OpenAiResponses,
            "slice-b",
            "att-b",
            1,
            None,
            &[],
            body_b.clone(),
        )
        .await
        .unwrap();
    assert_eq!(resp_b.status_code, 200);

    assert!(matches!(
        node_a
            .post_model_request(
                ModelProtocol::AnthropicMessages,
                "slice-a",
                "att-a",
                1,
                None,
                &[],
                body_a.clone(),
            )
            .await,
        Err(GatewayContractError::Refused {
            code: GatewayRefusalCode::BoundExhausted,
            ..
        })
    ));

    // 7. Upstream 500 -> Unknown{delivered = false} + `x-should-retry: false` (M0 F3),
    //    AND poisons the enclosing bounded scope (`BoundUnprovableAfterUnknownUsage`)!
    control
        .grant_slice(&SliceGrantRequest {
            slice_id: "slice-u".to_owned(),
            attempt_id: "att-u".to_owned(),
            lease_epoch: 1,
            node_id: "node-a".to_owned(),
            node_public_key_hex: alpha_pub.clone(),
            node_incarnation: 1,
            node_generation: 1,
            protocol: ModelProtocol::AnthropicMessages,
            login_mode: LoginMode::ApiKey,
            allowed_models: vec!["claude-sonnet-4".to_owned()],
            deadline_unix_ms: future_deadline,
            scopes: vec![ScopeBound {
                scope_id: "scope-unknown-test".to_owned(),
                max_tokens: Some(10_000),
                max_cost_micros: None,
            }],
            grant_tokens: Some(10_000),
            grant_cost_micros: None,
            model_rates: BTreeMap::new(),
        })
        .await
        .unwrap();
    upstream_state.set_next_status(Some(500));
    let err_500 = node_a
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "slice-u",
            "att-u",
            1,
            None,
            &[],
            body_a.clone(),
        )
        .await
        .unwrap();
    assert_eq!(err_500.status_code, 500);
    assert_eq!(
        err_500.should_retry,
        Some(false),
        "M0 F3: gateway must stamp x-should-retry: false on every Unknown error"
    );

    // Next request in the poisoned scope MUST refuse `BoundUnprovableAfterUnknownUsage`.
    assert!(matches!(
        node_a
            .post_model_request(
                ModelProtocol::AnthropicMessages,
                "slice-u",
                "att-u",
                1,
                None,
                &[],
                body_a.clone(),
            )
            .await,
        Err(GatewayContractError::Refused {
            code: GatewayRefusalCode::BoundUnprovableAfterUnknownUsage,
            ..
        })
    ));

    // 8. SliceRevoke -> SliceClosed returns exact marks + unspent grant + verdict.
    let closed_a = control
        .revoke_slice("slice-a", "attempt_done")
        .await
        .unwrap();
    assert_eq!(closed_a.marks.len(), 1);
    assert_eq!(closed_a.total_tokens_used, 60);
    assert_eq!(closed_a.unspent_tokens_returned, 140);
    assert!(!closed_a.has_unknown_usage);
    assert_eq!(
        evaluate_slice_effect_verdict(&closed_a.marks, true),
        SliceEffectVerdict::OutcomeReported
    );
    assert_eq!(
        evaluate_slice_effect_verdict(&closed_a.marks, false),
        SliceEffectVerdict::ProvenAmbiguous
    );

    // Closed slice `slice-u` had only Unknown{delivered = false} -> ProvenNotPerformed!
    // Per `SliceBudget.tla`, unspent_tokens_returned MUST be 0 when has_unknown_usage == true.
    let closed_u = control.revoke_slice("slice-u", "settle").await.unwrap();
    assert!(closed_u.has_unknown_usage);
    assert_eq!(closed_u.unspent_tokens_returned, 0);
    assert_eq!(
        evaluate_slice_effect_verdict(&closed_u.marks, false),
        SliceEffectVerdict::ProvenNotPerformed
    );

    // 9. Immediate node revocation mirror cuts off Node B immediately (`NodeRevoked`).
    let rev_resp = control
        .sync_node_revocation(&NodeRevocationSyncRequest {
            node_id: "node-b".to_owned(),
            node_public_key_hex: beta_pub.clone(),
            revoked_at_unix_ms: unix_now_ms(),
            admission_seq: 1,
        })
        .await
        .unwrap();
    assert_eq!(rev_resp.node_id, "node-b");
    assert!(matches!(
        node_b
            .post_model_request(
                ModelProtocol::OpenAiResponses,
                "slice-b",
                "att-b",
                1,
                None,
                &[],
                body_b,
            )
            .await,
        Err(GatewayContractError::Refused {
            code: GatewayRefusalCode::NodeRevoked,
            ..
        })
    ));

    // 10. Single-refresher OAuth lock mutual exclusion.
    let lock1 = control
        .acquire_oauth_lock(&OAuthRefreshLockRequest {
            provider: "openai_chatgpt".to_owned(),
            holder_id: "worker-1".to_owned(),
            ttl_ms: 30_000,
        })
        .await
        .unwrap();
    assert!(lock1.acquired);
    let lock2 = control
        .acquire_oauth_lock(&OAuthRefreshLockRequest {
            provider: "openai_chatgpt".to_owned(),
            holder_id: "worker-2".to_owned(),
            ttl_ms: 30_000,
        })
        .await
        .unwrap();
    assert!(!lock2.acquired);
    assert_eq!(lock2.current_holder_id, "worker-1");

    // 11. External observer 2: second read-only SQLite handle verifies schema version & marks.
    let ro =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let user_ver: i64 = ro
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(user_ver, GATEWAY_JOURNAL_SCHEMA_VERSION);
    let mark_count: i64 = ro
        .query_row("SELECT COUNT(*) FROM marks", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mark_count, 3);
    drop(ro);

    // 12. Crash recovery: open an `Open` mark, drop the gateway without closing it,
    //     reopen `GatewayJournal::open` -> generation advances 1 -> 2 and the open
    //     mark automatically settles as `Unknown { reason: "gateway_lost", delivered: true }`!
    let crash_slice = SliceGrantRequest {
        slice_id: "slice-crash".to_owned(),
        attempt_id: "att-crash".to_owned(),
        lease_epoch: 1,
        node_id: "node-a".to_owned(),
        node_public_key_hex: alpha_pub.clone(),
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::AnthropicMessages,
        login_mode: LoginMode::ApiKey,
        allowed_models: vec!["claude-sonnet-4".to_owned()],
        deadline_unix_ms: future_deadline,
        scopes: Vec::new(),
        grant_tokens: None,
        grant_cost_micros: None,
        model_rates: BTreeMap::new(),
    };
    journal.grant_slice(&crash_slice, unix_now_ms()).unwrap();
    let admitted = journal
        .admit_and_open_mark(&kata_gateway::OpenMarkRequest {
            slice_id: "slice-crash",
            attempt_id: "att-crash",
            node_public_key_hex: &alpha_pub,
            node_incarnation: 1,
            protocol: ModelProtocol::AnthropicMessages,
            login_mode: Some(LoginMode::ApiKey),
            model: "claude-sonnet-4",
            now_unix_ms: unix_now_ms(),
        })
        .unwrap();
    assert_eq!(admitted.mark.terminal, MarkTerminal::Open);

    let initial_gen = journal.gateway_generation();
    gw_handle.abort();
    upstream_handle.abort();
    drop(journal);

    // Normal restart preserving `gateway.db` (`SliceBudget.tla::GwBoot`):
    // `gateway_generation` stays unchanged while any leftover `Open` mark
    // closes as `Unknown { reason: "gateway_lost", delivered: true }`.
    let restarted = GatewayJournal::open(&db_path, unix_now_ms()).unwrap();
    assert_eq!(restarted.gateway_generation(), initial_gen);
    let recovered_marks = restarted.list_marks(Some("slice-crash")).unwrap();
    assert_eq!(recovered_marks.len(), 1);
    assert_eq!(
        recovered_marks[0].terminal,
        MarkTerminal::Unknown {
            reason: "gateway_lost".to_owned(),
            delivered: true,
        }
    );
}

#[test]
fn cloudflare_generated_gateway_schemas_match_rust_schemars_verbatim() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("crates/gateway sits two levels beneath workspace root");
    let generated_path = workspace_root.join("cloudflare/generated/gateway-schemas.json");

    let expected = export_gateway_schemas();
    let actual_text = std::fs::read_to_string(&generated_path).unwrap_or_else(|err| {
        panic!(
            "missing {} (run schema sync): {err}",
            generated_path.display()
        )
    });
    let actual: serde_json::Value = serde_json::from_str(&actual_text).expect("valid JSON schema");
    assert_eq!(
        actual, expected,
        "cloudflare/generated/gateway-schemas.json drifted from kata_gateway_contract::export_gateway_schemas()"
    );
}

#[test]
fn extract_wire_usage_includes_anthropic_prompt_cache_tokens_without_double_counting_openai() {
    // Anthropic plain JSON: `input_tokens` is exclusive of cache read/creation tokens.
    let anthropic_json = br#"{
        "id": "msg_cache_1",
        "usage": {
            "input_tokens": 6,
            "cache_read_input_tokens": 18500,
            "cache_creation_input_tokens": 420,
            "output_tokens": 135
        }
    }"#;
    let parsed_json = kata_gateway::server::extract_wire_usage(anthropic_json);
    assert_eq!(parsed_json.input_tokens, 6 + 18500 + 420);
    assert_eq!(parsed_json.cache_read_tokens, 18500);
    assert_eq!(parsed_json.cache_creation_tokens, 420);
    assert_eq!(parsed_json.output_tokens, 135);

    // Anthropic SSE stream: `message_start` carries uncached + cache read/creation input tokens.
    let anthropic_sse = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_2\",\"usage\":{\"input_tokens\":6,\"cache_read_input_tokens\":12000,\"cache_creation_input_tokens\":300,\"output_tokens\":1}}}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":88}}\n\n",
    );
    let parsed_sse = kata_gateway::server::extract_wire_usage(anthropic_sse.as_bytes());
    assert_eq!(parsed_sse.input_tokens, 6 + 12000 + 300);
    assert_eq!(parsed_sse.cache_read_tokens, 12000);
    assert_eq!(parsed_sse.cache_creation_tokens, 300);
    assert_eq!(parsed_sse.output_tokens, 88);

    // OpenAI Responses JSON: `input_tokens` is already inclusive of `input_tokens_details.cached_tokens`.
    let openai_json = br#"{
        "usage": {
            "input_tokens": 500,
            "input_tokens_details": { "cached_tokens": 400 },
            "output_tokens": 50
        }
    }"#;
    let parsed_openai = kata_gateway::server::extract_wire_usage(openai_json);
    assert_eq!(parsed_openai.input_tokens, 500);
    assert_eq!(parsed_openai.cache_read_tokens, 400);
    assert_eq!(parsed_openai.cache_creation_tokens, 0);
    assert_eq!(parsed_openai.output_tokens, 50);
}

#[tokio::test]
async fn slice_grant_exhausted_refill_cost_pricing_and_admission_mirror_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("data/gateway.db");
    let mirror_path = dir.path().join("identity/admission_mirror.db");

    // Mock upstream that omits `cost_micros` (matching real Anthropic / OpenAI wire responses).
    let call_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let call_count_clone = Arc::clone(&call_count);
    let upstream_router = Router::new().route(
        "/v1/messages",
        post(move || {
            let calls = Arc::clone(&call_count_clone);
            async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let payload = serde_json::json!({
                    "id": "msg_cost_01",
                    "usage": {
                        "input_tokens": 20,
                        "cache_read_input_tokens": 40,
                        "cache_creation_input_tokens": 0,
                        "output_tokens": 10
                    }
                });
                (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    )],
                    serde_json::to_vec(&payload).unwrap(),
                )
            }
        }),
    );
    let (upstream_url, upstream_handle) = spawn_router(upstream_router).await;

    let mirror = Arc::new(AdmissionMirror::open(&mirror_path).unwrap());
    let journal = Arc::new(
        GatewayJournal::open_with_mirror(&db_path, Arc::clone(&mirror), unix_now_ms()).unwrap(),
    );
    let mut upstreams = HashMap::new();
    upstreams.insert(
        ModelProtocol::AnthropicMessages,
        UpstreamProvider::anthropic_api_key(&upstream_url, UPSTREAM_ANTHROPIC_KEY),
    );
    let gw_state = Arc::new(
        GatewayServerState::new(
            Arc::clone(&journal),
            GatewayServerConfig {
                control_bearer_token: CONTROL_TOKEN.to_owned(),
                upstreams,
                max_auth_skew_ms: 30_000,
            },
        )
        .unwrap(),
    );
    let (gw_url, gw_handle) = spawn_router(gateway_router(gw_state)).await;

    let control = GatewayControlClient::new(&gw_url, CONTROL_TOKEN).unwrap();
    let sk = SigningKey::from_seed([33u8; 32]);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let node = GatewayNodeClient::new(&gw_url, sk).unwrap();
    let deadline = unix_now_ms() + 60_000;

    // 1. Grant slice with small chunk (grant_tokens = 60, grant_cost_micros = 2_000) inside
    //    larger scope (max_tokens = 140, max_cost_micros = 5_000) and explicit `model_rates`.
    //    Per call: 20 uncached in * 30_000_000/MTok = 600 micros,
    //              40 cache_read  * 10_000_000/MTok = 400 micros,
    //              10 out         * 100_000_000/MTok = 1_000 micros => exact 2_000 micros, 70 tokens!
    let mut model_rates = BTreeMap::new();
    model_rates.insert(
        "claude-sonnet-4".to_owned(),
        ModelPricingRate {
            input_micro_usd_per_mtok: 30_000_000,
            output_micro_usd_per_mtok: 100_000_000,
            cache_read_micro_usd_per_mtok: 10_000_000,
            cache_write_micro_usd_per_mtok: 40_000_000,
        },
    );
    control
        .grant_slice(&SliceGrantRequest {
            slice_id: "sl-refill".to_owned(),
            attempt_id: "att-refill".to_owned(),
            lease_epoch: 1,
            node_id: "node-r".to_owned(),
            node_public_key_hex: pub_hex.clone(),
            node_incarnation: 1,
            node_generation: 1,
            protocol: ModelProtocol::AnthropicMessages,
            login_mode: LoginMode::ApiKey,
            allowed_models: vec!["claude-sonnet-4".to_owned()],
            deadline_unix_ms: deadline,
            scopes: vec![ScopeBound {
                scope_id: "scope-refill".to_owned(),
                max_tokens: Some(140),
                max_cost_micros: Some(4_000),
            }],
            grant_tokens: Some(60),
            grant_cost_micros: Some(2_000),
            model_rates,
        })
        .await
        .unwrap();

    let req_body = serde_json::to_vec(&serde_json::json!({ "model": "claude-sonnet-4" })).unwrap();

    // Call 1 succeeds (spends 70 tokens & 2_000 micros -> low-water header stamped!).
    let r1 = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-refill",
            "att-refill",
            1,
            None,
            &[],
            req_body.clone(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status_code, 200);
    assert_eq!(r1.should_retry, Some(false));
    assert!(
        r1.low_water,
        "spending >=75% of bounded slice grant stamps low-water hint"
    );

    // Call 2 hits slice chunk ceiling while enclosing scope still has 70 tokens / 2_000 micros left:
    // MUST return `SliceGrantExhausted` with `should_retry: true` and ZERO upstream calls!
    let err2 = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-refill",
            "att-refill",
            1,
            None,
            &[],
            req_body.clone(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err2,
            GatewayContractError::Refused {
                code: GatewayRefusalCode::SliceGrantExhausted,
                should_retry: true,
                ..
            }
        ),
        "expected refillable SliceGrantExhausted, got {err2:?}"
    );
    assert_eq!(call_count.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Refill slice (+80 tokens, +2_000 micros) -> Call 2 now succeeds!
    control
        .refill_slice(
            "sl-refill",
            &SliceRefillRequest {
                add_tokens: 80,
                add_cost_micros: 2_000,
                target_grant_tokens: None,
                target_grant_cost_micros: None,
            },
        )
        .await
        .unwrap();
    let r2 = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-refill",
            "att-refill",
            1,
            None,
            &[],
            req_body.clone(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status_code, 200);
    assert_eq!(call_count.load(std::sync::atomic::Ordering::SeqCst), 2);

    // Call 3 hits ENCLOSING SCOPE ceiling (140 >= 140 & 4_000 >= 4_000): Check 6 runs BEFORE
    // Check 5 so this MUST be terminal `BoundExhausted` (`should_retry: false`), NOT `SliceGrantExhausted`!
    let err3 = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-refill",
            "att-refill",
            1,
            None,
            &[],
            req_body,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err3,
            GatewayContractError::Refused {
                code: GatewayRefusalCode::BoundExhausted,
                should_retry: false,
                ..
            }
        ),
        "expected terminal BoundExhausted, got {err3:?}"
    );
    assert_eq!(call_count.load(std::sync::atomic::Ordering::SeqCst), 2);

    // Verify wire-priced cost_micros = 2_000 on each mark via `SliceClosed`.
    let closed = control.revoke_slice("sl-refill", "done").await.unwrap();
    assert_eq!(closed.total_tokens_used, 140);
    assert_eq!(closed.total_cost_micros_used, 4_000);
    assert_eq!(closed.marks.len(), 2);

    // 2. Admission mirror sync forward, rollback refusal, and persistence across `gateway.db` wipe!
    let synced = control
        .sync_admission_mirror(&AdmissionMirrorSyncRequest {
            admission_seq: 5,
            admitted_nodes: vec![MirroredAdmittedNode {
                node_id: "node-a".to_owned(),
                node_name: "alpha".to_owned(),
                public_key_hex: pub_hex.clone(),
                slots: 3,
                admitted_at_unix_ms: 1_000,
            }],
            revoked_nodes: vec![MirroredRevocation {
                node_id: "node-bad".to_owned(),
                node_name: "bad".to_owned(),
                public_key_hex: "aa".repeat(32),
                revoked_at_unix_ms: 2_000,
                mirrored_at_unix_ms: 2_000,
            }],
        })
        .await
        .unwrap();
    assert!(matches!(
        synced,
        AdmissionMirrorSyncResponse::Accepted {
            admission_seq: 5,
            ..
        }
    ));

    // Presenting rolled-back sequence (seq = 2 < 5) returns `AdmissionRolledBack` with seq 5 mirror!
    let rolled_back = control
        .sync_admission_mirror(&AdmissionMirrorSyncRequest {
            admission_seq: 2,
            admitted_nodes: vec![],
            revoked_nodes: vec![],
        })
        .await
        .unwrap();
    match rolled_back {
        AdmissionMirrorSyncResponse::AdmissionRolledBack { mirror } => {
            assert_eq!(mirror.admission_seq, 5);
            assert_eq!(mirror.revoked_nodes.len(), 1);
            assert_eq!(mirror.revoked_nodes[0].public_key_hex, "aa".repeat(32));
        }
        AdmissionMirrorSyncResponse::Accepted { .. } => {
            panic!("expected AdmissionRolledBack, got {rolled_back:?}");
        }
    }

    let snap = control.get_admission_mirror().await.unwrap();
    assert_eq!(snap.admission_seq, 5);
    assert_eq!(snap.admitted_nodes.len(), 1);
    assert_eq!(snap.revoked_nodes.len(), 1);

    // External RO SQLite check on `admission_mirror.db` + wipe `gateway.db` -> revocation survives!
    gw_handle.abort();
    upstream_handle.abort();
    drop(journal);
    drop(mirror);

    let ro_mirror = rusqlite::Connection::open_with_flags(
        &mirror_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mirror_ver: i64 = ro_mirror
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(mirror_ver, ADMISSION_MIRROR_SCHEMA_VERSION);
    drop(ro_mirror);

    std::fs::remove_file(&db_path).unwrap();
    let mirror2 = Arc::new(AdmissionMirror::open(&mirror_path).unwrap());
    let journal2 = GatewayJournal::open_with_mirror(&db_path, mirror2, unix_now_ms()).unwrap();
    assert!(journal2.is_node_revoked(&"aa".repeat(32)).unwrap());
}

#[tokio::test]
async fn streaming_post_head_cuts_incomplete_eof_sse_error_truncated_json_and_live_revoke_f3() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("gateway.db");

    #[derive(Clone, Copy)]
    enum Mode {
        StreamMidChunkError,
        AnthropicIncompleteEofPreOutput,
        OpenAiResponsesIncompleteEof,
        OpenAiChatIncompleteEof,
        AnthropicSseError,
        TruncatedJson200,
        SlowStreamForRevoke,
    }

    let mode = Arc::new(Mutex::new(Mode::StreamMidChunkError));
    let upstream_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stream_started = Arc::new(tokio::sync::Notify::new());

    let mode_h = Arc::clone(&mode);
    let calls_h = Arc::clone(&upstream_calls);
    let started_h = Arc::clone(&stream_started);

    let handler = move || {
        let mode_h = Arc::clone(&mode_h);
        let calls_h = Arc::clone(&calls_h);
        let started_h = Arc::clone(&started_h);
        async move {
            calls_h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let m = *mode_h.lock();
            match m {
                Mode::StreamMidChunkError => {
                    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
                    tokio::spawn(async move {
                        let _ = tx
                            .send(Ok(Bytes::from(
                                "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m1\",\"usage\":{\"input_tokens\":10}}}\n\n\
                                 event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"partial\"}}\n\n",
                            )))
                            .await;
                        // Give hyper a moment to flush chunk 1 over TCP before resetting the stream.
                        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                        let _ = tx
                            .send(Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionReset,
                                "simulated mid-stream reset",
                            )))
                            .await;
                    });
                    (
                        StatusCode::OK,
                        [(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("text/event-stream"),
                        )],
                        axum::body::Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx)),
                    )
                        .into_response()
                }
                Mode::AnthropicIncompleteEofPreOutput => (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream"),
                    )],
                    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m2\",\"usage\":{\"input_tokens\":10}}}\n\n",
                )
                    .into_response(),
                Mode::OpenAiResponsesIncompleteEof => (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream"),
                    )],
                    "event: response.created\ndata: {\"type\":\"response.created\"}\n\n\
                     event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n",
                )
                    .into_response(),
                Mode::OpenAiChatIncompleteEof => (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream"),
                    )],
                    "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
                )
                    .into_response(),
                Mode::AnthropicSseError => (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/event-stream"),
                    )],
                    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m3\"}}\n\n\
                     event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"overloaded\"}}\n\n",
                )
                    .into_response(),
                Mode::TruncatedJson200 => (
                    StatusCode::OK,
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    )],
                    "{\"id\":\"msg_trunc\",\"usage\":",
                )
                    .into_response(),
                Mode::SlowStreamForRevoke => {
                    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                    tokio::spawn(async move {
                        let _ = tx
                            .send(Ok(Bytes::from(
                                "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m4\"}}\n\n\
                                 event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"first\"}}\n\n",
                            )))
                            .await;
                        started_h.notify_one();
                        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                        let _ = tx
                            .send(Ok(Bytes::from(
                                "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
                            )))
                            .await;
                    });
                    (
                        StatusCode::OK,
                        [(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("text/event-stream"),
                        )],
                        axum::body::Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx)),
                    )
                        .into_response()
                }
            }
        }
    };

    let upstream_router = Router::new()
        .route("/v1/messages", post(handler.clone()))
        .route("/v1/responses", post(handler.clone()))
        .route("/v1/chat/completions", post(handler));
    let (upstream_url, upstream_handle) = spawn_router(upstream_router).await;

    let journal = Arc::new(GatewayJournal::open(&db_path, unix_now_ms()).unwrap());
    let mut upstreams = HashMap::new();
    upstreams.insert(
        ModelProtocol::AnthropicMessages,
        UpstreamProvider::anthropic_api_key(&upstream_url, UPSTREAM_ANTHROPIC_KEY),
    );
    upstreams.insert(
        ModelProtocol::OpenAiResponses,
        UpstreamProvider::bearer(&upstream_url, UPSTREAM_OPENAI_KEY),
    );
    upstreams.insert(
        ModelProtocol::OpenAiChatCompletions,
        UpstreamProvider::bearer(&upstream_url, UPSTREAM_OPENAI_KEY),
    );
    let gw_state = Arc::new(
        GatewayServerState::new(
            Arc::clone(&journal),
            GatewayServerConfig {
                control_bearer_token: CONTROL_TOKEN.to_owned(),
                upstreams,
                max_auth_skew_ms: 30_000,
            },
        )
        .unwrap(),
    );
    let (gw_url, gw_handle) = spawn_router(gateway_router(gw_state)).await;

    let control = GatewayControlClient::new(&gw_url, CONTROL_TOKEN).unwrap();
    let sk = SigningKey::from_seed([44u8; 32]);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let node = GatewayNodeClient::new(&gw_url, sk).unwrap();
    let deadline = unix_now_ms() + 60_000;

    let grant = |slice_id: &str, protocol: ModelProtocol, model: &str| {
        let control = &control;
        let pub_hex = pub_hex.clone();
        let slice_id = slice_id.to_owned();
        let model = model.to_owned();
        async move {
            control
                .grant_slice(&SliceGrantRequest {
                    slice_id: slice_id.clone(),
                    attempt_id: format!("att-{slice_id}"),
                    lease_epoch: 1,
                    node_id: "node-f3".to_owned(),
                    node_public_key_hex: pub_hex,
                    node_incarnation: 1,
                    node_generation: 1,
                    protocol,
                    login_mode: LoginMode::ApiKey,
                    allowed_models: vec![model],
                    deadline_unix_ms: deadline,
                    scopes: Vec::new(),
                    grant_tokens: None,
                    grant_cost_micros: None,
                    model_rates: BTreeMap::new(),
                })
                .await
                .unwrap();
        }
    };

    let body_claude =
        serde_json::to_vec(&serde_json::json!({ "model": "claude-sonnet-4" })).unwrap();
    let body_gpt = serde_json::to_vec(&serde_json::json!({ "model": "gpt-5" })).unwrap();

    // Case 1: Mid-stream upstream error after 200 SSE head + output delta.
    grant(
        "sl-cut",
        ModelProtocol::AnthropicMessages,
        "claude-sonnet-4",
    )
    .await;
    *mode.lock() = Mode::StreamMidChunkError;
    let resp1 = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-cut",
            "att-sl-cut",
            1,
            None,
            &[],
            body_claude.clone(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status_code, 200);
    assert_eq!(resp1.should_retry, Some(false));
    let text1 = String::from_utf8_lossy(&resp1.body);
    assert!(
        text1.contains("partial")
            && text1.contains("kata_gateway_stream_cut")
            && text1.contains("\"should_retry\":false"),
        "expected partial output followed by in-band SSE cut sentinel, got {text1:?}"
    );
    assert_eq!(upstream_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let marks1 = control.list_marks(Some("sl-cut")).await.unwrap();
    assert_eq!(marks1.len(), 1);
    assert!(
        matches!(
            &marks1[0].terminal,
            MarkTerminal::Unknown { reason, delivered: true }
                if reason.starts_with("upstream_stream_cut_post_head")
        ),
        "expected Unknown{{delivered: true}}, got {:?}",
        marks1[0].terminal
    );

    // Case 2a: Anthropic clean EOF without `message_stop` (before output -> delivered: false!).
    grant(
        "sl-eof-a",
        ModelProtocol::AnthropicMessages,
        "claude-sonnet-4",
    )
    .await;
    *mode.lock() = Mode::AnthropicIncompleteEofPreOutput;
    let resp2a = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-eof-a",
            "att-sl-eof-a",
            1,
            None,
            &[],
            body_claude.clone(),
        )
        .await
        .unwrap();
    assert_eq!(resp2a.should_retry, Some(false));
    assert!(String::from_utf8_lossy(&resp2a.body).contains("kata_gateway_stream_cut"));
    let eof_anthropic_marks = control.list_marks(Some("sl-eof-a")).await.unwrap();
    assert_eq!(
        eof_anthropic_marks[0].terminal,
        MarkTerminal::Unknown {
            reason: "upstream_stream_incomplete_eof".to_owned(),
            delivered: false,
        }
    );

    // Case 2b: OpenAI Responses clean EOF without `response.completed` (after output -> delivered: true!).
    grant("sl-eof-r", ModelProtocol::OpenAiResponses, "gpt-5").await;
    *mode.lock() = Mode::OpenAiResponsesIncompleteEof;
    let _ = node
        .post_model_request(
            ModelProtocol::OpenAiResponses,
            "sl-eof-r",
            "att-sl-eof-r",
            1,
            None,
            &[],
            body_gpt.clone(),
        )
        .await
        .unwrap();
    let eof_responses_marks = control.list_marks(Some("sl-eof-r")).await.unwrap();
    assert_eq!(
        eof_responses_marks[0].terminal,
        MarkTerminal::Unknown {
            reason: "upstream_stream_incomplete_eof".to_owned(),
            delivered: true,
        }
    );

    // Case 2c: OpenAI Chat Completions clean EOF without `[DONE]`.
    grant("sl-eof-c", ModelProtocol::OpenAiChatCompletions, "gpt-5").await;
    *mode.lock() = Mode::OpenAiChatIncompleteEof;
    let _ = node
        .post_model_request(
            ModelProtocol::OpenAiChatCompletions,
            "sl-eof-c",
            "att-sl-eof-c",
            1,
            None,
            &[],
            body_gpt,
        )
        .await
        .unwrap();
    let eof_chat_marks = control.list_marks(Some("sl-eof-c")).await.unwrap();
    assert_eq!(
        eof_chat_marks[0].terminal,
        MarkTerminal::Unknown {
            reason: "upstream_stream_incomplete_eof".to_owned(),
            delivered: true,
        }
    );

    // Case 3: Mid-stream SSE `error` event under HTTP 200 -> Unknown (delivered: false), NOT Completed!
    grant(
        "sl-sse-err",
        ModelProtocol::AnthropicMessages,
        "claude-sonnet-4",
    )
    .await;
    *mode.lock() = Mode::AnthropicSseError;
    let _ = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-sse-err",
            "att-sl-sse-err",
            1,
            None,
            &[],
            body_claude.clone(),
        )
        .await
        .unwrap();
    let marks3 = control.list_marks(Some("sl-sse-err")).await.unwrap();
    assert!(
        matches!(
            &marks3[0].terminal,
            MarkTerminal::Unknown { reason, delivered: false } if reason.starts_with("upstream_sse_error")
        ),
        "expected Unknown for mid-stream SSE error, got {:?}",
        marks3[0].terminal
    );

    // Case 4: Truncated HTTP 200 JSON body -> HTTP 502 + x-should-retry: false + Unknown{delivered: false}.
    grant(
        "sl-json-trunc",
        ModelProtocol::AnthropicMessages,
        "claude-sonnet-4",
    )
    .await;
    *mode.lock() = Mode::TruncatedJson200;
    let err4 = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-json-trunc",
            "att-sl-json-trunc",
            1,
            None,
            &[],
            body_claude.clone(),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err4,
        GatewayContractError::Refused {
            should_retry: false,
            ..
        }
    ));
    let marks4 = control.list_marks(Some("sl-json-trunc")).await.unwrap();
    assert_eq!(
        marks4[0].terminal,
        MarkTerminal::Unknown {
            reason: "upstream_json_truncated".to_owned(),
            delivered: false,
        }
    );

    // Case 5: Active stream cut immediately by `SliceRevoke` + immutable mark close!
    grant(
        "sl-live-rev",
        ModelProtocol::AnthropicMessages,
        "claude-sonnet-4",
    )
    .await;
    *mode.lock() = Mode::SlowStreamForRevoke;
    let node_task = tokio::spawn({
        let gw_url = gw_url.clone();
        let sk = SigningKey::from_seed([44u8; 32]);
        let body = body_claude.clone();
        async move {
            let client = GatewayNodeClient::new(&gw_url, sk).unwrap();
            client
                .post_model_request(
                    ModelProtocol::AnthropicMessages,
                    "sl-live-rev",
                    "att-sl-live-rev",
                    1,
                    None,
                    &[],
                    body,
                )
                .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), stream_started.notified())
        .await
        .expect("upstream slow stream should start");
    let closed_rev = control
        .revoke_slice("sl-live-rev", "slice_revoked_cut")
        .await
        .unwrap();
    assert!(closed_rev.has_unknown_usage);
    assert_eq!(closed_rev.unspent_tokens_returned, 0);
    // Downstream node request must finish promptly (NOT wait 30s!) with the cut sentinel!
    let resp5 = tokio::time::timeout(std::time::Duration::from_secs(5), node_task)
        .await
        .expect("SliceRevoke must abort active upstream stream immediately")
        .unwrap()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&resp5.body).contains("kata_gateway_stream_cut"),
        "revoked live stream must emit cut sentinel"
    );
    // Attempt a late `close_mark` with `Completed` -> MUST be ignored (`AND terminal_kind = 'open'`)!
    journal
        .close_mark(
            closed_rev.marks[0].gateway_generation,
            closed_rev.marks[0].mark_seq,
            &MarkTerminal::Completed {
                usage: kata_gateway::MarkUsage::default(),
                delivered: true,
            },
            unix_now_ms(),
        )
        .unwrap();
    let final_marks = control.list_marks(Some("sl-live-rev")).await.unwrap();
    assert!(
        matches!(
            &final_marks[0].terminal,
            MarkTerminal::Unknown { reason, delivered: true } if reason == "slice_revoked_cut"
        ),
        "late close_mark must NEVER overwrite revoked Unknown mark: {:?}",
        final_marks[0].terminal
    );

    // Refilling a slice with an Unknown mark must be refused `BoundUnprovableAfterUnknownUsage`.
    let refill_unknown_err = control
        .refill_slice(
            "sl-eof-a",
            &SliceRefillRequest {
                add_tokens: 100,
                add_cost_micros: 0,
                target_grant_tokens: None,
                target_grant_cost_micros: None,
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            refill_unknown_err,
            GatewayContractError::Refused {
                code: GatewayRefusalCode::BoundUnprovableAfterUnknownUsage,
                ..
            }
        ),
        "expected BoundUnprovableAfterUnknownUsage on refill of unknown slice, got {refill_unknown_err:?}"
    );

    gw_handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn gateway_l3_hardening_live_revoke_connect_mirror_wipe_and_usage_invariants() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. P0-3: Normal restart preserves `gateway_generation`; wiping `gateway.db`
    //    while keeping `admission_mirror.db` advances `gateway_generation` strictly +1.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("gateway.db");
    let mirror_path = dir.path().join("admission_mirror.db");
    let mirror1 = Arc::new(kata_gateway::AdmissionMirror::open(&mirror_path).unwrap());
    let j1 = GatewayJournal::open_with_mirror(&db_path, mirror1, unix_now_ms()).unwrap();
    let gen1 = j1.gateway_generation();
    assert!(gen1 >= 1);
    drop(j1);

    let mirror2 = Arc::new(kata_gateway::AdmissionMirror::open(&mirror_path).unwrap());
    let j2 = GatewayJournal::open_with_mirror(&db_path, mirror2, unix_now_ms()).unwrap();
    assert_eq!(
        j2.gateway_generation(),
        gen1,
        "normal restart with intact gateway.db must preserve gateway_generation"
    );
    drop(j2);

    std::fs::remove_file(&db_path).unwrap();
    let mirror3 = Arc::new(kata_gateway::AdmissionMirror::open(&mirror_path).unwrap());
    let j3 = GatewayJournal::open_with_mirror(&db_path, mirror3, unix_now_ms()).unwrap();
    assert_eq!(
        j3.gateway_generation(),
        gen1 + 1,
        "wiped gateway.db must bump gateway_generation via surviving AdmissionMirror"
    );
    drop(j3);

    // 2. P0-1 & P0-6: Live SliceRevoke cancels stalled upstream connect immediately;
    //    HTTP 200 non-object JSON -> 502 Unknown; HTTP 200 missing usage -> Unknown;
    //    cost-bounded HTTP 200 missing cost -> Unknown; `usage.iterations[]` summed.
    let mode = Arc::new(AtomicUsize::new(0));
    let connect_entered = Arc::new(tokio::sync::Notify::new());
    let mode_h = Arc::clone(&mode);
    let entered_h = Arc::clone(&connect_entered);
    let upstream_router = Router::new()
        .route(
            "/v1/messages",
            post(move |_headers: HeaderMap, _body: Bytes| {
                let mode_h = Arc::clone(&mode_h);
                let entered_h = Arc::clone(&entered_h);
                async move {
                    match mode_h.load(Ordering::SeqCst) {
                        0 => {
                            // Mode 0: hang before response headers to test P0-1 revoke during connect.
                            entered_h.notify_waiters();
                            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                            (
                                StatusCode::OK,
                                [(axum::http::header::CONTENT_TYPE, "application/json")],
                                Bytes::from_static(br#"{"usage":{"input_tokens":1,"output_tokens":1}}"#),
                            )
                        }
                        1 => {
                            // Mode 1: non-object JSON array.
                            (
                                StatusCode::OK,
                                [(axum::http::header::CONTENT_TYPE, "application/json")],
                                Bytes::from_static(b"[1, 2, 3]"),
                            )
                        }
                        2 => {
                            // Mode 2: HTTP 200 JSON missing usage.
                            (
                                StatusCode::OK,
                                [(axum::http::header::CONTENT_TYPE, "application/json")],
                                Bytes::from_static(br#"{"id":"msg_no_usage","content":[]}"#),
                            )
                        }
                        _ => {
                            // Mode 3: `usage.iterations[]` summing when top-level counts are 0.
                            (
                                StatusCode::OK,
                                [(axum::http::header::CONTENT_TYPE, "application/json")],
                                Bytes::from_static(
                                    br#"{"id":"msg_iter","usage":{"input_tokens":0,"output_tokens":0,"iterations":[{"input_tokens":40,"output_tokens":10},{"input_tokens":20,"output_tokens":5}]}}"#,
                                ),
                            )
                        }
                    }
                }
            }),
        )
        .route(
            "/v1/chat/completions",
            post(|| async {
                // OpenAI Chat Completions with tokens but NO `usage.cost` on cost-bounded slice.
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    Bytes::from_static(
                        br#"{"id":"chatcmpl_1","usage":{"prompt_tokens":10,"completion_tokens":5}}"#,
                    ),
                )
            }),
        );
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_router).await;
    });

    let upstream_url = format!("http://{upstream_addr}");
    let gw_db = dir.path().join("gw_l3.db");
    let journal = Arc::new(GatewayJournal::open(&gw_db, unix_now_ms()).unwrap());
    let mut upstreams = HashMap::new();
    upstreams.insert(
        ModelProtocol::AnthropicMessages,
        UpstreamProvider::anthropic_api_key(&upstream_url, "sk-ant-l3"),
    );
    upstreams.insert(
        ModelProtocol::OpenAiChatCompletions,
        UpstreamProvider::bearer(&upstream_url, "sk-oai-l3"),
    );
    let state = Arc::new(
        GatewayServerState::new(
            Arc::clone(&journal),
            GatewayServerConfig {
                control_bearer_token: "l3-token".to_owned(),
                upstreams,
                max_auth_skew_ms: 30_000,
            },
        )
        .unwrap(),
    );
    let (gw_url, gw_handle) = spawn_router(gateway_router(state)).await;

    let control = GatewayControlClient::new(&gw_url, "l3-token").unwrap();
    assert_eq!(
        control.healthz_generation().await.unwrap(),
        Some(journal.gateway_generation())
    );

    let key = SigningKey::from_seed([0x6B; 32]);
    let pub_hex = hex::encode(key.verifying_key().to_bytes());
    let node = Arc::new(GatewayNodeClient::new(&gw_url, key).unwrap());
    let deadline = unix_now_ms() + 60_000;

    let grant_anth = |id: &str| SliceGrantRequest {
        slice_id: id.to_owned(),
        attempt_id: format!("att-{id}"),
        lease_epoch: 1,
        node_id: "node-l3".to_owned(),
        node_public_key_hex: pub_hex.clone(),
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::AnthropicMessages,
        login_mode: LoginMode::ApiKey,
        allowed_models: vec!["claude-sonnet-4".to_owned()],
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(1_000),
        grant_cost_micros: None,
        model_rates: BTreeMap::new(),
    };

    // 2a. P0-1: Revoke while upstream connect is hung -> cancels promptly without waiting 30s.
    control.grant_slice(&grant_anth("sl-hang")).await.unwrap();
    mode.store(0, Ordering::SeqCst);
    let node_clone = Arc::clone(&node);
    let req_task = tokio::spawn(async move {
        node_clone
            .post_model_request(
                ModelProtocol::AnthropicMessages,
                "sl-hang",
                "att-sl-hang",
                1,
                None,
                &[],
                br#"{"model":"claude-sonnet-4","stream":false}"#.to_vec(),
            )
            .await
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        connect_entered.notified(),
    )
    .await
    .expect("upstream connect should start");
    let closed_hang = control
        .revoke_slice("sl-hang", "abort_hung_connect")
        .await
        .unwrap();
    assert!(closed_hang.has_unknown_usage);
    let hang_err = tokio::time::timeout(std::time::Duration::from_secs(5), req_task)
        .await
        .expect("SliceRevoke must wake hung upstream connect promptly via wait_for")
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(
            hang_err,
            GatewayContractError::Refused {
                code: GatewayRefusalCode::AttemptFenced,
                should_retry: false,
                ..
            }
        ),
        "expected AttemptFenced on live revoke during connect, got {hang_err:?}"
    );

    // 2b. P0-6: Non-object JSON array -> 502 + Unknown{upstream_json_non_object, delivered: false}.
    control.grant_slice(&grant_anth("sl-nonobj")).await.unwrap();
    mode.store(1, Ordering::SeqCst);
    let nonobj_err = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-nonobj",
            "att-sl-nonobj",
            1,
            None,
            &[],
            br#"{"model":"claude-sonnet-4","stream":false}"#.to_vec(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            nonobj_err,
            GatewayContractError::Refused {
                should_retry: false,
                ..
            }
        ),
        "expected non-retryable refusal for non-object JSON, got {nonobj_err:?}"
    );
    assert_eq!(
        control.list_marks(Some("sl-nonobj")).await.unwrap()[0].terminal,
        MarkTerminal::Unknown {
            reason: "upstream_json_non_object".to_owned(),
            delivered: false,
        }
    );

    // 2c. P0-6: HTTP 200 missing usage -> Unknown{upstream_usage_missing, delivered: true}.
    control
        .grant_slice(&grant_anth("sl-nousage"))
        .await
        .unwrap();
    mode.store(2, Ordering::SeqCst);
    let nousage_resp = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-nousage",
            "att-sl-nousage",
            1,
            None,
            &[],
            br#"{"model":"claude-sonnet-4","stream":false}"#.to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(nousage_resp.status_code, 200);
    assert_eq!(
        control.list_marks(Some("sl-nousage")).await.unwrap()[0].terminal,
        MarkTerminal::Unknown {
            reason: "upstream_usage_missing".to_owned(),
            delivered: true,
        }
    );

    // 2d. P0-6: `usage.iterations[]` summing -> Completed with 60 in + 15 out.
    control.grant_slice(&grant_anth("sl-iter")).await.unwrap();
    mode.store(3, Ordering::SeqCst);
    let iter_resp = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-iter",
            "att-sl-iter",
            1,
            None,
            &[],
            br#"{"model":"claude-sonnet-4","stream":false}"#.to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(iter_resp.status_code, 200);
    assert_eq!(
        control.list_marks(Some("sl-iter")).await.unwrap()[0].terminal,
        MarkTerminal::Completed {
            usage: kata_gateway::MarkUsage {
                input_tokens: 60,
                output_tokens: 15,
                cache_read_tokens: 0,
                cache_creation_tokens: 0,
                cost_micros: None,
            },
            delivered: true,
        }
    );

    // 2e. P0-6: Cost-bounded Chat Completions missing `usage.cost` -> Unknown{upstream_cost_missing}.
    control
        .grant_slice(&SliceGrantRequest {
            slice_id: "sl-nocost".to_owned(),
            attempt_id: "att-sl-nocost".to_owned(),
            lease_epoch: 1,
            node_id: "node-l3".to_owned(),
            node_public_key_hex: pub_hex.clone(),
            node_incarnation: 1,
            node_generation: 1,
            protocol: ModelProtocol::OpenAiChatCompletions,
            login_mode: LoginMode::ApiKey,
            allowed_models: vec!["openai/gpt-5".to_owned()],
            deadline_unix_ms: deadline,
            scopes: vec![ScopeBound {
                scope_id: "exec:cost-bound".to_owned(),
                max_tokens: None,
                max_cost_micros: Some(10_000),
            }],
            grant_tokens: None,
            grant_cost_micros: Some(5_000),
            model_rates: BTreeMap::new(),
        })
        .await
        .unwrap();
    let nocost_resp = node
        .post_model_request(
            ModelProtocol::OpenAiChatCompletions,
            "sl-nocost",
            "att-sl-nocost",
            1,
            None,
            &[],
            br#"{"model":"openai/gpt-5","stream":false}"#.to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(nocost_resp.status_code, 200);
    assert_eq!(
        control.list_marks(Some("sl-nocost")).await.unwrap()[0].terminal,
        MarkTerminal::Unknown {
            reason: "upstream_cost_missing".to_owned(),
            delivered: true,
        }
    );

    // 2f. P1-2: Idempotent refill with `target_grant_tokens` does NOT double-credit.
    control.grant_slice(&grant_anth("sl-idem")).await.unwrap();
    let idem_req = SliceRefillRequest {
        add_tokens: 500,
        add_cost_micros: 0,
        target_grant_tokens: Some(1_500),
        target_grant_cost_micros: None,
    };
    control.refill_slice("sl-idem", &idem_req).await.unwrap();
    control.refill_slice("sl-idem", &idem_req).await.unwrap();
    let closed_idem = control.revoke_slice("sl-idem", "done").await.unwrap();
    assert_eq!(
        closed_idem.unspent_tokens_returned, 1_500,
        "idempotent retry of SliceRefillRequest with target_grant_tokens must not double-add"
    );

    gw_handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn cf_access_headers_pass_edge_gate_refuse_redirects_and_never_leak_upstream() {
    use axum::body::Body;
    use axum::extract::Request;
    use axum::http::{HeaderValue, StatusCode};
    use axum::middleware::{self, Next};
    use axum::response::{IntoResponse, Response};
    use kata_gateway::{CfAccessAuth, HEADER_CF_ACCESS_CLIENT_ID, HEADER_CF_ACCESS_CLIENT_SECRET};

    let tmp = tempfile::tempdir().unwrap();
    let seen_upstream_headers: Arc<Mutex<Vec<BTreeMap<String, String>>>> =
        Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_upstream_headers);

    let upstream_app = Router::new().route(
        "/v1/messages",
        post(move |headers: HeaderMap, _body: Bytes| {
            let seen = Arc::clone(&seen_clone);
            async move {
                let mut map = BTreeMap::new();
                for (k, v) in &headers {
                    if let Ok(s) = v.to_str() {
                        map.insert(k.as_str().to_owned(), s.to_owned());
                    }
                }
                seen.lock().push(map);
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    Bytes::from_static(
                        br#"{"id":"msg_cf_1","usage":{"input_tokens":10,"output_tokens":5}}"#,
                    ),
                )
            }
        }),
    );
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://{}", upstream_listener.local_addr().unwrap());
    let upstream_handle = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_app).await;
    });

    let journal =
        Arc::new(GatewayJournal::open(tmp.path().join("gateway.db"), unix_now_ms()).unwrap());
    let mut upstreams = HashMap::new();
    upstreams.insert(
        ModelProtocol::AnthropicMessages,
        UpstreamProvider::anthropic_api_key(&upstream_url, "sk-ant-real"),
    );
    let state = Arc::new(
        GatewayServerState::new(
            Arc::clone(&journal),
            GatewayServerConfig {
                control_bearer_token: "ctrl-token".to_owned(),
                upstreams,
                max_auth_skew_ms: 30_000,
            },
        )
        .unwrap(),
    );

    // Wrap `gateway_router` in a simulated Cloudflare Access edge layer that
    // redirects unauthenticated or wrong-role requests (HTTP 302 -> HTML login).
    async fn cf_access_edge(req: Request<Body>, next: Next) -> Response {
        let path = req.uri().path();
        if path == "/cdn-cgi/access/login" {
            return (
                StatusCode::OK,
                [("content-type", "text/html")],
                "<html><body>Cloudflare Access Login</body></html>",
            )
                .into_response();
        }
        let cid = req
            .headers()
            .get(HEADER_CF_ACCESS_CLIENT_ID)
            .and_then(|v| v.to_str().ok());
        let csec = req
            .headers()
            .get(HEADER_CF_ACCESS_CLIENT_SECRET)
            .and_then(|v| v.to_str().ok());
        let allowed = if path.starts_with("/control/") {
            cid == Some("ctrl-id") && csec == Some("ctrl-secret")
        } else {
            (cid == Some("ctrl-id") && csec == Some("ctrl-secret"))
                || (cid == Some("wrk-id") && csec == Some("wrk-secret"))
        };
        if !allowed {
            let mut resp = StatusCode::FOUND.into_response();
            resp.headers_mut().insert(
                axum::http::header::LOCATION,
                HeaderValue::from_static("/cdn-cgi/access/login"),
            );
            return resp;
        }
        next.run(req).await
    }

    let edge_app = gateway_router(state)
        .route(
            "/cdn-cgi/access/login",
            axum::routing::get(|| async {
                (
                    StatusCode::OK,
                    [("content-type", "text/html")],
                    "<html><body>Cloudflare Access Login</body></html>",
                )
            }),
        )
        .layer(middleware::from_fn(cf_access_edge));
    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_url = format!("http://{}", gw_listener.local_addr().unwrap());
    let gw_handle = tokio::spawn(async move {
        let _ = axum::serve(gw_listener, edge_app).await;
    });

    // 1. Unauthenticated client MUST fail closed on HTTP 302 (never follow redirect to HTML login).
    let unauth_ctrl = GatewayControlClient::new(&gw_url, "ctrl-token").unwrap();
    let err = unauth_ctrl.healthz().await.unwrap_err();
    assert!(
        err.to_string().contains("302"),
        "expected HTTP 302 refusal without CF Access headers, got: {err}"
    );

    // 2. Worker Access token is blocked on `/control/*` (role separation at the edge).
    let wrk_auth = CfAccessAuth::new("wrk-id", "wrk-secret").unwrap();
    let wrong_role_ctrl = GatewayControlClient::new(&gw_url, "ctrl-token")
        .unwrap()
        .with_cf_access(wrk_auth.clone());
    assert!(wrong_role_ctrl.healthz().await.is_ok());
    assert!(wrong_role_ctrl.list_marks(None).await.is_err());

    // 3. Control Access token passes `/healthz` and `/control/v1/*`.
    let ctrl_auth = CfAccessAuth::new("ctrl-id", "ctrl-secret").unwrap();
    let ctrl = GatewayControlClient::new(&gw_url, "ctrl-token")
        .unwrap()
        .with_cf_access(ctrl_auth);
    assert!(ctrl.healthz().await.is_ok());

    let node_key = SigningKey::from_seed([0xAB; 32]);
    let node_pub = hex::encode(node_key.verifying_key().to_bytes());
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-cf-1".to_owned(),
        attempt_id: "att-cf-1".to_owned(),
        lease_epoch: 1,
        node_id: "node-cf".to_owned(),
        node_public_key_hex: node_pub,
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::AnthropicMessages,
        login_mode: LoginMode::ApiKey,
        allowed_models: vec!["claude-sonnet-4-6".to_owned()],
        deadline_unix_ms: unix_now_ms() + 60_000,
        scopes: vec![],
        grant_tokens: Some(1_000),
        grant_cost_micros: None,
        model_rates: BTreeMap::new(),
    })
    .await
    .unwrap();

    // 4. Worker Access token passes `/v1/messages`, and CF-Access-* headers are NEVER forwarded upstream.
    let node = GatewayNodeClient::new(&gw_url, node_key)
        .unwrap()
        .with_cf_access(wrk_auth);
    let resp = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-cf-1",
            "att-cf-1",
            1,
            None,
            &[],
            br#"{"model":"claude-sonnet-4-6","stream":false}"#.to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status_code, 200);

    {
        let forwarded = seen_upstream_headers.lock();
        assert_eq!(forwarded.len(), 1);
        assert!(
            !forwarded[0].contains_key(HEADER_CF_ACCESS_CLIENT_ID),
            "CF-Access-Client-Id must NEVER be forwarded upstream"
        );
        assert!(
            !forwarded[0].contains_key(HEADER_CF_ACCESS_CLIENT_SECRET),
            "CF-Access-Client-Secret must NEVER be forwarded upstream"
        );
        assert_eq!(
            forwarded[0].get("x-api-key").map(String::as_str),
            Some("sk-ant-real")
        );
    }

    // 5. Non-JSON 200 HTML response on `/healthz` is refused cleanly.
    let html_app = Router::new().route(
        "/healthz",
        axum::routing::get(|| async {
            (
                StatusCode::OK,
                [("content-type", "text/html")],
                "<html>login</html>",
            )
        }),
    );
    let (html_url, html_handle) = spawn_router(html_app).await;
    let html_ctrl = GatewayControlClient::new(&html_url, "ctrl-token").unwrap();
    let html_err = html_ctrl.healthz().await.unwrap_err();
    assert!(
        html_err.to_string().contains("non-JSON"),
        "expected non-JSON refusal on HTML healthz, got: {html_err}"
    );

    html_handle.abort();
    gw_handle.abort();
    upstream_handle.abort();
}

/// Regression test for live SSE mark settlement: when upstream delivers
/// `response.completed` (with usage) and the downstream client immediately
/// closes the HTTP response stream upon seeing the terminal event — before
/// upstream sends TCP/H2 EOF — `kata-gateway` MUST settle the mark as
/// `Completed` with the observed usage instead of poisoning the slice/scope
/// with `Unknown { reason: "downstream_disconnected" }`.
#[tokio::test]
async fn sse_downstream_disconnect_after_terminal_event_settles_completed() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("gateway.db");

    let upstream_app = Router::new().route(
        "/v1/responses",
        post(|| async move {
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            tokio::spawn(async move {
                let _ = tx
                    .send(Ok(Bytes::from(
                        "event: response.created\ndata: {\"type\":\"response.created\"}\n\n\
                         event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_done\",\"status\":\"completed\",\"usage\":{\"input_tokens\":120,\"output_tokens\":30}}}\n\n",
                    )))
                    .await;
                // Keep upstream open briefly after terminal event so downstream
                // disconnects before upstream sends EOF (exact real-world H2 race).
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            });
            (
                StatusCode::OK,
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/event-stream"),
                )],
                axum::body::Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx)),
            )
        }),
    );
    let (upstream_url, upstream_handle) = spawn_router(upstream_app).await;

    let journal = Arc::new(GatewayJournal::open(&db_path, unix_now_ms()).unwrap());
    let mut upstreams = HashMap::new();
    upstreams.insert(
        ModelProtocol::OpenAiResponses,
        UpstreamProvider::bearer(&upstream_url, UPSTREAM_OPENAI_KEY),
    );
    let gw_state = Arc::new(
        GatewayServerState::new(
            Arc::clone(&journal),
            GatewayServerConfig {
                control_bearer_token: CONTROL_TOKEN.to_owned(),
                upstreams,
                max_auth_skew_ms: 30_000,
            },
        )
        .unwrap(),
    );
    let (gw_url, gw_handle) = spawn_router(gateway_router(gw_state)).await;

    let ctrl = GatewayControlClient::new(&gw_url, CONTROL_TOKEN).unwrap();
    let sk = SigningKey::from_seed([55u8; 32]);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-sse-close".to_owned(),
        attempt_id: "att-sse-close".to_owned(),
        lease_epoch: 1,
        node_id: "node-sse-close".to_owned(),
        node_public_key_hex: pub_hex,
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::OpenAiResponses,
        login_mode: LoginMode::ApiKey,
        allowed_models: vec!["gpt-6-luna".to_owned()],
        deadline_unix_ms: unix_now_ms() + 60_000,
        scopes: Vec::new(),
        grant_tokens: Some(10_000),
        grant_cost_micros: None,
        model_rates: BTreeMap::new(),
    })
    .await
    .unwrap();

    // Send a raw signed streaming POST and drop the response immediately after
    // receiving `response.completed` (mirroring nanocode codex).
    let body = serde_json::to_vec(&serde_json::json!({
        "model": "gpt-6-luna",
        "stream": true
    }))
    .unwrap();
    let now_ms = unix_now_ms();
    let body_sha = {
        use sha2::Digest as _;
        hex::encode(sha2::Sha256::digest(&body))
    };
    let preimage = kata_gateway_contract::node_request_signing_bytes(
        "POST",
        "/v1/responses",
        "sl-sse-close",
        "att-sse-close",
        1,
        now_ms,
        &body_sha,
    );
    let sig_hex = hex::encode(sk.sign(&preimage).to_bytes());
    let pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
    let client = reqwest::Client::new();
    let req = client
        .post(format!("{gw_url}/v1/responses"))
        .header("content-type", "application/json")
        .header(kata_gateway_contract::HEADER_NODE_PUBKEY, pubkey_hex)
        .header(kata_gateway_contract::HEADER_NODE_SIG, sig_hex)
        .header(
            kata_gateway_contract::HEADER_NODE_TIMESTAMP,
            now_ms.to_string(),
        )
        .header(kata_gateway_contract::HEADER_SLICE_ID, "sl-sse-close")
        .header(kata_gateway_contract::HEADER_ATTEMPT_ID, "att-sse-close")
        .header(kata_gateway_contract::HEADER_NODE_INCARNATION, "1");
    let mut resp = req.body(body).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut saw_completed = false;
    while let Some(chunk) = resp.chunk().await.unwrap() {
        if String::from_utf8_lossy(&chunk).contains("response.completed") {
            saw_completed = true;
            break;
        }
    }
    assert!(saw_completed, "client must observe response.completed");
    // Drop the response stream immediately before upstream EOF.
    drop(resp);

    // Independently poll gateway.db via a second read-only connection until the
    // mark closes (bounded to 3s).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut settled = None;
    while std::time::Instant::now() < deadline {
        let ro = rusqlite::Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let row: (String, i64, i64, i64) = ro
            .query_row(
                "SELECT terminal_kind, input_tokens, output_tokens, is_unknown FROM marks WHERE slice_id = 'sl-sse-close'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        if row.0 != "open" {
            settled = Some(row);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let (terminal_kind, input_tokens, output_tokens, is_unknown) =
        settled.expect("mark must settle promptly after downstream disconnect");
    assert_eq!(
        terminal_kind, "completed",
        "disconnect after response.completed must settle as completed, not unknown"
    );
    assert_eq!(is_unknown, 0);
    assert_eq!(input_tokens, 120);
    assert_eq!(output_tokens, 30);

    gw_handle.abort();
    upstream_handle.abort();
}

#[tokio::test]
async fn pre_connect_refusal_closes_not_forwarded_and_allows_retry_without_poisoning_scope() {
    // Bind an ephemeral localhost port and drop the listener immediately so TCP
    // connect fails before any HTTP request bytes leave the host (`err.is_connect()`).
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let dead_upstream_url = format!("http://127.0.0.1:{dead_port}");

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("gateway.db");
    let journal = Arc::new(GatewayJournal::open(&db_path, unix_now_ms()).unwrap());
    let mut upstreams = HashMap::new();
    upstreams.insert(
        ModelProtocol::AnthropicMessages,
        UpstreamProvider {
            base_url: dead_upstream_url,
            credential: "sk-ant-dead-port-test".to_owned(),
            auth_header_name: "x-api-key".to_owned(),
            auth_header_prefix: String::new(),
        },
    );
    let cfg = GatewayServerConfig {
        control_bearer_token: CONTROL_TOKEN.to_owned(),
        upstreams,
        max_auth_skew_ms: 30_000,
    };
    let gw_state = Arc::new(GatewayServerState::new(Arc::clone(&journal), cfg).unwrap());
    let (gw_url, gw_handle) = spawn_router(gateway_router(gw_state)).await;

    let ctrl = GatewayControlClient::new(&gw_url, CONTROL_TOKEN).unwrap();
    let sk = SigningKey::from_seed([66u8; 32]);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-preconnect".to_owned(),
        attempt_id: "att-preconnect".to_owned(),
        lease_epoch: 1,
        node_id: "node-preconnect".to_owned(),
        node_public_key_hex: pub_hex,
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::AnthropicMessages,
        login_mode: LoginMode::ApiKey,
        allowed_models: vec!["claude-opus-5-5".to_owned()],
        deadline_unix_ms: unix_now_ms() + 60_000,
        scopes: vec![ScopeBound {
            scope_id: "exec:preconnect-bounded".to_owned(),
            max_tokens: Some(50_000),
            max_cost_micros: None,
        }],
        grant_tokens: Some(50_000),
        grant_cost_micros: None,
        model_rates: BTreeMap::new(),
    })
    .await
    .unwrap();

    let node_client = GatewayNodeClient::new(&gw_url, sk).unwrap();
    let body = serde_json::to_vec(&serde_json::json!({
        "model": "claude-opus-5-5",
        "max_tokens": 64,
        "messages": [{"role": "user", "content": "hi"}]
    }))
    .unwrap();
    let resp = node_client
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-preconnect",
            "att-preconnect",
            1,
            None,
            &[],
            body.clone(),
        )
        .await;
    assert!(
        matches!(
            resp,
            Err(GatewayContractError::Refused {
                should_retry: true,
                ..
            })
        ),
        "pre-connect refusal (zero bytes sent upstream) must allow retry; got {resp:?}"
    );

    // Independently verify gateway.db recorded `not_forwarded` (is_unknown = 0, scope NOT poisoned).
    let ro =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let (terminal_kind, is_unknown): (String, i64) = ro
        .query_row(
            "SELECT terminal_kind, is_unknown FROM marks WHERE slice_id = 'sl-preconnect'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(terminal_kind, "not_forwarded");
    assert_eq!(is_unknown, 0);

    // A second request on the same bounded scope must NOT be rejected with BoundUnprovableAfterUnknownUsage!
    let resp2 = node_client
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-preconnect",
            "att-preconnect",
            1,
            None,
            &[],
            body,
        )
        .await;
    assert!(
        matches!(
            resp2,
            Err(GatewayContractError::Refused {
                code: GatewayRefusalCode::InvalidRequest,
                should_retry: true,
                ..
            })
        ),
        "bounded scope must not be poisoned by a pre-connect NotForwarded failure; got {resp2:?}"
    );

    // SSE comment keepalive pings (`: keepalive\n\n`) must be ignored cleanly by SseStreamObserver.
    let mut obs = kata_gateway::SseStreamObserver::new(ModelProtocol::AnthropicMessages, None);
    obs.feed(b": keepalive\n\n");
    assert!(
        !obs.delivered(),
        "keepalive comment must not flip delivered()"
    );
    assert_eq!(obs.usage().total_tokens(), 0);
    obs.feed(
        b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10}}}\n\n: keepalive\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    );
    obs.finish();
    assert!(obs.is_cleanly_completed());
    assert_eq!(obs.usage().input_tokens, 10);
    assert_eq!(obs.usage().output_tokens, 5);

    gw_handle.abort();
}
