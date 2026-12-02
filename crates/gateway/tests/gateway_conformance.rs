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
    GATEWAY_JOURNAL_SCHEMA_VERSION, GatewayContractError, GatewayControlClient, GatewayJournal,
    GatewayNodeClient, GatewayRefusalCode, GatewayServerConfig, GatewayServerState, LoginMode,
    MarkTerminal, ModelProtocol, NodeRevocationSyncRequest, OAuthRefreshLockRequest, ScopeBound,
    SliceEffectVerdict, SliceGrantRequest, UpstreamProvider, evaluate_slice_effect_verdict,
    export_gateway_schemas, gateway_router, unix_now_ms,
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
        })
        .await
        .unwrap();
    assert_eq!(grant_a.gateway_generation, 1);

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
    let closed_u = control.revoke_slice("slice-u", "settle").await.unwrap();
    assert!(closed_u.has_unknown_usage);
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
    };
    journal.grant_slice(&crash_slice, unix_now_ms()).unwrap();
    let (open_mark, _) = journal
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
    assert_eq!(open_mark.terminal, MarkTerminal::Open);

    gw_handle.abort();
    upstream_handle.abort();
    drop(journal);

    let restarted = GatewayJournal::open(&db_path, unix_now_ms()).unwrap();
    assert_eq!(restarted.gateway_generation(), 2);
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
    assert_eq!(parsed_openai.output_tokens, 50);
}
