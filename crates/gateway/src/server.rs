//! `axum` HTTP server for the All-Linux Rust Model Gateway (ADR 0003 §5, ADR 0005 Layer 4).
//!
//! Serves two surfaces:
//! * **Control plane (`/control/v1/*`):** bearer-authenticated slice grant,
//!   refill, revoke (`SliceClosed`), node revocation mirror, mark listing, and
//!   single-refresher OAuth lock.
//! * **Node model proxy (`/v1/responses`, `/v1/messages`, `/v1/chat/completions`):**
//!   Ed25519-authenticated per request (zero provider API keys on nodes),
//!   dropping any client auth header, injecting gateway-held credentials,
//!   forwarding to direct upstream providers OR Cloudflare AI Gateway,
//!   recording `OPEN` marks before forwarding and closing them from wire usage,
//!   and stamping `x-should-retry: false` on every `Unknown` outcome (M0 F3).

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use kata_crypto::{Signature, VerifyingKey};
use kata_gateway_contract::{
    ALLOWED_CLIENT_FORWARD_HEADERS, GatewayContractError, GatewayErrorBody, GatewayRefusalCode,
    HEADER_ATTEMPT_ID, HEADER_LOGIN_MODE, HEADER_NODE_INCARNATION, HEADER_NODE_PUBKEY,
    HEADER_NODE_SIG, HEADER_NODE_TIMESTAMP, HEADER_SHOULD_RETRY, HEADER_SLICE_ID, LoginMode,
    MAX_AUTH_SKEW_MS, MarkTerminal, MarkUsage, ModelProtocol, NodeRevocationSyncRequest,
    OAuthRefreshLockRequest, SliceGrantRequest, SliceRefillRequest, SliceRevokeRequest,
    node_request_signing_bytes,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::journal::{GatewayJournal, OpenMarkRequest};
use crate::{ensure_rustls_provider, unix_now_ms};

/// Upstream provider endpoint and gateway-held credential (redacted in `Debug`).
#[derive(Clone)]
pub struct UpstreamProvider {
    /// Base URL — either a direct provider (`https://api.anthropic.com`) or a
    /// Cloudflare AI Gateway URL (`https://gateway.ai.cloudflare.com/v1/<acct>/<gw>/anthropic`).
    pub base_url: String,
    /// Gateway-held provider API key or OAuth bearer token (never sent to nodes).
    pub credential: String,
    /// Header name carrying the injected credential (`x-api-key` or `authorization`).
    pub auth_header_name: String,
    /// Optional prefix before credential (`""` for `x-api-key`, `"Bearer "` for `authorization`).
    pub auth_header_prefix: String,
}

impl std::fmt::Debug for UpstreamProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamProvider")
            .field("base_url", &self.base_url)
            .field("credential", &"<redacted>")
            .field("auth_header_name", &self.auth_header_name)
            .field("auth_header_prefix", &self.auth_header_prefix)
            .finish()
    }
}

impl UpstreamProvider {
    /// Configure an OpenAI Responses / Chat Completions upstream using `Authorization: Bearer`.
    #[must_use]
    pub fn bearer(base_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            credential: api_key.into(),
            auth_header_name: "authorization".to_owned(),
            auth_header_prefix: "Bearer ".to_owned(),
        }
    }

    /// Configure an Anthropic Messages upstream using `x-api-key`.
    #[must_use]
    pub fn anthropic_api_key(base_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            credential: api_key.into(),
            auth_header_name: "x-api-key".to_owned(),
            auth_header_prefix: String::new(),
        }
    }
}

/// Server configuration for [`GatewayServerState`].
#[derive(Clone)]
pub struct GatewayServerConfig {
    /// Bearer token authenticating control-plane calls to `/control/v1/*`.
    pub control_bearer_token: String,
    /// Configured upstream providers keyed by [`ModelProtocol`].
    pub upstreams: HashMap<ModelProtocol, UpstreamProvider>,
    /// Maximum allowed Ed25519 request timestamp skew (ms).
    pub max_auth_skew_ms: u64,
}

impl std::fmt::Debug for GatewayServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayServerConfig")
            .field("control_bearer_token", &"<redacted>")
            .field("upstreams", &self.upstreams)
            .field("max_auth_skew_ms", &self.max_auth_skew_ms)
            .finish()
    }
}

/// Shared state for [`gateway_router`].
pub struct GatewayServerState {
    journal: Arc<GatewayJournal>,
    config: GatewayServerConfig,
    client: reqwest::Client,
}

impl std::fmt::Debug for GatewayServerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayServerState")
            .field("journal", &self.journal)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl GatewayServerState {
    /// Construct server state wrapping `journal` and `config`.
    pub fn new(
        journal: Arc<GatewayJournal>,
        config: GatewayServerConfig,
    ) -> Result<Self, GatewayContractError> {
        ensure_rustls_provider();
        let client = reqwest::Client::builder().build().map_err(|err| {
            GatewayContractError::Unavailable(format!("gateway http client init: {err}"))
        })?;
        Ok(Self {
            journal,
            config,
            client,
        })
    }

    /// Access the durable SQLite journal.
    #[must_use]
    pub fn journal(&self) -> &Arc<GatewayJournal> {
        &self.journal
    }
}

/// Build the full Model Gateway `axum::Router`.
pub fn gateway_router(state: Arc<GatewayServerState>) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        // Control plane endpoints
        .route("/control/v1/slices", post(handle_grant_slice))
        .route(
            "/control/v1/slices/{slice_id}/refill",
            post(handle_refill_slice),
        )
        .route(
            "/control/v1/slices/{slice_id}/revoke",
            post(handle_revoke_slice),
        )
        .route("/control/v1/revocations", post(handle_record_revocation))
        .route("/control/v1/marks", get(handle_list_marks))
        .route("/control/v1/oauth/lock", post(handle_oauth_lock))
        // Node model proxy endpoints (exact protocols nanocode speaks)
        .route("/v1/responses", post(handle_proxy_responses))
        .route("/v1/messages", post(handle_proxy_messages))
        .route("/v1/chat/completions", post(handle_proxy_chat_completions))
        .with_state(state)
}

async fn handle_healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "ok": true,
            "protocol_version": kata_gateway_contract::GATEWAY_PROTOCOL_VERSION,
        })),
    )
}

fn json_error_response(
    status: StatusCode,
    code: GatewayRefusalCode,
    message: String,
    should_retry: bool,
) -> Response {
    let body = serde_json::to_vec(&GatewayErrorBody {
        code,
        message,
        should_retry,
    })
    .unwrap_or_default();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(
        HeaderName::from_static(HEADER_SHOULD_RETRY),
        HeaderValue::from_static(if should_retry { "true" } else { "false" }),
    );
    (status, headers, body).into_response()
}

fn contract_error_to_response(err: &GatewayContractError) -> Response {
    match err {
        GatewayContractError::Refused {
            code,
            message,
            should_retry,
        } => {
            let status = match code {
                GatewayRefusalCode::InvalidSignature => StatusCode::UNAUTHORIZED,
                GatewayRefusalCode::AttemptFenced
                | GatewayRefusalCode::NodeRevoked
                | GatewayRefusalCode::ModelUndeclared
                | GatewayRefusalCode::LoginModeMismatch
                | GatewayRefusalCode::EndpointOutsideProtocol
                | GatewayRefusalCode::DeadlinePassed => StatusCode::FORBIDDEN,
                GatewayRefusalCode::BoundExhausted
                | GatewayRefusalCode::BoundUnprovableAfterUnknownUsage => {
                    StatusCode::TOO_MANY_REQUESTS
                }
                GatewayRefusalCode::InvalidRequest => StatusCode::BAD_REQUEST,
            };
            json_error_response(status, *code, message.clone(), *should_retry)
        }
        GatewayContractError::Unavailable(msg) => json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            GatewayRefusalCode::InvalidRequest,
            msg.clone(),
            false,
        ),
    }
}

fn verify_control_bearer(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<(), (StatusCode, String)> {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "missing Authorization bearer token".to_owned(),
        ));
    };
    let expected = format!("Bearer {expected_token}");
    if raw.len() != expected.len() || !constant_time_eq(raw.as_bytes(), expected.as_bytes()) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "invalid control bearer token".to_owned(),
        ));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ── Control plane handlers ───────────────────────────────────────────────────

async fn handle_grant_slice(
    State(state): State<Arc<GatewayServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err((status, msg)) = verify_control_bearer(&headers, &state.config.control_bearer_token)
    {
        return json_error_response(status, GatewayRefusalCode::InvalidSignature, msg, false);
    }
    let req: SliceGrantRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                GatewayRefusalCode::InvalidRequest,
                format!("decode SliceGrantRequest: {err}"),
                false,
            );
        }
    };
    match state.journal.grant_slice(&req, unix_now_ms()) {
        Ok(resp) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            serde_json::to_vec(&resp).unwrap_or_default(),
        )
            .into_response(),
        Err(err) => contract_error_to_response(&err),
    }
}

async fn handle_refill_slice(
    State(state): State<Arc<GatewayServerState>>,
    Path(slice_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err((status, msg)) = verify_control_bearer(&headers, &state.config.control_bearer_token)
    {
        return json_error_response(status, GatewayRefusalCode::InvalidSignature, msg, false);
    }
    let req: SliceRefillRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                GatewayRefusalCode::InvalidRequest,
                format!("decode SliceRefillRequest: {err}"),
                false,
            );
        }
    };
    match state.journal.refill_slice(&slice_id, &req) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => contract_error_to_response(&err),
    }
}

async fn handle_revoke_slice(
    State(state): State<Arc<GatewayServerState>>,
    Path(slice_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err((status, msg)) = verify_control_bearer(&headers, &state.config.control_bearer_token)
    {
        return json_error_response(status, GatewayRefusalCode::InvalidSignature, msg, false);
    }
    let req: SliceRevokeRequest = if body.is_empty() {
        SliceRevokeRequest {
            reason: "slice_revoked_cut".to_owned(),
        }
    } else {
        match serde_json::from_slice(&body) {
            Ok(req) => req,
            Err(err) => {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    GatewayRefusalCode::InvalidRequest,
                    format!("decode SliceRevokeRequest: {err}"),
                    false,
                );
            }
        }
    };
    match state
        .journal
        .revoke_slice(&slice_id, &req.reason, unix_now_ms())
    {
        Ok(closed) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            serde_json::to_vec(&closed).unwrap_or_default(),
        )
            .into_response(),
        Err(err) => contract_error_to_response(&err),
    }
}

async fn handle_record_revocation(
    State(state): State<Arc<GatewayServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err((status, msg)) = verify_control_bearer(&headers, &state.config.control_bearer_token)
    {
        return json_error_response(status, GatewayRefusalCode::InvalidSignature, msg, false);
    }
    let req: NodeRevocationSyncRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                GatewayRefusalCode::InvalidRequest,
                format!("decode NodeRevocationSyncRequest: {err}"),
                false,
            );
        }
    };
    match state.journal.record_node_revocation(&req, unix_now_ms()) {
        Ok(resp) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            serde_json::to_vec(&resp).unwrap_or_default(),
        )
            .into_response(),
        Err(err) => contract_error_to_response(&err),
    }
}

#[derive(Deserialize)]
struct MarksQuery {
    slice_id: Option<String>,
}

async fn handle_list_marks(
    State(state): State<Arc<GatewayServerState>>,
    Query(query): Query<MarksQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, msg)) = verify_control_bearer(&headers, &state.config.control_bearer_token)
    {
        return json_error_response(status, GatewayRefusalCode::InvalidSignature, msg, false);
    }
    match state.journal.list_marks(query.slice_id.as_deref()) {
        Ok(marks) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            serde_json::to_vec(&marks).unwrap_or_default(),
        )
            .into_response(),
        Err(err) => contract_error_to_response(&err),
    }
}

async fn handle_oauth_lock(
    State(state): State<Arc<GatewayServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err((status, msg)) = verify_control_bearer(&headers, &state.config.control_bearer_token)
    {
        return json_error_response(status, GatewayRefusalCode::InvalidSignature, msg, false);
    }
    let req: OAuthRefreshLockRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                GatewayRefusalCode::InvalidRequest,
                format!("decode OAuthRefreshLockRequest: {err}"),
                false,
            );
        }
    };
    match state
        .journal
        .acquire_oauth_refresh_lock(&req, unix_now_ms())
    {
        Ok(resp) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            serde_json::to_vec(&resp).unwrap_or_default(),
        )
            .into_response(),
        Err(err) => contract_error_to_response(&err),
    }
}

// ── Node model proxy handlers ────────────────────────────────────────────────

async fn handle_proxy_responses(
    State(state): State<Arc<GatewayServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_model_request(state, ModelProtocol::OpenAiResponses, headers, body).await
}

async fn handle_proxy_messages(
    State(state): State<Arc<GatewayServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_model_request(state, ModelProtocol::AnthropicMessages, headers, body).await
}

async fn handle_proxy_chat_completions(
    State(state): State<Arc<GatewayServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_model_request(state, ModelProtocol::OpenAiChatCompletions, headers, body).await
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, GatewayContractError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| GatewayContractError::Refused {
            code: GatewayRefusalCode::InvalidSignature,
            message: format!("missing required header {name:?}"),
            should_retry: false,
        })
}

fn verify_node_ed25519_request(
    headers: &HeaderMap,
    canonical_path: &str,
    body: &[u8],
    now_unix_ms: u64,
    max_skew_ms: u64,
) -> Result<(String, String, String, u64, Option<LoginMode>), GatewayContractError> {
    let pubkey_hex = header_str(headers, HEADER_NODE_PUBKEY)?.to_ascii_lowercase();
    let sig_hex = header_str(headers, HEADER_NODE_SIG)?;
    let ts_str = header_str(headers, HEADER_NODE_TIMESTAMP)?;
    let slice_id = header_str(headers, HEADER_SLICE_ID)?.to_owned();
    let attempt_id = header_str(headers, HEADER_ATTEMPT_ID)?.to_owned();
    let inc_str = header_str(headers, HEADER_NODE_INCARNATION)?;

    let ts_ms: u64 = ts_str.parse().map_err(|_| GatewayContractError::Refused {
        code: GatewayRefusalCode::InvalidSignature,
        message: format!("invalid {HEADER_NODE_TIMESTAMP}: {ts_str:?}"),
        should_retry: false,
    })?;
    let inc: u64 = inc_str.parse().map_err(|_| GatewayContractError::Refused {
        code: GatewayRefusalCode::InvalidSignature,
        message: format!("invalid {HEADER_NODE_INCARNATION}: {inc_str:?}"),
        should_retry: false,
    })?;

    let skew = now_unix_ms.abs_diff(ts_ms);
    let max_skew = if max_skew_ms == 0 {
        MAX_AUTH_SKEW_MS
    } else {
        max_skew_ms
    };
    if skew > max_skew {
        return Err(GatewayContractError::Refused {
            code: GatewayRefusalCode::InvalidSignature,
            message: format!("signed request timestamp skew {skew}ms exceeds {max_skew}ms"),
            should_retry: false,
        });
    }

    let pub_bytes = hex::decode(&pubkey_hex).map_err(|_| GatewayContractError::Refused {
        code: GatewayRefusalCode::InvalidSignature,
        message: "malformed node pubkey hex".to_owned(),
        should_retry: false,
    })?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| GatewayContractError::Refused {
            code: GatewayRefusalCode::InvalidSignature,
            message: "node pubkey must be 32 bytes".to_owned(),
            should_retry: false,
        })?;
    let vk = VerifyingKey::from_bytes(pub_arr).map_err(|err| GatewayContractError::Refused {
        code: GatewayRefusalCode::InvalidSignature,
        message: format!("invalid Ed25519 node pubkey: {err}"),
        should_retry: false,
    })?;

    let sig_bytes = hex::decode(sig_hex).map_err(|_| GatewayContractError::Refused {
        code: GatewayRefusalCode::InvalidSignature,
        message: "malformed node signature hex".to_owned(),
        should_retry: false,
    })?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| GatewayContractError::Refused {
            code: GatewayRefusalCode::InvalidSignature,
            message: "node signature must be 64 bytes".to_owned(),
            should_retry: false,
        })?;
    let sig = Signature::from_bytes(sig_arr);

    let body_sha = hex::encode(Sha256::digest(body));
    let preimage = node_request_signing_bytes(
        "POST",
        canonical_path,
        &slice_id,
        &attempt_id,
        inc,
        ts_ms,
        &body_sha,
    );
    vk.verify(&preimage, &sig)
        .map_err(|err| GatewayContractError::Refused {
            code: GatewayRefusalCode::InvalidSignature,
            message: format!("node Ed25519 signature verification failed: {err}"),
            should_retry: false,
        })?;

    let login_mode = match headers
        .get(HEADER_LOGIN_MODE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            Some(
                LoginMode::parse_str(raw).ok_or_else(|| GatewayContractError::Refused {
                    code: GatewayRefusalCode::LoginModeMismatch,
                    message: format!("unknown login_mode {raw:?}"),
                    should_retry: false,
                })?,
            )
        }
        None => None,
    };

    Ok((pubkey_hex, slice_id, attempt_id, inc, login_mode))
}

async fn proxy_model_request(
    state: Arc<GatewayServerState>,
    protocol: ModelProtocol,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now_ms = unix_now_ms();
    let canonical_path = protocol.canonical_path();

    // 1. Authenticate node Ed25519 signature over method + path + fence + body SHA-256.
    let (node_pubkey_hex, slice_id, attempt_id, node_incarnation, login_mode) =
        match verify_node_ed25519_request(
            &headers,
            canonical_path,
            body.as_ref(),
            now_ms,
            state.config.max_auth_skew_ms,
        ) {
            Ok(verified) => verified,
            Err(err) => return contract_error_to_response(&err),
        };

    // 2. Extract model ID from request JSON before opening a mark.
    let Some(model) = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| {
            v.get("model")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
        })
        .filter(|m| !m.is_empty())
    else {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            GatewayRefusalCode::InvalidRequest,
            "request JSON must declare a non-empty `model` field".to_owned(),
            false,
        );
    };

    // 3. Look up configured upstream provider BEFORE opening a mark.
    let Some(upstream) = state.config.upstreams.get(&protocol) else {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            GatewayRefusalCode::EndpointOutsideProtocol,
            format!("gateway has no configured upstream for protocol {protocol:?}"),
            false,
        );
    };

    // 4. Enforce all ADR 0003 §5 slice/scope/revocation checks and fsync `Open` mark.
    let (mark, _resolved_login_mode) = match state.journal.admit_and_open_mark(&OpenMarkRequest {
        slice_id: &slice_id,
        attempt_id: &attempt_id,
        node_public_key_hex: &node_pubkey_hex,
        node_incarnation,
        protocol,
        login_mode,
        model: &model,
        now_unix_ms: now_ms,
    }) {
        Ok(res) => res,
        Err(err) => return contract_error_to_response(&err),
    };

    // 5. Build upstream request: drop & log any client credential headers,
    //    forward ONLY `ALLOWED_CLIENT_FORWARD_HEADERS`, and inject gateway credential.
    for forbidden in [
        "authorization",
        "x-api-key",
        "cookie",
        "proxy-authorization",
    ] {
        if headers.contains_key(forbidden) {
            tracing::warn!(
                slice_id = %slice_id,
                attempt_id = %attempt_id,
                header = forbidden,
                "gateway dropped client-supplied authentication header before upstream forward"
            );
        }
    }

    let target_url = format!("{}{canonical_path}", upstream.base_url);
    let mut req_builder = state.client.post(&target_url);
    for allowed_name in ALLOWED_CLIENT_FORWARD_HEADERS {
        if let Some(val) = headers.get(*allowed_name) {
            req_builder = req_builder.header(*allowed_name, val.as_bytes());
        }
    }
    if !headers.contains_key(header::CONTENT_TYPE) {
        req_builder = req_builder.header(header::CONTENT_TYPE, "application/json");
    }
    let injected_cred = format!("{}{}", upstream.auth_header_prefix, upstream.credential);
    req_builder = req_builder.header(&upstream.auth_header_name, injected_cred);

    // 6. Send upstream and close mark with exact terminal + wire usage.
    let upstream_resp = match req_builder.body(body).send().await {
        Ok(resp) => resp,
        Err(err) => {
            let reason = format!("upstream transport failed: {err}");
            let terminal = MarkTerminal::Unknown {
                reason: reason.clone(),
                delivered: false,
            };
            let _ = state.journal.close_mark(
                mark.gateway_generation,
                mark.mark_seq,
                &terminal,
                unix_now_ms(),
            );
            return json_error_response(
                StatusCode::BAD_GATEWAY,
                GatewayRefusalCode::InvalidRequest,
                reason,
                false,
            );
        }
    };

    let status_u16 = upstream_resp.status().as_u16();
    let resp_content_type = upstream_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_owned();

    let resp_bytes = match upstream_resp.bytes().await {
        Ok(bytes) => bytes,
        Err(err) => {
            let reason = format!("upstream body interrupted: {err}");
            let terminal = MarkTerminal::Unknown {
                reason: reason.clone(),
                delivered: true,
            };
            let _ = state.journal.close_mark(
                mark.gateway_generation,
                mark.mark_seq,
                &terminal,
                unix_now_ms(),
            );
            return json_error_response(
                StatusCode::BAD_GATEWAY,
                GatewayRefusalCode::InvalidRequest,
                reason,
                false,
            );
        }
    };

    if (200..300).contains(&status_u16) {
        let usage = extract_wire_usage(resp_bytes.as_ref());
        let terminal = MarkTerminal::Completed {
            usage,
            delivered: true,
        };
        let _ = state.journal.close_mark(
            mark.gateway_generation,
            mark.mark_seq,
            &terminal,
            unix_now_ms(),
        );
        let mut resp_headers = HeaderMap::new();
        if let Ok(ct) = HeaderValue::from_str(&resp_content_type) {
            resp_headers.insert(header::CONTENT_TYPE, ct);
        }
        return (
            StatusCode::from_u16(status_u16).unwrap_or(StatusCode::OK),
            resp_headers,
            resp_bytes,
        )
            .into_response();
    }

    // ADR 0003 §5: pre-output not-billed HTTP rejections vs transient/ambiguous Unknown.
    if matches!(status_u16, 400 | 401 | 403 | 404 | 422) {
        let terminal = MarkTerminal::Rejected {
            status_code: status_u16,
            reason: format!("upstream returned HTTP {status_u16}"),
        };
        let _ = state.journal.close_mark(
            mark.gateway_generation,
            mark.mark_seq,
            &terminal,
            unix_now_ms(),
        );
        let mut resp_headers = HeaderMap::new();
        if let Ok(ct) = HeaderValue::from_str(&resp_content_type) {
            resp_headers.insert(header::CONTENT_TYPE, ct);
        }
        resp_headers.insert(
            HeaderName::from_static(HEADER_SHOULD_RETRY),
            HeaderValue::from_static("false"),
        );
        return (
            StatusCode::from_u16(status_u16).unwrap_or(StatusCode::BAD_REQUEST),
            resp_headers,
            resp_bytes,
        )
            .into_response();
    }

    // Any 5xx / 429 / other upstream failure promises nothing -> Unknown{delivered = false}
    // + mandatory `x-should-retry: false` (M0 F3).
    let terminal = MarkTerminal::Unknown {
        reason: format!("upstream returned transient/ambiguous HTTP {status_u16}"),
        delivered: false,
    };
    let _ = state.journal.close_mark(
        mark.gateway_generation,
        mark.mark_seq,
        &terminal,
        unix_now_ms(),
    );
    let mut resp_headers = HeaderMap::new();
    if let Ok(ct) = HeaderValue::from_str(&resp_content_type) {
        resp_headers.insert(header::CONTENT_TYPE, ct);
    }
    resp_headers.insert(
        HeaderName::from_static(HEADER_SHOULD_RETRY),
        HeaderValue::from_static("false"),
    );
    (
        StatusCode::from_u16(status_u16).unwrap_or(StatusCode::BAD_GATEWAY),
        resp_headers,
        resp_bytes,
    )
        .into_response()
}

/// Extract wire-measured usage across OpenAI Responses, Anthropic Messages, and
/// OpenAI-compatible Chat Completions bodies — both plain JSON and SSE
/// (`text/event-stream`) streaming responses.
#[must_use]
pub fn extract_wire_usage(body: &[u8]) -> MarkUsage {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        return extract_usage_from_json(&val);
    }
    // Streaming SSE responses (`data: {...}` lines): aggregate input_tokens
    // (e.g. Anthropic `message_start`) and output_tokens (e.g. `message_delta`,
    // OpenAI `response.completed`).
    let Ok(text) = std::str::from_utf8(body) else {
        return MarkUsage::default();
    };
    let mut input_tokens = 0u64;
    let mut output_tokens = 0u64;
    let mut cost_micros: Option<u64> = None;
    for line in text.lines() {
        let Some(payload) = line.strip_prefix("data:") else {
            continue;
        };
        let payload = payload.trim();
        if payload.is_empty() || payload == "[DONE]" {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(payload) else {
            continue;
        };
        let u = extract_usage_from_json(&val);
        if u.input_tokens > 0 {
            input_tokens = input_tokens.max(u.input_tokens);
        }
        if u.output_tokens > 0 {
            output_tokens = output_tokens.max(u.output_tokens);
        }
        if let Some(c) = u.cost_micros {
            cost_micros = Some(cost_micros.map_or(c, |prev| prev.max(c)));
        }
    }
    MarkUsage {
        input_tokens,
        output_tokens,
        cost_micros,
    }
}

fn extract_usage_from_json(val: &serde_json::Value) -> MarkUsage {
    let usage = val
        .get("usage")
        .or_else(|| val.get("message").and_then(|m| m.get("usage")))
        .or_else(|| val.get("response").and_then(|r| r.get("usage")));
    let Some(u) = usage else {
        return MarkUsage::default();
    };
    let base_input_tokens = u
        .get("input_tokens")
        .or_else(|| u.get("prompt_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    // Anthropic reports `input_tokens` exclusive of prompt-cache tokens; OpenAI
    // does not emit these top-level keys (its `input_tokens` already includes
    // `input_tokens_details.cached_tokens`).
    let cache_read_input_tokens = u
        .get("cache_read_input_tokens")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let cache_creation_input_tokens = u
        .get("cache_creation_input_tokens")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let input_tokens = base_input_tokens
        .saturating_add(cache_read_input_tokens)
        .saturating_add(cache_creation_input_tokens);
    let output_tokens = u
        .get("output_tokens")
        .or_else(|| u.get("completion_tokens"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let cost_micros = u.get("cost_micros").and_then(serde_json::Value::as_u64);
    MarkUsage {
        input_tokens,
        output_tokens,
        cost_micros,
    }
}
