//! `axum` HTTP server for the All-Linux Rust Model Gateway (ADR 0003 §5, ADR 0005 Layer 4).
//!
//! Serves two surfaces:
//! * **Control plane (`/control/v1/*`):** bearer-authenticated slice grant,
//!   refill, revoke (`SliceClosed`), admission mirror (`GET/POST /control/v1/admission-mirror`),
//!   single revocation mirror, mark listing, and single-refresher OAuth lock.
//! * **Node model proxy (`/v1/responses`, `/v1/messages`, `/v1/chat/completions`):**
//!   Ed25519-authenticated per request (zero provider API keys on nodes),
//!   dropping any client auth header, injecting gateway-held credentials,
//!   streaming HTTP 200 SSE responses incrementally through [`SseStreamObserver`],
//!   cutting upstream immediately on slice revocation, deadline expiry, or
//!   downstream disconnect, closing marks from wire usage or `Unknown`, and
//!   stamping `x-should-retry: false` + in-band SSE cut sentinel on every post-head
//!   cut (M0 F3).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use kata_crypto::{Signature, VerifyingKey};
use kata_gateway_contract::{
    ALLOWED_CLIENT_FORWARD_HEADERS, AdmissionMirrorSyncRequest, GatewayContractError,
    GatewayErrorBody, GatewayRefusalCode, HEADER_ATTEMPT_ID, HEADER_LOGIN_MODE, HEADER_MODEL,
    HEADER_NODE_INCARNATION, HEADER_NODE_PUBKEY, HEADER_NODE_SIG, HEADER_NODE_TIMESTAMP,
    HEADER_SHOULD_RETRY, HEADER_SLICE_ID, HEADER_SLICE_LOW_WATER, HEADER_UPSTREAM_ACTION,
    LoginMode, MAX_AUTH_SKEW_MS, MarkTerminal, MarkUsage, ModelProtocol, NodeRevocationSyncRequest,
    OAuthCredentialUpsertRequest, OAuthRefreshLockRequest, SliceGrantRequest, SliceRefillRequest,
    SliceRevokeRequest, node_request_signing_bytes,
};
use parking_lot::Mutex;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;

use crate::journal::{GatewayJournal, OpenMarkRequest};
use crate::oauth::{
    DEFAULT_ANTIGRAVITY_BASE_URL, DEFAULT_CHATGPT_BACKEND_BASE_URL, DEFAULT_GOOGLE_GEMINI_BASE_URL,
    GatewayOAuthStore, OAuthProvider, merge_claude_oauth_beta_header,
};
use crate::sse::{
    SseStreamObserver, apply_model_rate, extract_usage_from_json, is_json_error_payload,
    sse_cut_sentinel,
};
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

    /// Configure a Google Gemini / Antigravity upstream using `x-goog-api-key`.
    #[must_use]
    pub fn google_api_key(base_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            credential: api_key.into(),
            auth_header_name: "x-goog-api-key".to_owned(),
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
    /// Optional gateway-hosted owner-only OAuth credential store + single-flight refresher.
    oauth_store: Option<Arc<GatewayOAuthStore>>,
    /// Base URL for ChatGPT subscription OAuth Responses requests.
    chatgpt_base_url: String,
    /// Base URL for Anthropic Messages requests under `ClaudeOAuth` when no API-key
    /// upstream entry is present.
    anthropic_base_url: String,
    /// Base URL for Google Antigravity subscription OAuth requests.
    antigravity_base_url: String,
    /// Base URL for Google Gemini API key requests when configured separately.
    google_base_url: String,
    /// Active in-flight upstream requests keyed by `slice_id` so `SliceRevoke`
    /// immediately cuts active streams (`(active_count, revoke_tx)`).
    active_slices: Mutex<HashMap<String, (usize, watch::Sender<bool>)>>,
}

impl std::fmt::Debug for GatewayServerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayServerState")
            .field("journal", &self.journal)
            .field("config", &self.config)
            .field("has_oauth_store", &self.oauth_store.is_some())
            .field("chatgpt_base_url", &self.chatgpt_base_url)
            .field("anthropic_base_url", &self.anthropic_base_url)
            .field("antigravity_base_url", &self.antigravity_base_url)
            .field("google_base_url", &self.google_base_url)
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
        // Keep long-running extended-thinking upstream connections alive across
        // NATs/intermediate proxies via OS TCP keepalive probes.
        let client = reqwest::Client::builder()
            .tcp_keepalive(Duration::from_secs(30))
            .tcp_keepalive_interval(Duration::from_secs(15))
            .tcp_keepalive_retries(4)
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .map_err(|err| {
                GatewayContractError::Unavailable(format!("gateway http client init: {err}"))
            })?;
        let anthropic_base_url = config
            .upstreams
            .get(&ModelProtocol::AnthropicMessages)
            .map_or_else(
                || "https://api.anthropic.com".to_owned(),
                |u| u.base_url.clone(),
            );
        let google_base_url = config
            .upstreams
            .get(&ModelProtocol::GoogleAntigravity)
            .map_or_else(
                || DEFAULT_GOOGLE_GEMINI_BASE_URL.to_owned(),
                |u| u.base_url.clone(),
            );
        Ok(Self {
            journal,
            config,
            client,
            oauth_store: None,
            chatgpt_base_url: DEFAULT_CHATGPT_BACKEND_BASE_URL.to_owned(),
            anthropic_base_url,
            antigravity_base_url: DEFAULT_ANTIGRAVITY_BASE_URL.to_owned(),
            google_base_url,
            active_slices: Mutex::new(HashMap::new()),
        })
    }

    /// Attach a gateway-hosted owner-only OAuth credential store + single-flight refresher.
    #[must_use]
    pub fn with_oauth_store(mut self, store: Arc<GatewayOAuthStore>) -> Self {
        self.oauth_store = Some(store);
        self
    }

    /// Override the ChatGPT subscription backend base URL (defaults to
    /// `https://chatgpt.com/backend-api/codex`).
    #[must_use]
    pub fn with_chatgpt_base_url(mut self, url: impl Into<String>) -> Self {
        url.into()
            .trim_end_matches('/')
            .clone_into(&mut self.chatgpt_base_url);
        self
    }

    /// Override the Anthropic Messages base URL used by `ClaudeOAuth` turns.
    #[must_use]
    pub fn with_anthropic_base_url(mut self, url: impl Into<String>) -> Self {
        url.into()
            .trim_end_matches('/')
            .clone_into(&mut self.anthropic_base_url);
        self
    }

    /// Override the Google Antigravity subscription upstream base URL (defaults
    /// to `https://daily-cloudcode-pa.googleapis.com`).
    #[must_use]
    pub fn with_antigravity_base_url(mut self, url: impl Into<String>) -> Self {
        url.into()
            .trim_end_matches('/')
            .clone_into(&mut self.antigravity_base_url);
        self
    }

    /// Override the Google Gemini API base URL (defaults to
    /// `https://generativelanguage.googleapis.com`).
    #[must_use]
    pub fn with_google_base_url(mut self, url: impl Into<String>) -> Self {
        url.into()
            .trim_end_matches('/')
            .clone_into(&mut self.google_base_url);
        self
    }

    /// Access the durable SQLite journal.
    #[must_use]
    pub fn journal(&self) -> &Arc<GatewayJournal> {
        &self.journal
    }

    /// Access the optional gateway-hosted OAuth store.
    #[must_use]
    pub fn oauth_store(&self) -> Option<&Arc<GatewayOAuthStore>> {
        self.oauth_store.as_ref()
    }

    pub(crate) fn upstream_for(&self, protocol: ModelProtocol) -> Option<&UpstreamProvider> {
        self.config.upstreams.get(&protocol)
    }

    pub(crate) fn chatgpt_base_url(&self) -> &str {
        &self.chatgpt_base_url
    }

    pub(crate) const fn max_auth_skew_ms(&self) -> u64 {
        self.config.max_auth_skew_ms
    }

    pub(crate) fn register_active_slice(
        self: &Arc<Self>,
        slice_id: &str,
    ) -> (watch::Receiver<bool>, ActiveSliceGuard) {
        let mut map = self.active_slices.lock();
        let entry = map
            .entry(slice_id.to_owned())
            .or_insert_with(|| (0, watch::channel(false).0));
        entry.0 += 1;
        let rx = entry.1.subscribe();
        (
            rx,
            ActiveSliceGuard {
                state: Arc::clone(self),
                slice_id: slice_id.to_owned(),
            },
        )
    }

    fn notify_slice_revoked(&self, slice_id: &str) {
        let map = self.active_slices.lock();
        if let Some((_, tx)) = map.get(slice_id) {
            let _ = tx.send(true);
        }
    }
}

pub(crate) struct ActiveSliceGuard {
    state: Arc<GatewayServerState>,
    slice_id: String,
}

impl Drop for ActiveSliceGuard {
    fn drop(&mut self) {
        let mut map = self.state.active_slices.lock();
        if let Some((count, _)) = map.get_mut(&self.slice_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.slice_id);
            }
        }
    }
}

/// Drop guard that closes an opened mark as [`MarkTerminal::NotForwarded`] if
/// the HTTP handler future is dropped (e.g. client disconnect while awaiting an
/// async OAuth token refresh) before a single upstream byte is dispatched.
struct PreForwardMarkGuard {
    journal: Arc<GatewayJournal>,
    gateway_generation: u64,
    mark_seq: u64,
    armed: bool,
}

impl PreForwardMarkGuard {
    fn new(journal: Arc<GatewayJournal>, gateway_generation: u64, mark_seq: u64) -> Self {
        Self {
            journal,
            gateway_generation,
            mark_seq,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PreForwardMarkGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.journal.close_mark(
                self.gateway_generation,
                self.mark_seq,
                &MarkTerminal::NotForwarded {
                    reason: "client disconnected before upstream dispatch".to_owned(),
                },
                unix_now_ms(),
            );
        }
    }
}

/// Build ONLY the control-plane `axum::Router` (`/control/v1/*`).
///
/// Used directly by [`crate::control_tunnel::GatewayControlTunnelClient`] so the
/// outbound WSS reverse tunnel can never reach worker `/v1/*` proxy routes even
/// behind its own strict `/control/v1/*` path validator.
pub fn gateway_control_router(state: Arc<GatewayServerState>) -> Router {
    Router::new()
        .route("/control/v1/healthz", get(handle_control_healthz))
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
        .route(
            "/control/v1/admission-mirror",
            get(handle_get_admission_mirror).post(handle_sync_admission_mirror),
        )
        .route("/control/v1/marks", get(handle_list_marks))
        .route("/control/v1/oauth/lock", post(handle_oauth_lock))
        .route(
            "/control/v1/oauth/credentials",
            get(handle_list_oauth_credentials).post(handle_upsert_oauth_credential),
        )
        .with_state(state)
}

/// Build ONLY the worker data-plane `axum::Router` (`/healthz` + `/v1/*`).
///
/// Bound on `--listen` when `kata-gateway --no-control-listen` is active so zero
/// `/control/v1/*` endpoints are exposed on any inbound TCP port (ADR 0009).
pub fn gateway_data_router(state: Arc<GatewayServerState>) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        // Node model proxy endpoints (exact protocols nanocode speaks)
        .route(
            "/v1/responses",
            post(handle_proxy_responses).get(crate::ws::handle_proxy_responses_ws),
        )
        .route("/v1/messages", post(handle_proxy_messages))
        .route("/v1/chat/completions", post(handle_proxy_chat_completions))
        .route("/v1/antigravity", post(handle_proxy_antigravity))
        .with_state(state)
}

/// Build the full Model Gateway `axum::Router` (data plane + control plane).
pub fn gateway_router(state: Arc<GatewayServerState>) -> Router {
    gateway_data_router(Arc::clone(&state)).merge(gateway_control_router(state))
}

async fn handle_healthz(State(state): State<Arc<GatewayServerState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "ok": true,
            "protocol_version": kata_gateway_contract::GATEWAY_PROTOCOL_VERSION,
            "gateway_generation": state.journal.gateway_generation(),
        })),
    )
}

async fn handle_control_healthz(
    State(state): State<Arc<GatewayServerState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, msg)) = verify_control_bearer(&headers, &state.config.control_bearer_token)
    {
        return json_error_response(status, GatewayRefusalCode::InvalidSignature, msg, false);
    }
    handle_healthz(State(state)).await.into_response()
}

pub(crate) fn json_error_response(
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

pub(crate) fn contract_error_to_response(err: &GatewayContractError) -> Response {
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
                | GatewayRefusalCode::SliceGrantExhausted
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
    let result = state
        .journal
        .revoke_slice(&slice_id, &req.reason, unix_now_ms());
    // Cut any active in-flight upstream stream immediately so no more upstream
    // tokens flow after revocation (journal `close_mark` already guards
    // `terminal_kind = 'open'` so racing streams cannot overwrite `Unknown`).
    state.notify_slice_revoked(&slice_id);
    match result {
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

async fn handle_get_admission_mirror(
    State(state): State<Arc<GatewayServerState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, msg)) = verify_control_bearer(&headers, &state.config.control_bearer_token)
    {
        return json_error_response(status, GatewayRefusalCode::InvalidSignature, msg, false);
    }
    match state.journal.admission_mirror_snapshot() {
        Ok(snapshot) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            serde_json::to_vec(&snapshot).unwrap_or_default(),
        )
            .into_response(),
        Err(err) => contract_error_to_response(&err),
    }
}

async fn handle_sync_admission_mirror(
    State(state): State<Arc<GatewayServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err((status, msg)) = verify_control_bearer(&headers, &state.config.control_bearer_token)
    {
        return json_error_response(status, GatewayRefusalCode::InvalidSignature, msg, false);
    }
    let req: AdmissionMirrorSyncRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                GatewayRefusalCode::InvalidRequest,
                format!("decode AdmissionMirrorSyncRequest: {err}"),
                false,
            );
        }
    };
    match state.journal.sync_admission_mirror(&req, unix_now_ms()) {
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

async fn handle_list_oauth_credentials(
    State(state): State<Arc<GatewayServerState>>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, msg)) = verify_control_bearer(&headers, &state.config.control_bearer_token)
    {
        return json_error_response(status, GatewayRefusalCode::InvalidSignature, msg, false);
    }
    let statuses = state
        .oauth_store
        .as_ref()
        .map_or_else(Vec::new, |store| store.list_statuses());
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        serde_json::to_vec(&statuses).unwrap_or_default(),
    )
        .into_response()
}

async fn handle_upsert_oauth_credential(
    State(state): State<Arc<GatewayServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err((status, msg)) = verify_control_bearer(&headers, &state.config.control_bearer_token)
    {
        return json_error_response(status, GatewayRefusalCode::InvalidSignature, msg, false);
    }
    let Some(store) = state.oauth_store.as_ref() else {
        return json_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            GatewayRefusalCode::InvalidRequest,
            "gateway OAuth login store is not enabled (--login-dir not configured)".to_owned(),
            false,
        );
    };
    let req: OAuthCredentialUpsertRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(err) => {
            return json_error_response(
                StatusCode::BAD_REQUEST,
                GatewayRefusalCode::InvalidRequest,
                format!("decode OAuthCredentialUpsertRequest: {err}"),
                false,
            );
        }
    };
    match store.upsert_credential(&req).await {
        Ok(status) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            )],
            serde_json::to_vec(&status).unwrap_or_default(),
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

async fn handle_proxy_antigravity(
    State(state): State<Arc<GatewayServerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    proxy_model_request(state, ModelProtocol::GoogleAntigravity, headers, body).await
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

/// Wait until `rx` observes `*revoked == true`, dropping the non-`Send`
/// `watch::Ref` guard before returning so `tokio::select!` inside `tokio::spawn`
/// remains `Send`.
pub(crate) async fn wait_until_revoked(rx: &mut watch::Receiver<bool>) -> bool {
    rx.wait_for(|revoked| *revoked).await.is_ok()
}

fn is_safe_model_id(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= 128
        && !model.contains("..")
        && model
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

struct PreparedUpstream {
    target_url: String,
    injected_headers: Vec<(String, String)>,
    override_anthropic_beta: Option<String>,
    body: Bytes,
    used_oauth_token: Option<(OAuthProvider, String)>,
}

async fn prepare_upstream_call(
    state: &GatewayServerState,
    protocol: ModelProtocol,
    login_mode: LoginMode,
    model: &str,
    antigravity_action: &str,
    client_headers: &HeaderMap,
    raw_body: &Bytes,
    refreshed_token: Option<crate::oauth::ResolvedOAuthToken>,
) -> Result<PreparedUpstream, GatewayContractError> {
    match (protocol, login_mode) {
        (
            ModelProtocol::OpenAiResponses
            | ModelProtocol::OpenAiChatCompletions
            | ModelProtocol::AnthropicMessages,
            LoginMode::ApiKey,
        ) => {
            let Some(upstream) = state.config.upstreams.get(&protocol) else {
                return Err(GatewayContractError::Refused {
                    code: GatewayRefusalCode::EndpointOutsideProtocol,
                    message: format!(
                        "gateway has no configured API-key upstream for protocol {protocol:?}"
                    ),
                    should_retry: false,
                });
            };
            let target_url = format!("{}{}", upstream.base_url, protocol.canonical_path());
            let injected = format!("{}{}", upstream.auth_header_prefix, upstream.credential);
            Ok(PreparedUpstream {
                target_url,
                injected_headers: vec![(upstream.auth_header_name.clone(), injected)],
                override_anthropic_beta: None,
                body: raw_body.clone(),
                used_oauth_token: None,
            })
        }
        (ModelProtocol::AnthropicMessages, LoginMode::ClaudeOAuth) => {
            let tok = if let Some(t) = refreshed_token {
                t
            } else {
                let Some(store) = state.oauth_store.as_ref() else {
                    return Err(GatewayContractError::Unavailable(
                        "gateway OAuth store not configured for ClaudeOAuth".to_owned(),
                    ));
                };
                store.resolve_token(OAuthProvider::Claude).await?
            };
            let client_beta = client_headers
                .get("anthropic-beta")
                .and_then(|v| v.to_str().ok());
            let merged_beta = merge_claude_oauth_beta_header(client_beta);
            let target_url = format!("{}/v1/messages?beta=true", state.anthropic_base_url);
            Ok(PreparedUpstream {
                target_url,
                injected_headers: vec![(
                    "authorization".to_owned(),
                    format!("Bearer {}", tok.access_token),
                )],
                override_anthropic_beta: Some(merged_beta),
                body: raw_body.clone(),
                used_oauth_token: Some((OAuthProvider::Claude, tok.access_token)),
            })
        }
        (ModelProtocol::OpenAiResponses, LoginMode::ChatGptOAuth) => {
            let tok = if let Some(t) = refreshed_token {
                t
            } else {
                let Some(store) = state.oauth_store.as_ref() else {
                    return Err(GatewayContractError::Unavailable(
                        "gateway OAuth store not configured for ChatGptOAuth".to_owned(),
                    ));
                };
                store.resolve_token(OAuthProvider::ChatGpt).await?
            };
            let target_url = format!("{}/responses", state.chatgpt_base_url);
            let mut hdrs = vec![(
                "authorization".to_owned(),
                format!("Bearer {}", tok.access_token),
            )];
            if let Some(acct) = tok.account_id.as_deref().filter(|s| !s.is_empty()) {
                hdrs.push(("chatgpt-account-id".to_owned(), acct.to_owned()));
            }
            if tok.fedramp {
                hdrs.push(("x-openai-fedramp".to_owned(), "true".to_owned()));
            }
            Ok(PreparedUpstream {
                target_url,
                injected_headers: hdrs,
                override_anthropic_beta: None,
                body: raw_body.clone(),
                used_oauth_token: Some((OAuthProvider::ChatGpt, tok.access_token)),
            })
        }
        (ModelProtocol::GoogleAntigravity, LoginMode::ApiKey) => {
            let Some(upstream) = state
                .config
                .upstreams
                .get(&ModelProtocol::GoogleAntigravity)
            else {
                return Err(GatewayContractError::Refused {
                    code: GatewayRefusalCode::EndpointOutsideProtocol,
                    message:
                        "gateway has no configured Google API-key upstream for GoogleAntigravity"
                            .to_owned(),
                    should_retry: false,
                });
            };
            let query = if antigravity_action == "streamGenerateContent" {
                "?alt=sse"
            } else {
                ""
            };
            let base = if upstream.base_url.is_empty() {
                state.google_base_url.as_str()
            } else {
                upstream.base_url.as_str()
            };
            let target_url = format!("{base}/v1beta/models/{model}:{antigravity_action}{query}");
            let injected = format!("{}{}", upstream.auth_header_prefix, upstream.credential);
            Ok(PreparedUpstream {
                target_url,
                injected_headers: vec![(upstream.auth_header_name.clone(), injected)],
                override_anthropic_beta: None,
                body: raw_body.clone(),
                used_oauth_token: None,
            })
        }
        (ModelProtocol::GoogleAntigravity, LoginMode::GoogleOAuth) => {
            let tok = if let Some(t) = refreshed_token {
                t
            } else {
                let Some(store) = state.oauth_store.as_ref() else {
                    return Err(GatewayContractError::Unavailable(
                        "gateway OAuth store not configured for GoogleOAuth".to_owned(),
                    ));
                };
                store.resolve_token(OAuthProvider::Google).await?
            };
            let query = if antigravity_action == "streamGenerateContent" {
                "?alt=sse"
            } else {
                ""
            };
            let target_url = format!(
                "{}/v1internal:{antigravity_action}{query}",
                state.antigravity_base_url
            );
            let out_body = prepare_antigravity_oauth_body(raw_body, model, tok.project.as_deref())?;
            Ok(PreparedUpstream {
                target_url,
                injected_headers: vec![(
                    "authorization".to_owned(),
                    format!("Bearer {}", tok.access_token),
                )],
                override_anthropic_beta: None,
                body: out_body,
                used_oauth_token: Some((OAuthProvider::Google, tok.access_token)),
            })
        }
        (proto, mode) => Err(GatewayContractError::Refused {
            code: GatewayRefusalCode::LoginModeMismatch,
            message: format!("protocol {proto:?} does not support login_mode {mode:?}"),
            should_retry: false,
        }),
    }
}

fn prepare_antigravity_oauth_body(
    raw_body: &Bytes,
    model: &str,
    project: Option<&str>,
) -> Result<Bytes, GatewayContractError> {
    let mut parsed: serde_json::Value =
        serde_json::from_slice(raw_body).map_err(|err| GatewayContractError::Refused {
            code: GatewayRefusalCode::InvalidRequest,
            message: format!("invalid JSON body for GoogleAntigravity: {err}"),
            should_retry: false,
        })?;
    let Some(obj) = parsed.as_object_mut() else {
        return Err(GatewayContractError::Refused {
            code: GatewayRefusalCode::InvalidRequest,
            message: "GoogleAntigravity request body must be a JSON object".to_owned(),
            should_retry: false,
        });
    };
    if obj.get("request").is_some_and(serde_json::Value::is_object) {
        if let Some(existing_model) = obj.get("model")
            && !existing_model.is_null()
            && existing_model.as_str() != Some(model)
        {
            return Err(GatewayContractError::Refused {
                code: GatewayRefusalCode::InvalidRequest,
                message: format!(
                    "GoogleAntigravity body `model` ({existing_model}) conflicts with admitted model {model:?}"
                ),
                should_retry: false,
            });
        }
        // Always stamp the admitted model onto the forwarded envelope so a caller
        // cannot smuggle an unpermitted or unpriced model inside `{"request": {...}}`.
        obj.insert(
            "model".to_owned(),
            serde_json::Value::String(model.to_owned()),
        );
        if let Some(proj) = project.filter(|p| !p.is_empty()) {
            let needs_proj = obj
                .get("project")
                .and_then(serde_json::Value::as_str)
                .is_none_or(str::is_empty);
            if needs_proj {
                obj.insert(
                    "project".to_owned(),
                    serde_json::Value::String(proj.to_owned()),
                );
            }
        }
        return serde_json::to_vec(&parsed)
            .map(Bytes::from)
            .map_err(|err| GatewayContractError::Unavailable(err.to_string()));
    }
    let mut wrapped = serde_json::json!({
        "model": model,
        "request": parsed,
        "userAgent": "antigravity",
        "requestType": "agent",
        "requestId": format!("agent/{}", unix_now_ms()),
    });
    if let Some(proj) = project.filter(|p| !p.is_empty()) {
        wrapped["project"] = serde_json::Value::String(proj.to_owned());
    }
    serde_json::to_vec(&wrapped)
        .map(Bytes::from)
        .map_err(|err| GatewayContractError::Unavailable(err.to_string()))
}

/// Read the remaining upstream response body while racing slice revocation and
/// deadline.
#[allow(clippy::too_many_lines)]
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

    // 2. Extract model ID (and Antigravity action allowlist) before opening a mark.
    let antigravity_action = if protocol == ModelProtocol::GoogleAntigravity {
        let raw_action = headers
            .get(HEADER_UPSTREAM_ACTION)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .unwrap_or("streamGenerateContent");
        if !matches!(raw_action, "streamGenerateContent" | "generateContent") {
            return json_error_response(
                StatusCode::FORBIDDEN,
                GatewayRefusalCode::EndpointOutsideProtocol,
                format!(
                    "unsupported GoogleAntigravity action {raw_action:?}; expected streamGenerateContent or generateContent"
                ),
                false,
            );
        }
        raw_action.to_owned()
    } else {
        String::new()
    };

    let parsed_body = serde_json::from_slice::<serde_json::Value>(&body).ok();
    if protocol == ModelProtocol::GoogleAntigravity
        && !parsed_body
            .as_ref()
            .is_some_and(serde_json::Value::is_object)
    {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            GatewayRefusalCode::InvalidRequest,
            "GoogleAntigravity request body must be a JSON object".to_owned(),
            false,
        );
    }

    let model_from_header = if protocol == ModelProtocol::GoogleAntigravity {
        headers
            .get(HEADER_MODEL)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    } else {
        None
    };
    let body_model_value = parsed_body.as_ref().and_then(|v| v.get("model"));
    if let Some(hdr_model) = model_from_header.as_deref()
        && let Some(body_val) = body_model_value
        && !body_val.is_null()
        && body_val.as_str() != Some(hdr_model)
    {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            GatewayRefusalCode::InvalidRequest,
            format!(
                "request body `model` ({body_val}) conflicts with `{HEADER_MODEL}` header ({hdr_model:?})"
            ),
            false,
        );
    }
    let Some(model) = model_from_header.or_else(|| {
        body_model_value
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
            .filter(|m| !m.is_empty())
    }) else {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            GatewayRefusalCode::InvalidRequest,
            "request must declare a non-empty `model` field".to_owned(),
            false,
        );
    };
    if protocol == ModelProtocol::GoogleAntigravity && !is_safe_model_id(&model) {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            GatewayRefusalCode::InvalidRequest,
            format!("invalid GoogleAntigravity model identifier {model:?}"),
            false,
        );
    }

    // 3. Pre-flight check that the gateway actually holds a credential source
    //    for the target slice's login mode BEFORE opening a mark (when the slice
    //    exists and is open; unknown/closed slices still flow through
    //    `admit_and_open_mark` to emit the canonical `AttemptFenced` refusal).
    let expected_mode = match login_mode {
        Some(m) => Some(m),
        None => state
            .journal
            .peek_slice_login_mode(&slice_id)
            .ok()
            .flatten(),
    };
    if let Some(mode) = expected_mode {
        match (protocol, mode) {
            (_, LoginMode::ApiKey) if !state.config.upstreams.contains_key(&protocol) => {
                return json_error_response(
                    StatusCode::BAD_REQUEST,
                    GatewayRefusalCode::EndpointOutsideProtocol,
                    format!("gateway has no configured upstream for protocol {protocol:?}"),
                    false,
                );
            }
            (ModelProtocol::AnthropicMessages, LoginMode::ClaudeOAuth)
            | (ModelProtocol::OpenAiResponses, LoginMode::ChatGptOAuth)
            | (ModelProtocol::GoogleAntigravity, LoginMode::GoogleOAuth) => {
                let provider = OAuthProvider::from_login_mode(mode)
                    .expect("OAuth login mode maps to OAuthProvider");
                if state
                    .oauth_store
                    .as_ref()
                    .is_none_or(|s| !s.has_provider(provider))
                {
                    return json_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        GatewayRefusalCode::InvalidRequest,
                        format!(
                            "gateway has no stored OAuth login for {}; run `kata-gateway login`",
                            provider.as_str()
                        ),
                        false,
                    );
                }
            }
            _ => {}
        }
    }

    // Drop & log any client credential headers unconditionally.
    for forbidden in [
        "authorization",
        "x-api-key",
        "x-goog-api-key",
        "chatgpt-account-id",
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

    // 4. Register active slice cancellation handle BEFORE admitting & opening
    //    the mark so a concurrent `SliceRevoke` can NEVER slip between DB open
    //    and cancellation registration.
    let (mut revoke_rx, active_guard) = state.register_active_slice(&slice_id);

    // 5. Admit, prepare credentials, and issue upstream (with one reactive
    //    single-flight OAuth refresh under a NEW mark if upstream returns 401).
    let mut attempt = 0u8;
    let mut refreshed_token: Option<crate::oauth::ResolvedOAuthToken> = None;
    let (mark, resolved_login_mode, model_rate, deadline_unix_ms, is_cost_bounded, upstream_resp) = loop {
        let admitted = match state.journal.admit_and_open_mark(&OpenMarkRequest {
            slice_id: &slice_id,
            attempt_id: &attempt_id,
            node_public_key_hex: &node_pubkey_hex,
            node_incarnation,
            protocol,
            login_mode,
            model: &model,
            now_unix_ms: unix_now_ms(),
        }) {
            Ok(res) => res,
            Err(err) => return contract_error_to_response(&err),
        };
        let mark = admitted.mark;
        // Close this mark as `NotForwarded` if the client disconnects (future dropped)
        // while `prepare_upstream_call` is awaiting an async OAuth refresh before a
        // single upstream byte is dispatched.
        let mut pre_forward_guard = PreForwardMarkGuard::new(
            Arc::clone(&state.journal),
            mark.gateway_generation,
            mark.mark_seq,
        );

        let prepared = match tokio::select! {
            biased;
            true = wait_until_revoked(&mut revoke_rx) => {
                pre_forward_guard.disarm();
                let _ = state.journal.close_mark(
                    mark.gateway_generation,
                    mark.mark_seq,
                    &MarkTerminal::NotForwarded {
                        reason: "slice_revoked_before_dispatch".to_owned(),
                    },
                    unix_now_ms(),
                );
                return json_error_response(
                    StatusCode::FORBIDDEN,
                    GatewayRefusalCode::AttemptFenced,
                    "slice revoked before upstream dispatch".to_owned(),
                    false,
                );
            }
            res = prepare_upstream_call(
                &state,
                protocol,
                admitted.login_mode,
                &model,
                &antigravity_action,
                &headers,
                &body,
                refreshed_token.take(),
            ) => res,
        } {
            Ok(p) => p,
            Err(err) => {
                pre_forward_guard.disarm();
                // Zero bytes sent upstream -> close as `NotForwarded` (never poisons bounded scopes).
                let _ = state.journal.close_mark(
                    mark.gateway_generation,
                    mark.mark_seq,
                    &MarkTerminal::NotForwarded {
                        reason: err.to_string(),
                    },
                    unix_now_ms(),
                );
                return contract_error_to_response(&err);
            }
        };

        let mut req_builder = state.client.post(&prepared.target_url);
        for allowed_name in ALLOWED_CLIENT_FORWARD_HEADERS {
            if *allowed_name == "anthropic-beta" && prepared.override_anthropic_beta.is_some() {
                continue;
            }
            if let Some(val) = headers.get(*allowed_name) {
                req_builder = req_builder.header(*allowed_name, val.as_bytes());
            }
        }
        if let Some(merged_beta) = &prepared.override_anthropic_beta {
            req_builder = req_builder.header("anthropic-beta", merged_beta);
        }
        if !headers.contains_key(header::CONTENT_TYPE) {
            req_builder = req_builder.header(header::CONTENT_TYPE, "application/json");
        }
        for (h_name, h_val) in &prepared.injected_headers {
            req_builder = req_builder.header(h_name, h_val);
        }

        // 6. Send upstream while respecting slice revocation and deadline.
        //    Disarm `pre_forward_guard` strictly before dispatching any upstream
        //    bytes so a post-dispatch cancel never wrongly reports `NotForwarded`.
        pre_forward_guard.disarm();
        let remaining_ms = admitted.deadline_unix_ms.saturating_sub(unix_now_ms());
        let send_fut = req_builder.body(prepared.body).send();
        let upstream_resp = tokio::select! {
            biased;
            true = wait_until_revoked(&mut revoke_rx) => {
                let terminal = MarkTerminal::Unknown {
                    reason: "slice_revoked_cut".to_owned(),
                    delivered: false,
                };
                let _ = state.journal.close_mark(
                    mark.gateway_generation,
                    mark.mark_seq,
                    &terminal,
                    unix_now_ms(),
                );
                return json_error_response(
                    StatusCode::FORBIDDEN,
                    GatewayRefusalCode::AttemptFenced,
                    "slice revoked while connecting upstream".to_owned(),
                    false,
                );
            }
            () = tokio::time::sleep(Duration::from_millis(remaining_ms)) => {
                let terminal = MarkTerminal::Unknown {
                    reason: "deadline_passed".to_owned(),
                    delivered: false,
                };
                let _ = state.journal.close_mark(
                    mark.gateway_generation,
                    mark.mark_seq,
                    &terminal,
                    unix_now_ms(),
                );
                return json_error_response(
                    StatusCode::FORBIDDEN,
                    GatewayRefusalCode::DeadlinePassed,
                    "slice deadline passed while awaiting upstream response".to_owned(),
                    false,
                );
            }
            res = send_fut => match res {
                Ok(resp) => resp,
                Err(err) => {
                    // Distinguish pre-connect refusal (DNS/TCP/TLS connect failed before
                    // any HTTP request byte left the host) from post-connect transport
                    // failures: zero bytes sent upstream -> NotForwarded (0 spend, does
                    // not poison bounded scopes) + retryable 503; any post-connect error
                    // remains Unknown + x-should-retry: false per ADR 0003 M0 F3.
                    if err.is_connect() {
                        let reason = format!("upstream connect failed before dispatch: {err}");
                        let _ = state.journal.close_mark(
                            mark.gateway_generation,
                            mark.mark_seq,
                            &MarkTerminal::NotForwarded {
                                reason: reason.clone(),
                            },
                            unix_now_ms(),
                        );
                        let mut resp = json_error_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            GatewayRefusalCode::InvalidRequest,
                            reason,
                            true,
                        );
                        resp.headers_mut()
                            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                        return resp;
                    }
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
            }
        };

        // Reactive single-flight OAuth refresh on HTTP 401: close Mark 1 as
        // `Rejected(401)`, rotate the token under lock, and retry ONCE under a
        // freshly opened Mark 2.
        if upstream_resp.status().as_u16() == 401
            && attempt == 0
            && let Some((provider, rejected_token)) = prepared.used_oauth_token
            && let Some(store) = state.oauth_store.as_ref()
        {
            let _ = state.journal.close_mark(
                mark.gateway_generation,
                mark.mark_seq,
                &MarkTerminal::Rejected {
                    status_code: 401,
                    reason: "upstream returned HTTP 401; refreshing OAuth token".to_owned(),
                },
                unix_now_ms(),
            );
            match store
                .refresh_after_unauthorized(provider, &rejected_token)
                .await
            {
                Ok(fresh) => {
                    attempt = 1;
                    refreshed_token = Some(fresh);
                    continue;
                }
                Err(err) => return contract_error_to_response(&err),
            }
        }

        break (
            mark,
            admitted.login_mode,
            admitted.model_rate,
            admitted.deadline_unix_ms,
            admitted.is_cost_bounded,
            upstream_resp,
        );
    };

    let status_u16 = upstream_resp.status().as_u16();
    let raw_content_type = upstream_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let requested_sse = parsed_body
        .as_ref()
        .and_then(|v| v.get("stream"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"))
        || resolved_login_mode == LoginMode::ChatGptOAuth;
    let is_sse = (200..300).contains(&status_u16)
        && match raw_content_type {
            Some(ct) => ct.to_ascii_lowercase().contains("text/event-stream"),
            // Real ChatGPT Codex Responses (`chatgpt.com/backend-api/codex/responses`)
            // returns HTTP 200 SSE streams with no `Content-Type` header.
            None => requested_sse,
        };
    let resp_content_type = if is_sse {
        raw_content_type.unwrap_or("text/event-stream").to_owned()
    } else {
        raw_content_type.unwrap_or("application/json").to_owned()
    };

    // 7A. Streaming HTTP 200 SSE proxy (M0 F3 post-head cut refusal + live revoke cut).
    if is_sse {
        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
        let pump_state = Arc::clone(&state);
        let low_water = state.journal.is_slice_low_water(&slice_id).unwrap_or(false);
        tokio::spawn(async move {
            let _guard = active_guard;
            let mut upstream_resp = upstream_resp;
            let mut observer = SseStreamObserver::new(protocol, model_rate);
            let deadline_sleep = tokio::time::sleep(Duration::from_millis(
                deadline_unix_ms.saturating_sub(unix_now_ms()),
            ));
            tokio::pin!(deadline_sleep);
            // Emit W3C SSE comment keepalive frames while upstream is silent during
            // long extended-thinking turns so downstream NATs/proxies never drop idle streams.
            let mut sse_keepalive = tokio::time::interval(Duration::from_secs(25));
            sse_keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            sse_keepalive.tick().await;

            loop {
                tokio::select! {
                    biased;
                    true = wait_until_revoked(&mut revoke_rx) => {
                        let _ = tx.send(Ok(Bytes::from(sse_cut_sentinel("slice revoked")))).await;
                        let terminal = MarkTerminal::Unknown {
                            reason: "slice_revoked_cut".to_owned(),
                            delivered: observer.delivered(),
                        };
                        let _ = pump_state.journal.close_mark(
                            mark.gateway_generation,
                            mark.mark_seq,
                            &terminal,
                            unix_now_ms(),
                        );
                        break;
                    }
                    () = &mut deadline_sleep => {
                        let _ = tx.send(Ok(Bytes::from(sse_cut_sentinel("slice deadline passed")))).await;
                        let terminal = MarkTerminal::Unknown {
                            reason: "deadline_passed".to_owned(),
                            delivered: observer.delivered(),
                        };
                        let _ = pump_state.journal.close_mark(
                            mark.gateway_generation,
                            mark.mark_seq,
                            &terminal,
                            unix_now_ms(),
                        );
                        break;
                    }
                    () = tx.closed() => {
                        let terminal = settle_sse_disconnect(&mut observer, is_cost_bounded);
                        let _ = pump_state.journal.close_mark(
                            mark.gateway_generation,
                            mark.mark_seq,
                            &terminal,
                            unix_now_ms(),
                        );
                        break;
                    }
                    _ = sse_keepalive.tick() => {
                        if tx.send(Ok(Bytes::from_static(b": keepalive\n\n"))).await.is_err() {
                            let terminal = settle_sse_disconnect(&mut observer, is_cost_bounded);
                            let _ = pump_state.journal.close_mark(
                                mark.gateway_generation,
                                mark.mark_seq,
                                &terminal,
                                unix_now_ms(),
                            );
                            break;
                        }
                    }
                    chunk_res = upstream_resp.chunk() => {
                        match chunk_res {
                            Ok(Some(chunk)) => {
                                observer.feed(&chunk);
                                if tx.send(Ok(chunk)).await.is_err() {
                                    let terminal =
                                        settle_sse_disconnect(&mut observer, is_cost_bounded);
                                    let _ = pump_state.journal.close_mark(
                                        mark.gateway_generation,
                                        mark.mark_seq,
                                        &terminal,
                                        unix_now_ms(),
                                    );
                                    break;
                                }
                            }
                            Ok(None) => {
                                observer.finish();
                                if observer.is_cleanly_completed() {
                                    let terminal = settle_sse_completed(&observer, is_cost_bounded);
                                    let _ = pump_state.journal.close_mark(
                                        mark.gateway_generation,
                                        mark.mark_seq,
                                        &terminal,
                                        unix_now_ms(),
                                    );
                                } else {
                                    let reason = if let Some(err_msg) = observer.stream_error() {
                                        let r = format!("upstream_sse_error: {err_msg}");
                                        let _ = tx
                                            .send(Ok(Bytes::from(sse_cut_sentinel(&r))))
                                            .await;
                                        r
                                    } else {
                                        let _ = tx
                                            .send(Ok(Bytes::from(sse_cut_sentinel(
                                                "upstream stream ended before terminal event",
                                            ))))
                                            .await;
                                        "upstream_stream_incomplete_eof".to_owned()
                                    };
                                    let terminal = MarkTerminal::Unknown {
                                        reason,
                                        delivered: observer.delivered(),
                                    };
                                    let _ = pump_state.journal.close_mark(
                                        mark.gateway_generation,
                                        mark.mark_seq,
                                        &terminal,
                                        unix_now_ms(),
                                    );
                                }
                                break;
                            }
                            Err(err) => {
                                let reason = format!("upstream_stream_cut_post_head: {err}");
                                let _ = tx.send(Ok(Bytes::from(sse_cut_sentinel(&reason)))).await;
                                let terminal = MarkTerminal::Unknown {
                                    reason,
                                    delivered: observer.delivered(),
                                };
                                let _ = pump_state.journal.close_mark(
                                    mark.gateway_generation,
                                    mark.mark_seq,
                                    &terminal,
                                    unix_now_ms(),
                                );
                                break;
                            }
                        }
                    }
                }
            }
        });

        let mut resp_headers = HeaderMap::new();
        if let Ok(ct) = HeaderValue::from_str(&resp_content_type) {
            resp_headers.insert(header::CONTENT_TYPE, ct);
        }
        resp_headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        // M0 F3: every streaming HTTP 200 head carries `x-should-retry: false` so a
        // post-head stream cut never triggers a harness re-send.
        resp_headers.insert(
            HeaderName::from_static(HEADER_SHOULD_RETRY),
            HeaderValue::from_static("false"),
        );
        if low_water {
            resp_headers.insert(
                HeaderName::from_static(HEADER_SLICE_LOW_WATER),
                HeaderValue::from_static("true"),
            );
        }
        return (
            StatusCode::from_u16(status_u16).unwrap_or(StatusCode::OK),
            resp_headers,
            Body::from_stream(ReceiverStream::new(rx)),
        )
            .into_response();
    }

    // 7B. Non-SSE responses: buffer completely before sending headers while still
    //     respecting slice revocation and deadline.
    let body_remaining_ms = deadline_unix_ms.saturating_sub(unix_now_ms());
    let resp_bytes = tokio::select! {
        biased;
        true = wait_until_revoked(&mut revoke_rx) => {
            let terminal = MarkTerminal::Unknown {
                reason: "slice_revoked_cut".to_owned(),
                delivered: false,
            };
            let _ = state.journal.close_mark(
                mark.gateway_generation,
                mark.mark_seq,
                &terminal,
                unix_now_ms(),
            );
            return json_error_response(
                StatusCode::FORBIDDEN,
                GatewayRefusalCode::AttemptFenced,
                "slice revoked while reading upstream body".to_owned(),
                false,
            );
        }
        () = tokio::time::sleep(Duration::from_millis(body_remaining_ms)) => {
            let terminal = MarkTerminal::Unknown {
                reason: "deadline_passed".to_owned(),
                delivered: false,
            };
            let _ = state.journal.close_mark(
                mark.gateway_generation,
                mark.mark_seq,
                &terminal,
                unix_now_ms(),
            );
            return json_error_response(
                StatusCode::FORBIDDEN,
                GatewayRefusalCode::DeadlinePassed,
                "slice deadline passed while reading upstream body".to_owned(),
                false,
            );
        }
        res = upstream_resp.bytes() => match res {
            Ok(bytes) => bytes,
            Err(err) => {
                let reason = format!("upstream_body_interrupted: {err}");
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
        }
    };
    drop(active_guard);

    if (200..300).contains(&status_u16) {
        let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(resp_bytes.as_ref()) else {
            let reason = "upstream_json_truncated".to_owned();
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
        };
        if !parsed.is_object() {
            let reason = "upstream_json_non_object".to_owned();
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
        if let Some(err_msg) = is_json_error_payload(protocol, &parsed) {
            let reason = format!("upstream_json_error: {err_msg}");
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
        let usage = apply_model_rate(extract_usage_from_json(&parsed), model_rate);
        let terminal = if usage.total_tokens() == 0 {
            MarkTerminal::Unknown {
                reason: "upstream_usage_missing".to_owned(),
                delivered: true,
            }
        } else if is_cost_bounded && usage.cost_micros.is_none() {
            MarkTerminal::Unknown {
                reason: "upstream_cost_missing".to_owned(),
                delivered: true,
            }
        } else {
            MarkTerminal::Completed {
                usage,
                delivered: true,
            }
        };
        let _ = state.journal.close_mark(
            mark.gateway_generation,
            mark.mark_seq,
            &terminal,
            unix_now_ms(),
        );
        let low_water = state.journal.is_slice_low_water(&slice_id).unwrap_or(false);
        let mut resp_headers = HeaderMap::new();
        if let Ok(ct) = HeaderValue::from_str(&resp_content_type) {
            resp_headers.insert(header::CONTENT_TYPE, ct);
        }
        resp_headers.insert(
            HeaderName::from_static(HEADER_SHOULD_RETRY),
            HeaderValue::from_static("false"),
        );
        if low_water {
            resp_headers.insert(
                HeaderName::from_static(HEADER_SLICE_LOW_WATER),
                HeaderValue::from_static("true"),
            );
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

/// Settle a cleanly completed SSE stream observer into `MarkTerminal::Completed`
/// (or fail-closed `Unknown` if usage/cost is missing on a bounded scope).
fn settle_sse_completed(observer: &SseStreamObserver, is_cost_bounded: bool) -> MarkTerminal {
    let usage = observer.usage();
    if usage.total_tokens() == 0 {
        MarkTerminal::Unknown {
            reason: "upstream_usage_missing".to_owned(),
            delivered: true,
        }
    } else if is_cost_bounded && usage.cost_micros.is_none() {
        MarkTerminal::Unknown {
            reason: "upstream_cost_missing".to_owned(),
            delivered: true,
        }
    } else {
        MarkTerminal::Completed {
            usage,
            delivered: true,
        }
    }
}

/// Settle an SSE mark when the downstream HTTP response stream closes: if the
/// upstream terminal event + usage were already delivered (clients commonly
/// close the response stream immediately upon observing `response.completed` /
/// `message_stop` before upstream TCP/H2 EOF arrives), record `Completed`
/// instead of poisoning the slice/scope with `downstream_disconnected`.
fn settle_sse_disconnect(observer: &mut SseStreamObserver, is_cost_bounded: bool) -> MarkTerminal {
    observer.finish();
    if observer.is_cleanly_completed() {
        settle_sse_completed(observer, is_cost_bounded)
    } else {
        MarkTerminal::Unknown {
            reason: "downstream_disconnected".to_owned(),
            delivered: observer.delivered(),
        }
    }
}

/// Extract wire-measured usage across OpenAI Responses, Anthropic Messages, and
/// OpenAI-compatible Chat Completions bodies — both plain JSON and SSE
/// (`text/event-stream`) streaming responses.
#[must_use]
pub fn extract_wire_usage(body: &[u8]) -> MarkUsage {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        return extract_usage_from_json(&val);
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return MarkUsage::default();
    };
    let mut input_tokens = 0u64;
    let mut output_tokens = 0u64;
    let mut cache_read_tokens = 0u64;
    let mut cache_creation_tokens = 0u64;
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
        input_tokens = input_tokens.max(u.input_tokens);
        output_tokens = output_tokens.max(u.output_tokens);
        cache_read_tokens = cache_read_tokens.max(u.cache_read_tokens);
        cache_creation_tokens = cache_creation_tokens.max(u.cache_creation_tokens);
        if let Some(c) = u.cost_micros {
            cost_micros = Some(cost_micros.map_or(c, |prev| prev.max(c)));
        }
    }
    MarkUsage {
        input_tokens,
        output_tokens,
        cache_read_tokens,
        cache_creation_tokens,
        cost_micros,
    }
}
