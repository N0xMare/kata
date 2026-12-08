//! Pure-Rust worker auth carriers, Model Gateway slice-refill contracts,
//! host-side OAuth refresh handles, and HTTP header injection + secret scrubbing
//! for `kata-worker` and `HarnessModelRelay` (ADR 0003 Stage S4).
//!
//! Zero `nanocode-*`, `djs-*`, or `kata-code-mode-host` dependencies.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use kata_types::agent::AdapterKind;
use parking_lot::RwLock;

use crate::chatgpt::{ChatGptTokenSnapshot, resolve_chatgpt_token};
use crate::claude::{ClaudeEndpoints, ClaudeTokenSnapshot, resolve_claude_token};
use crate::dpop::DpopKey;
use crate::fs_guard::{now_u64_secs, random_urlsafe};
use crate::google::{
    GoogleAiPlanEndpoints, GoogleAiPlanTokenSnapshot, GoogleAntigravityConfig,
    GoogleAntigravityTokenSnapshot, resolve_google_ai_plan_token, resolve_google_antigravity_token,
};
use crate::{ANTHROPIC_VERSION, CLAUDE_OAUTH_BETA, Issuer, KataLoginError, LOCK_WAIT};

/// Whether `key` can be sent as an HTTP header value: `http::HeaderValue`
/// refuses exactly any byte below `0x20` other than horizontal tab (`\t`), or
/// `0x7F` (DEL). Rejecting unsendable keys pre-container prevents a turn from
/// failing only on its first model request.
#[must_use]
pub fn is_sendable_api_key(key: &str) -> bool {
    reqwest::header::HeaderValue::from_str(key).is_ok()
}

/// Merge [`CLAUDE_OAUTH_BETA`] (`oauth-2025-04-20`) into an optional existing
/// `anthropic-beta` header value without duplicating tokens.
#[must_use]
pub fn merge_claude_oauth_beta_header(existing: Option<&str>) -> String {
    match existing.map(str::trim).filter(|s| !s.is_empty()) {
        None => CLAUDE_OAUTH_BETA.to_owned(),
        Some(raw) => {
            let has_oauth = raw
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(CLAUDE_OAUTH_BETA));
            if has_oauth {
                raw.to_owned()
            } else {
                format!("{raw},{CLAUDE_OAUTH_BETA}")
            }
        }
    }
}

/// Outcome of an automatic `SliceRefillRequest` sent to `kata-control` when a
/// Model Gateway slice chunk is exhausted or crosses low-water (ADR 0003 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayRefillOutcome {
    /// Additional chunk was escrowed and granted on the Model Gateway.
    Refilled {
        /// Additional tokens granted.
        added_tokens: u64,
        /// Additional cost budget granted (microdollars).
        added_cost_micros: u64,
    },
    /// Enclosing bounded scope is exhausted (no sibling escrow left to return).
    Exhausted {
        /// Human-readable refusal reason.
        reason: String,
    },
    /// Enclosing bounded scope is frozen by an `Unknown` mark, `unclosed`, or `lost` slice.
    Frozen {
        /// Human-readable refusal reason.
        reason: String,
    },
    /// Slice is closed, unknown, expired, or session terminated.
    Fenced {
        /// Human-readable refusal reason.
        reason: String,
    },
}

/// Callback implemented by `kata-worker` over the remote node WebSocket session
/// to request a `SliceRefill` from `kata-control` (works identically across
/// Topology A Linux `kata-gateway` and Topology B Cloudflare `gateway/`).
#[async_trait::async_trait]
pub trait SliceRefillRequester: Send + Sync {
    /// Request an additional escrowed chunk for `(slice_id, attempt_id)`.
    async fn request_refill(&self, slice_id: &str, attempt_id: &str) -> GatewayRefillOutcome;
}

/// Credential-free Model Gateway configuration for a remote `kata-node`
/// (ADR 0003 §5, ADR 0005 Layer 4).
///
/// Holds ZERO provider API keys or OAuth tokens — only the gateway URL,
/// slice/attempt fence, and the node's own Ed25519 signing key. The gateway
/// authenticates the node signature, enforces spend slices and marks, strips
/// any client auth header, and injects the provider credential server-side.
#[derive(Clone)]
pub struct GatewayAuthConfig {
    /// Gateway base URL (e.g. `https://gw.example.com` or `http://127.0.0.1:8460`).
    pub base_url: String,
    /// Control-granted spend slice identifier.
    pub slice_id: String,
    /// Attempt identifier bound to `slice_id`.
    pub attempt_id: String,
    /// Active node incarnation bound to `slice_id`.
    pub node_incarnation: u64,
    /// Login mode declared on `slice_id`.
    pub login_mode: kata_gateway_contract::LoginMode,
    /// Node's Ed25519 signing key (redacted in `Debug`).
    pub node_signing_key: kata_crypto::SigningKey,
    /// Optional automatic `SliceRefill` requester wired by `kata-worker connect`.
    pub refill_requester: Option<Arc<dyn SliceRefillRequester>>,
    /// Optional Cloudflare Access Service Token headers when the gateway runs
    /// behind a Cloudflare Access Service Auth policy (redacted in `Debug`).
    pub cf_access: Option<kata_gateway_contract::CfAccessAuth>,
    /// When `true` (or when `base_url` uses `ws://`/`wss://`) and `cf_access`
    /// is absent, OpenAI Responses turns connect via authenticated WebSocket
    /// upgrade (`GET /v1/responses`) instead of HTTPS POST.
    pub use_websocket: bool,
}

impl std::fmt::Debug for GatewayAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayAuthConfig")
            .field("base_url", &self.base_url)
            .field("slice_id", &self.slice_id)
            .field("attempt_id", &self.attempt_id)
            .field("node_incarnation", &self.node_incarnation)
            .field("login_mode", &self.login_mode)
            .field("node_signing_key", &"<redacted>")
            .field("has_refill_requester", &self.refill_requester.is_some())
            .field("has_cf_access", &self.cf_access.is_some())
            .field("use_websocket", &self.use_websocket)
            .finish()
    }
}

impl GatewayAuthConfig {
    /// Toggle authenticated WebSocket Responses mode for OpenAI Responses turns.
    #[must_use]
    pub const fn with_websocket(mut self, enabled: bool) -> Self {
        self.use_websocket = enabled;
        self
    }

    /// Whether OpenAI Responses turns on this gateway config should use
    /// authenticated WebSocket upgrade (`GET /v1/responses`).
    #[must_use]
    pub fn wants_websocket(&self) -> bool {
        self.cf_access.is_none()
            && (self.use_websocket
                || self.base_url.starts_with("ws://")
                || self.base_url.starts_with("wss://"))
    }

    /// Compute the signed `kata-ws-v1.<base64url(WsAuthEnvelope)>` bearer token
    /// authenticating a `GET /v1/responses` WebSocket upgrade with zero provider
    /// credentials.
    #[must_use]
    pub fn sign_ws_upgrade_bearer(&self, now_unix_ms: u64) -> String {
        use base64::Engine as _;
        let preimage = kata_gateway_contract::node_request_signing_bytes(
            "GET",
            kata_gateway_contract::ModelProtocol::OpenAiResponses.canonical_path(),
            &self.slice_id,
            &self.attempt_id,
            self.node_incarnation,
            now_unix_ms,
            kata_gateway_contract::EMPTY_BODY_SHA256_HEX,
        );
        let sig = self.node_signing_key.sign(&preimage);
        let envelope = kata_gateway_contract::WsAuthEnvelope {
            node_public_key_hex: hex::encode(self.node_signing_key.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
            timestamp_ms: now_unix_ms,
            slice_id: self.slice_id.clone(),
            attempt_id: self.attempt_id.clone(),
            node_incarnation: self.node_incarnation,
            login_mode: Some(self.login_mode),
        };
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&envelope).unwrap_or_default());
        format!(
            "{}{encoded}",
            kata_gateway_contract::GATEWAY_WS_BEARER_PREFIX
        )
    }

    /// Compute the signed Ed25519 gateway headers for a `POST` to `canonical_path`
    /// carrying `body` at `now_unix_ms`.
    #[must_use]
    pub fn sign_request_headers(
        &self,
        canonical_path: &str,
        body: &[u8],
        now_unix_ms: u64,
    ) -> Vec<(&'static str, String)> {
        use sha2::Digest as _;
        let body_sha = hex::encode(sha2::Sha256::digest(body));
        let preimage = kata_gateway_contract::node_request_signing_bytes(
            "POST",
            canonical_path,
            &self.slice_id,
            &self.attempt_id,
            self.node_incarnation,
            now_unix_ms,
            &body_sha,
        );
        let sig = self.node_signing_key.sign(&preimage);
        vec![
            (
                kata_gateway_contract::HEADER_NODE_PUBKEY,
                hex::encode(self.node_signing_key.verifying_key().to_bytes()),
            ),
            (
                kata_gateway_contract::HEADER_NODE_SIG,
                hex::encode(sig.to_bytes()),
            ),
            (
                kata_gateway_contract::HEADER_NODE_TIMESTAMP,
                now_unix_ms.to_string(),
            ),
            (
                kata_gateway_contract::HEADER_SLICE_ID,
                self.slice_id.clone(),
            ),
            (
                kata_gateway_contract::HEADER_ATTEMPT_ID,
                self.attempt_id.clone(),
            ),
            (
                kata_gateway_contract::HEADER_NODE_INCARNATION,
                self.node_incarnation.to_string(),
            ),
            (
                kata_gateway_contract::HEADER_LOGIN_MODE,
                self.login_mode.as_str().to_owned(),
            ),
        ]
    }
}

// ── Host-side single-flight OAuth refresh handles ───────────────────────────

fn record_scrub(seen: &RwLock<Vec<String>>, token: &str) {
    if token.is_empty() {
        return;
    }
    let mut guard = seen.write();
    if !guard.iter().any(|existing| existing == token) {
        guard.push(token.to_owned());
    }
}

/// Host-side refresh handle for an owner-only `openai-chatgpt.json` login.
#[derive(Clone)]
pub struct ChatGptRefreshHandle {
    inner: Arc<ChatGptRefreshInner>,
}

struct ChatGptRefreshInner {
    path: PathBuf,
    issuer: Issuer,
    lock_wait: Duration,
    in_proc_lock: Arc<tokio::sync::Mutex<()>>,
    seen_tokens: RwLock<Vec<String>>,
}

impl std::fmt::Debug for ChatGptRefreshHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatGptRefreshHandle")
            .field("path", &self.inner.path)
            .finish_non_exhaustive()
    }
}

impl ChatGptRefreshHandle {
    pub(crate) fn new(path: PathBuf, issuer: Issuer, initial_token: &str) -> Self {
        let seen_tokens = RwLock::new(Vec::new());
        record_scrub(&seen_tokens, initial_token);
        Self {
            inner: Arc::new(ChatGptRefreshInner {
                path,
                issuer,
                lock_wait: LOCK_WAIT,
                in_proc_lock: Arc::new(tokio::sync::Mutex::new(())),
                seen_tokens,
            }),
        }
    }

    /// Resolve a fresh ChatGPT token (proactively refreshing under `flock` if inside
    /// the 5-minute early-refresh window).
    pub async fn resolve(&self) -> Result<ChatGptTokenSnapshot, KataLoginError> {
        let snap = resolve_chatgpt_token(
            &self.inner.path,
            &self.inner.issuer,
            &self.inner.in_proc_lock,
            self.inner.lock_wait,
            None,
        )
        .await?;
        record_scrub(&self.inner.seen_tokens, &snap.access_token);
        Ok(snap)
    }

    /// Reactively refresh after upstream rejected `rejected_access_token` with HTTP 401.
    pub async fn refresh_after_unauthorized(
        &self,
        rejected_access_token: &str,
    ) -> Result<ChatGptTokenSnapshot, KataLoginError> {
        let snap = resolve_chatgpt_token(
            &self.inner.path,
            &self.inner.issuer,
            &self.inner.in_proc_lock,
            self.inner.lock_wait,
            Some(rejected_access_token),
        )
        .await?;
        record_scrub(&self.inner.seen_tokens, &snap.access_token);
        Ok(snap)
    }

    /// Every access token handed out by this handle (for host-side log/capture scrubbing).
    #[must_use]
    pub fn scrub_values(&self) -> Vec<String> {
        self.inner.seen_tokens.read().clone()
    }
}

/// Host-side refresh handle for an owner-only `anthropic-claude.json` login.
#[derive(Clone)]
pub struct ClaudeRefreshHandle {
    inner: Arc<ClaudeRefreshInner>,
}

struct ClaudeRefreshInner {
    path: PathBuf,
    endpoints: ClaudeEndpoints,
    lock_wait: Duration,
    in_proc_lock: Arc<tokio::sync::Mutex<()>>,
    seen_tokens: RwLock<Vec<String>>,
}

impl std::fmt::Debug for ClaudeRefreshHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaudeRefreshHandle")
            .field("path", &self.inner.path)
            .finish_non_exhaustive()
    }
}

impl ClaudeRefreshHandle {
    pub(crate) fn new(path: PathBuf, endpoints: ClaudeEndpoints, initial_token: &str) -> Self {
        let seen_tokens = RwLock::new(Vec::new());
        record_scrub(&seen_tokens, initial_token);
        Self {
            inner: Arc::new(ClaudeRefreshInner {
                path,
                endpoints,
                lock_wait: LOCK_WAIT,
                in_proc_lock: Arc::new(tokio::sync::Mutex::new(())),
                seen_tokens,
            }),
        }
    }

    /// Resolve a fresh Claude subscription token (proactively refreshing under `flock`).
    pub async fn resolve(&self) -> Result<ClaudeTokenSnapshot, KataLoginError> {
        let snap = resolve_claude_token(
            &self.inner.path,
            &self.inner.endpoints,
            &self.inner.in_proc_lock,
            self.inner.lock_wait,
            None,
        )
        .await?;
        record_scrub(&self.inner.seen_tokens, &snap.access_token);
        Ok(snap)
    }

    /// Reactively refresh after upstream rejected `rejected_access_token` with HTTP 401.
    pub async fn refresh_after_unauthorized(
        &self,
        rejected_access_token: &str,
    ) -> Result<ClaudeTokenSnapshot, KataLoginError> {
        let snap = resolve_claude_token(
            &self.inner.path,
            &self.inner.endpoints,
            &self.inner.in_proc_lock,
            self.inner.lock_wait,
            Some(rejected_access_token),
        )
        .await?;
        record_scrub(&self.inner.seen_tokens, &snap.access_token);
        Ok(snap)
    }

    /// Every access token handed out by this handle (for host-side scrubbing).
    #[must_use]
    pub fn scrub_values(&self) -> Vec<String> {
        self.inner.seen_tokens.read().clone()
    }
}

/// Host-side refresh handle for an owner-only `google-antigravity.json` login.
#[derive(Clone)]
pub struct GoogleAntigravityRefreshHandle {
    inner: Arc<GoogleAntigravityRefreshInner>,
}

struct GoogleAntigravityRefreshInner {
    path: PathBuf,
    config: GoogleAntigravityConfig,
    lock_wait: Duration,
    in_proc_lock: Arc<tokio::sync::Mutex<()>>,
    seen_tokens: RwLock<Vec<String>>,
}

impl std::fmt::Debug for GoogleAntigravityRefreshHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleAntigravityRefreshHandle")
            .field("path", &self.inner.path)
            .finish_non_exhaustive()
    }
}

impl GoogleAntigravityRefreshHandle {
    pub(crate) fn new(path: PathBuf, config: GoogleAntigravityConfig, initial_token: &str) -> Self {
        let seen_tokens = RwLock::new(Vec::new());
        record_scrub(&seen_tokens, initial_token);
        Self {
            inner: Arc::new(GoogleAntigravityRefreshInner {
                path,
                config,
                lock_wait: LOCK_WAIT,
                in_proc_lock: Arc::new(tokio::sync::Mutex::new(())),
                seen_tokens,
            }),
        }
    }

    /// Resolve a fresh Google Antigravity token (proactively refreshing under `flock`).
    pub async fn resolve(&self) -> Result<GoogleAntigravityTokenSnapshot, KataLoginError> {
        let snap = resolve_google_antigravity_token(
            &self.inner.path,
            &self.inner.config,
            &self.inner.in_proc_lock,
            self.inner.lock_wait,
            None,
        )
        .await?;
        record_scrub(&self.inner.seen_tokens, &snap.access_token);
        Ok(snap)
    }

    /// Reactively refresh after upstream rejected `rejected_access_token` with HTTP 401.
    pub async fn refresh_after_unauthorized(
        &self,
        rejected_access_token: &str,
    ) -> Result<GoogleAntigravityTokenSnapshot, KataLoginError> {
        let snap = resolve_google_antigravity_token(
            &self.inner.path,
            &self.inner.config,
            &self.inner.in_proc_lock,
            self.inner.lock_wait,
            Some(rejected_access_token),
        )
        .await?;
        record_scrub(&self.inner.seen_tokens, &snap.access_token);
        Ok(snap)
    }

    /// Every access token handed out by this handle (for host-side scrubbing).
    #[must_use]
    pub fn scrub_values(&self) -> Vec<String> {
        self.inner.seen_tokens.read().clone()
    }
}

/// Host-side refresh handle for an owner-only `google-ai-plan.json` login.
#[derive(Clone)]
pub struct GoogleAiPlanRefreshHandle {
    inner: Arc<GoogleAiPlanRefreshInner>,
}

struct GoogleAiPlanRefreshInner {
    path: PathBuf,
    endpoints: GoogleAiPlanEndpoints,
    lock_wait: Duration,
    in_proc_lock: Arc<tokio::sync::Mutex<()>>,
    seen_tokens: RwLock<Vec<String>>,
}

impl std::fmt::Debug for GoogleAiPlanRefreshHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleAiPlanRefreshHandle")
            .field("path", &self.inner.path)
            .finish_non_exhaustive()
    }
}

impl GoogleAiPlanRefreshHandle {
    pub(crate) fn new(
        path: PathBuf,
        endpoints: GoogleAiPlanEndpoints,
        initial_token: &str,
    ) -> Self {
        let seen_tokens = RwLock::new(Vec::new());
        record_scrub(&seen_tokens, initial_token);
        Self {
            inner: Arc::new(GoogleAiPlanRefreshInner {
                path,
                endpoints,
                lock_wait: LOCK_WAIT,
                in_proc_lock: Arc::new(tokio::sync::Mutex::new(())),
                seen_tokens,
            }),
        }
    }

    /// Resolve a fresh Google AI Plan token + PKCS#8 DPoP key (refreshing under `flock`).
    pub async fn resolve(&self) -> Result<GoogleAiPlanTokenSnapshot, KataLoginError> {
        let snap = resolve_google_ai_plan_token(
            &self.inner.path,
            &self.inner.endpoints,
            &self.inner.in_proc_lock,
            self.inner.lock_wait,
            None,
        )
        .await?;
        record_scrub(&self.inner.seen_tokens, &snap.access_token);
        Ok(snap)
    }

    /// Reactively refresh after upstream rejected `rejected_access_token` with HTTP 401.
    pub async fn refresh_after_unauthorized(
        &self,
        rejected_access_token: &str,
    ) -> Result<GoogleAiPlanTokenSnapshot, KataLoginError> {
        let snap = resolve_google_ai_plan_token(
            &self.inner.path,
            &self.inner.endpoints,
            &self.inner.in_proc_lock,
            self.inner.lock_wait,
            Some(rejected_access_token),
        )
        .await?;
        record_scrub(&self.inner.seen_tokens, &snap.access_token);
        Ok(snap)
    }

    /// Every access token handed out by this handle (for host-side scrubbing).
    #[must_use]
    pub fn scrub_values(&self) -> Vec<String> {
        self.inner.seen_tokens.read().clone()
    }
}

// ── WorkerAuth & ResolvedHttpAuth ───────────────────────────────────────────

/// Resolved HTTP authentication headers + secret scrub values produced by
/// [`WorkerAuth`] for host-side `HarnessModelRelay` injection.
///
/// All header values and secrets are redacted in `Debug`.
#[derive(Clone)]
pub struct ResolvedHttpAuth {
    headers: Vec<(String, String)>,
    scrub: Vec<String>,
    bearer_token: Option<String>,
    account_id: Option<String>,
    project_id: Option<String>,
    fedramp: bool,
}

impl std::fmt::Debug for ResolvedHttpAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("ResolvedHttpAuth")
            .field("headers", &header_names)
            .field("scrub", &format_args!("<{} redacted>", self.scrub.len()))
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("account_id", &self.account_id)
            .field("project_id", &self.project_id)
            .field("fedramp", &self.fedramp)
            .finish()
    }
}

impl ResolvedHttpAuth {
    /// Lowercase `(header_name, header_value)` pairs to apply to the outbound HTTP request.
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// Secret values carried by this resolved auth (for host-side redaction/scrubbing).
    #[must_use]
    pub fn scrub_values(&self) -> &[String] {
        &self.scrub
    }

    /// Bearer token when this auth carries an `Authorization: Bearer ...` credential.
    #[must_use]
    pub fn bearer_token(&self) -> Option<&str> {
        self.bearer_token.as_deref()
    }

    /// ChatGPT account ID when resolved from `WorkerAuth::ChatGptOAuth`.
    #[must_use]
    pub fn account_id(&self) -> Option<&str> {
        self.account_id.as_deref()
    }

    /// Google Antigravity project ID when resolved from `WorkerAuth::GoogleAntigravityOAuth`.
    #[must_use]
    pub fn project_id(&self) -> Option<&str> {
        self.project_id.as_deref()
    }

    /// Whether FedRAMP routing applies (`ChatGptOAuth`).
    #[must_use]
    pub const fn is_fedramp(&self) -> bool {
        self.fedramp
    }

    /// Inject these authentication headers into `map` cleanly.
    ///
    /// - Replaces any existing auth headers (`authorization`, `x-api-key`, `x-goog-api-key`,
    ///   `chatgpt-account-id`, `x-openai-fedramp`).
    /// - Merges `anthropic-beta` with any existing `anthropic-beta` header value via
    ///   [`merge_claude_oauth_beta_header`] instead of overwriting non-OAuth beta flags.
    /// - Preserves any caller-supplied `anthropic-version` if already set on `map`.
    pub fn apply_headers(
        &self,
        map: &mut reqwest::header::HeaderMap,
    ) -> Result<(), KataLoginError> {
        for (name, value) in &self.headers {
            let lower = name.to_ascii_lowercase();
            let header_name =
                reqwest::header::HeaderName::from_bytes(lower.as_bytes()).map_err(|err| {
                    KataLoginError::Malformed {
                        path: PathBuf::new(),
                        detail: format!("invalid auth header name {lower:?}: {err}"),
                    }
                })?;
            if lower == "anthropic-beta" {
                let existing = map.get(&header_name).and_then(|v| v.to_str().ok());
                let merged = merge_claude_oauth_beta_header(existing);
                let header_val =
                    reqwest::header::HeaderValue::from_str(&merged).map_err(|err| {
                        KataLoginError::Malformed {
                            path: PathBuf::new(),
                            detail: format!("invalid `anthropic-beta` header value: {err}"),
                        }
                    })?;
                map.insert(header_name, header_val);
                continue;
            }
            if lower == "anthropic-version" && map.contains_key(&header_name) {
                continue;
            }
            let mut header_val = reqwest::header::HeaderValue::from_str(value).map_err(|err| {
                KataLoginError::Malformed {
                    path: PathBuf::new(),
                    detail: format!("invalid auth header value for `{lower}`: {err}"),
                }
            })?;
            if matches!(
                lower.as_str(),
                "authorization" | "x-api-key" | "x-goog-api-key" | "cf-access-client-secret"
            ) {
                header_val.set_sensitive(true);
            }
            map.insert(header_name, header_val);
        }
        Ok(())
    }

    /// Apply these authentication headers directly onto a `reqwest::RequestBuilder`.
    pub fn apply_to_request(
        &self,
        builder: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder, KataLoginError> {
        let mut map = reqwest::header::HeaderMap::new();
        self.apply_headers(&mut map)?;
        Ok(builder.headers(map))
    }
}

/// Pure-Rust worker credential carrier passed into `kata_types::agent::HarnessCredential`
/// and consumed by `HarnessModelRelay` on the worker host (zero `nanocode-*` types).
///
/// Every secret field is redacted in [`std::fmt::Debug`].
#[derive(Clone)]
pub enum WorkerAuth {
    /// Credential-free remote Model Gateway (`kata-gateway` or `cloudflare/gateway/`).
    Gateway(Box<GatewayAuthConfig>),
    /// Direct OpenAI API key (`Authorization: Bearer <key>`).
    OpenAiApiKey(String),
    /// Direct ChatGPT subscription OAuth (`Authorization: Bearer <token>`, `ChatGPT-Account-Id`).
    ChatGptOAuth {
        /// Access token current at load time (redacted in `Debug`).
        access_token: String,
        /// Optional ChatGPT account ID (`ChatGPT-Account-Id`).
        account_id: Option<String>,
        /// Whether FedRAMP header (`X-OpenAI-FedRAMP: true`) is required.
        fedramp: bool,
        /// Host-side single-flight `flock` refresh handle.
        refresh_handle: ChatGptRefreshHandle,
    },
    /// Direct Anthropic API key (`x-api-key: <key>`).
    AnthropicApiKey(String),
    /// Direct Claude subscription OAuth (`Authorization: Bearer <token>`, `anthropic-beta: oauth-2025-04-20`).
    ClaudeOAuth {
        /// Access token current at load time (redacted in `Debug`).
        access_token: String,
        /// Host-side single-flight `flock` refresh handle.
        refresh_handle: ClaudeRefreshHandle,
    },
    /// Direct Google Gemini / Vertex Express API key (`x-goog-api-key: <key>`).
    GoogleApiKey(String),
    /// Direct Google Antigravity subscription OAuth (`Authorization: Bearer <token>`).
    GoogleAntigravityOAuth {
        /// Access token current at load time (redacted in `Debug`).
        access_token: String,
        /// Optional managed Antigravity project ID.
        project_id: Option<String>,
        /// Host-side single-flight `flock` refresh handle.
        refresh_handle: GoogleAntigravityRefreshHandle,
    },
    /// Direct Google AI Plan OAuth + ES256 DPoP (`Authorization: Bearer <token>` + `ring` PKCS#8 key).
    GoogleAiPlanOAuth {
        /// Access token current at load time (redacted in `Debug`).
        access_token: String,
        /// Canonical PKCS#8 v1 DER P-256 private key bytes for `ring` ES256 DPoP (redacted in `Debug`).
        dpop_key_pkcs8: Vec<u8>,
        /// Host-side single-flight `flock` refresh handle.
        refresh_handle: GoogleAiPlanRefreshHandle,
    },
}

impl std::fmt::Debug for WorkerAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gateway(cfg) => f.debug_tuple("WorkerAuth::Gateway").field(cfg).finish(),
            Self::OpenAiApiKey(_) => f.write_str("WorkerAuth::OpenAiApiKey(<redacted>)"),
            Self::ChatGptOAuth {
                account_id,
                fedramp,
                ..
            } => f
                .debug_struct("WorkerAuth::ChatGptOAuth")
                .field("access_token", &"<redacted>")
                .field("account_id", account_id)
                .field("fedramp", fedramp)
                .finish_non_exhaustive(),
            Self::AnthropicApiKey(_) => f.write_str("WorkerAuth::AnthropicApiKey(<redacted>)"),
            Self::ClaudeOAuth { .. } => f
                .debug_struct("WorkerAuth::ClaudeOAuth")
                .field("access_token", &"<redacted>")
                .finish_non_exhaustive(),
            Self::GoogleApiKey(_) => f.write_str("WorkerAuth::GoogleApiKey(<redacted>)"),
            Self::GoogleAntigravityOAuth { project_id, .. } => f
                .debug_struct("WorkerAuth::GoogleAntigravityOAuth")
                .field("access_token", &"<redacted>")
                .field("project_id", project_id)
                .finish_non_exhaustive(),
            Self::GoogleAiPlanOAuth { .. } => f
                .debug_struct("WorkerAuth::GoogleAiPlanOAuth")
                .field("access_token", &"<redacted>")
                .field("dpop_key_pkcs8", &"<redacted>")
                .finish_non_exhaustive(),
        }
    }
}

impl WorkerAuth {
    /// Construct a credential-free Model Gateway carrier.
    #[must_use]
    pub fn gateway(config: GatewayAuthConfig) -> Self {
        Self::Gateway(Box::new(config))
    }

    /// Construct a direct API key carrier for `kind`'s provider.
    #[must_use]
    pub fn api_key(kind: AdapterKind, key: String) -> Self {
        match kind {
            AdapterKind::NanocodeOpenai => Self::OpenAiApiKey(key),
            AdapterKind::NanocodeAnthropic => Self::AnthropicApiKey(key),
            AdapterKind::NanocodeAntigravity => Self::GoogleApiKey(key),
        }
    }

    /// Whether `key` is valid as an HTTP header value (re-exported for parity with `HarnessAuth`).
    #[must_use]
    pub fn is_sendable_api_key(key: &str) -> bool {
        is_sendable_api_key(key)
    }

    /// Whether this credential carrier serves turns for `kind`.
    #[must_use]
    pub const fn matches_adapter(&self, kind: AdapterKind) -> bool {
        matches!(
            (kind, self),
            (_, Self::Gateway(_))
                | (
                    AdapterKind::NanocodeOpenai,
                    Self::OpenAiApiKey(_) | Self::ChatGptOAuth { .. }
                )
                | (
                    AdapterKind::NanocodeAnthropic,
                    Self::AnthropicApiKey(_) | Self::ClaudeOAuth { .. }
                )
                | (
                    AdapterKind::NanocodeAntigravity,
                    Self::GoogleApiKey(_)
                        | Self::GoogleAntigravityOAuth { .. }
                        | Self::GoogleAiPlanOAuth { .. }
                )
        )
    }

    /// Collect every secret value currently held or minted by this carrier for
    /// host-side output/log scrubbing.
    #[must_use]
    pub fn scrub_values(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut push_unique = |val: &str| {
            if !val.is_empty() && !out.iter().any(|s| s == val) {
                out.push(val.to_owned());
            }
        };
        match self {
            Self::Gateway(cfg) => {
                if let Some(cf) = &cfg.cf_access {
                    push_unique(&cf.client_secret);
                }
            }
            Self::OpenAiApiKey(key) | Self::AnthropicApiKey(key) | Self::GoogleApiKey(key) => {
                push_unique(key);
            }
            Self::ChatGptOAuth {
                access_token,
                refresh_handle,
                ..
            } => {
                push_unique(access_token);
                for tok in refresh_handle.scrub_values() {
                    push_unique(&tok);
                }
            }
            Self::ClaudeOAuth {
                access_token,
                refresh_handle,
            } => {
                push_unique(access_token);
                for tok in refresh_handle.scrub_values() {
                    push_unique(&tok);
                }
            }
            Self::GoogleAntigravityOAuth {
                access_token,
                refresh_handle,
                ..
            } => {
                push_unique(access_token);
                for tok in refresh_handle.scrub_values() {
                    push_unique(&tok);
                }
            }
            Self::GoogleAiPlanOAuth {
                access_token,
                refresh_handle,
                ..
            } => {
                push_unique(access_token);
                for tok in refresh_handle.scrub_values() {
                    push_unique(&tok);
                }
            }
        }
        out
    }

    /// Resolve fresh outbound HTTP auth headers for direct API-key or OAuth
    /// upstream requests (proactively refreshing OAuth tokens under `flock` on
    /// the worker host).
    ///
    /// For [`WorkerAuth::Gateway`], call [`Self::resolve_gateway_http_auth`]
    /// with the canonical path, request body, and timestamp instead.
    pub async fn resolve_http_auth(&self) -> Result<ResolvedHttpAuth, KataLoginError> {
        match self {
            Self::Gateway(_) => Err(KataLoginError::Malformed {
                path: PathBuf::new(),
                detail:
                    "WorkerAuth::Gateway requires `resolve_gateway_http_auth(path, body, now_ms)`"
                        .into(),
            }),
            Self::OpenAiApiKey(key) => Ok(ResolvedHttpAuth {
                headers: vec![("authorization".to_owned(), format!("Bearer {key}"))],
                scrub: vec![key.clone()],
                bearer_token: Some(key.clone()),
                account_id: None,
                project_id: None,
                fedramp: false,
            }),
            Self::ChatGptOAuth { refresh_handle, .. } => {
                let snap = refresh_handle.resolve().await?;
                Ok(chatgpt_resolved(snap))
            }
            Self::AnthropicApiKey(key) => Ok(ResolvedHttpAuth {
                headers: vec![
                    ("x-api-key".to_owned(), key.clone()),
                    ("anthropic-version".to_owned(), ANTHROPIC_VERSION.to_owned()),
                ],
                scrub: vec![key.clone()],
                bearer_token: None,
                account_id: None,
                project_id: None,
                fedramp: false,
            }),
            Self::ClaudeOAuth { refresh_handle, .. } => {
                let snap = refresh_handle.resolve().await?;
                Ok(claude_resolved(snap))
            }
            Self::GoogleApiKey(key) => Ok(ResolvedHttpAuth {
                headers: vec![("x-goog-api-key".to_owned(), key.clone())],
                scrub: vec![key.clone()],
                bearer_token: None,
                account_id: None,
                project_id: None,
                fedramp: false,
            }),
            Self::GoogleAntigravityOAuth { refresh_handle, .. } => {
                let snap = refresh_handle.resolve().await?;
                Ok(google_antigravity_resolved(snap))
            }
            Self::GoogleAiPlanOAuth { refresh_handle, .. } => {
                let snap = refresh_handle.resolve().await?;
                Ok(google_ai_plan_resolved(snap))
            }
        }
    }

    /// Reactively refresh an OAuth credential after upstream answered HTTP 401
    /// for `rejected_token`. Non-OAuth variants return an error (API keys
    /// cannot be refreshed).
    pub async fn refresh_http_auth_after_unauthorized(
        &self,
        rejected_token: &str,
    ) -> Result<ResolvedHttpAuth, KataLoginError> {
        match self {
            Self::ChatGptOAuth { refresh_handle, .. } => {
                let snap = refresh_handle
                    .refresh_after_unauthorized(rejected_token)
                    .await?;
                Ok(chatgpt_resolved(snap))
            }
            Self::ClaudeOAuth { refresh_handle, .. } => {
                let snap = refresh_handle
                    .refresh_after_unauthorized(rejected_token)
                    .await?;
                Ok(claude_resolved(snap))
            }
            Self::GoogleAntigravityOAuth { refresh_handle, .. } => {
                let snap = refresh_handle
                    .refresh_after_unauthorized(rejected_token)
                    .await?;
                Ok(google_antigravity_resolved(snap))
            }
            Self::GoogleAiPlanOAuth { refresh_handle, .. } => {
                let snap = refresh_handle
                    .refresh_after_unauthorized(rejected_token)
                    .await?;
                Ok(google_ai_plan_resolved(snap))
            }
            Self::Gateway(_)
            | Self::OpenAiApiKey(_)
            | Self::AnthropicApiKey(_)
            | Self::GoogleApiKey(_) => Err(KataLoginError::Refresh {
                path: PathBuf::new(),
                detail: "this credential mode does not support OAuth token refresh".into(),
            }),
        }
    }

    /// Compute signed Ed25519 Model Gateway headers (plus Cloudflare Access
    /// headers when configured) for a `POST` to `canonical_path`.
    pub fn resolve_gateway_http_auth(
        &self,
        canonical_path: &str,
        body: &[u8],
        now_unix_ms: u64,
    ) -> Result<ResolvedHttpAuth, KataLoginError> {
        let Self::Gateway(cfg) = self else {
            return Err(KataLoginError::Malformed {
                path: PathBuf::new(),
                detail: "resolve_gateway_http_auth called on a non-Gateway WorkerAuth".into(),
            });
        };
        let mut headers: Vec<(String, String)> = cfg
            .sign_request_headers(canonical_path, body, now_unix_ms)
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        let mut scrub = Vec::new();
        if let Some(cf) = &cfg.cf_access {
            headers.push((
                kata_gateway_contract::HEADER_CF_ACCESS_CLIENT_ID.to_owned(),
                cf.client_id.clone(),
            ));
            headers.push((
                kata_gateway_contract::HEADER_CF_ACCESS_CLIENT_SECRET.to_owned(),
                cf.client_secret.clone(),
            ));
            if !cf.client_secret.is_empty() {
                scrub.push(cf.client_secret.clone());
            }
        }
        Ok(ResolvedHttpAuth {
            headers,
            scrub,
            bearer_token: None,
            account_id: None,
            project_id: None,
            fedramp: false,
        })
    }

    /// Sign a fresh ES256 DPoP JWT proof for `(htm, htu)` when this carrier is
    /// [`WorkerAuth::GoogleAiPlanOAuth`]; returns `Ok(None)` for all other arms.
    pub fn dpop_proof_for_url(
        &self,
        htm: &str,
        htu: &str,
        nonce: Option<&str>,
    ) -> Result<Option<String>, KataLoginError> {
        let Self::GoogleAiPlanOAuth { dpop_key_pkcs8, .. } = self else {
            return Ok(None);
        };
        let key =
            DpopKey::from_pkcs8(dpop_key_pkcs8).map_err(|detail| KataLoginError::Malformed {
                path: PathBuf::new(),
                detail,
            })?;
        let jti = random_urlsafe(24);
        let proof = key
            .sign_proof(htm, htu, &jti, nonce, now_u64_secs())
            .map_err(|detail| KataLoginError::Malformed {
                path: PathBuf::new(),
                detail,
            })?;
        Ok(Some(proof))
    }
}

fn chatgpt_resolved(snap: ChatGptTokenSnapshot) -> ResolvedHttpAuth {
    let mut headers = vec![(
        "authorization".to_owned(),
        format!("Bearer {}", snap.access_token),
    )];
    let account_id = (!snap.account_id.is_empty()).then_some(snap.account_id);
    if let Some(acct) = &account_id {
        headers.push(("chatgpt-account-id".to_owned(), acct.clone()));
    }
    if snap.fedramp {
        headers.push(("x-openai-fedramp".to_owned(), "true".to_owned()));
    }
    ResolvedHttpAuth {
        headers,
        scrub: vec![snap.access_token.clone()],
        bearer_token: Some(snap.access_token),
        account_id,
        project_id: None,
        fedramp: snap.fedramp,
    }
}

fn claude_resolved(snap: ClaudeTokenSnapshot) -> ResolvedHttpAuth {
    ResolvedHttpAuth {
        headers: vec![
            (
                "authorization".to_owned(),
                format!("Bearer {}", snap.access_token),
            ),
            ("anthropic-beta".to_owned(), CLAUDE_OAUTH_BETA.to_owned()),
        ],
        scrub: vec![snap.access_token.clone()],
        bearer_token: Some(snap.access_token),
        account_id: (!snap.account_id.is_empty()).then_some(snap.account_id),
        project_id: None,
        fedramp: false,
    }
}

fn google_antigravity_resolved(snap: GoogleAntigravityTokenSnapshot) -> ResolvedHttpAuth {
    ResolvedHttpAuth {
        headers: vec![(
            "authorization".to_owned(),
            format!("Bearer {}", snap.access_token),
        )],
        scrub: vec![snap.access_token.clone()],
        bearer_token: Some(snap.access_token),
        account_id: None,
        project_id: snap.project_id,
        fedramp: false,
    }
}

fn google_ai_plan_resolved(snap: GoogleAiPlanTokenSnapshot) -> ResolvedHttpAuth {
    ResolvedHttpAuth {
        headers: vec![(
            "authorization".to_owned(),
            format!("Bearer {}", snap.access_token),
        )],
        scrub: vec![snap.access_token.clone()],
        bearer_token: Some(snap.access_token),
        account_id: None,
        project_id: None,
        fedramp: false,
    }
}
