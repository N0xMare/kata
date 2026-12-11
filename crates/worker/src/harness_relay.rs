//! Pure-Rust host-side Model Relay for in-capsule `kata-harness`
//! (ADR 0003 §5 Stage S4).
//!
//! `kata-harness` runs inside the attempt's OCI container or Firecracker
//! microVM with an empty environment and ZERO credentials, URLs, or account
//! identifiers. Every model HTTP request and Responses WebSocket stream leaves
//! the capsule over toolhost protocol v3 (`ToolhostFrame::Harness`) as
//! [`HarnessToWorker`] frames and is executed by [`HarnessModelRelay`] on the
//! worker host.
//!
//! # Security invariants
//!
//! 1. **Fail-closed header stripping:** every authentication, identity,
//!    gateway-signing, Cloudflare Access, and hop-by-hop header sent by the
//!    capsule (`authorization`, `x-api-key`, `x-goog-api-key`,
//!    `chatgpt-account-id`, `x-kata-*`, `cf-access-*`, `host`,
//!    `content-length`, `transfer-encoding`, `connection`, `upgrade`,
//!    `sec-websocket-*`, `dpop`, `cookie`, etc.) is dropped unconditionally.
//! 2. **Canonical upstream resolution:** the relay NEVER accepts a host or
//!    URL from `kata-harness`. Upstream base URLs and permitted path prefixes
//!    are derived strictly from the worker's own assignment (`AdapterKind`,
//!    `Option<AgentProviderConfig>`, `WorkerAuth`, and `#[cfg(feature =
//!    "test-support")]` `TestEndpoint`). Protocol mismatches, disallowed HTTP
//!    methods, and path traversal / `..` / `@` / scheme injection in
//!    `path_and_query` are refused fail-closed with `unsent: true`.
//! 3. **No redirect credential leakage:** the host HTTP client disables
//!    automatic 3xx redirects (`reqwest::redirect::Policy::none()`).
//! 4. **Host-side issuance watermark:** the worker host marks
//!    [`IssuanceFrame::ModelToken`] BEFORE the first byte of any upstream HTTP
//!    request or WebSocket upgrade leaves the worker. Even a compromised
//!    `kata-harness` can never forge a pre-issuance `Refused` after causing a
//!    model request to leave the host.
//! 5. **Dynamic host secret scrubbing:** every initial and mid-turn refreshed
//!    OAuth token resolved via [`WorkerAuth`] is recorded into the shared host
//!    scrub list so no refreshed bearer can leak into durable reasons,
//!    observations, or evidence.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::{SinkExt as _, StreamExt as _};
use kata_agent::adapter::session::{IssuanceFrame, IssuanceWatermark};
use kata_gateway_contract::{
    GatewayErrorBody, GatewayRefusalCode, HEADER_CF_ACCESS_CLIENT_ID,
    HEADER_CF_ACCESS_CLIENT_SECRET, HEADER_MODEL, HEADER_SLICE_LOW_WATER, HEADER_UPSTREAM_ACTION,
    LoginMode, ModelProtocol,
};
use kata_harness_protocol::{
    Chunk, HarnessToWorker, MAX_CHUNK_BYTES, ModelTransportMode, RelayedProtocol, WorkerToHarness,
    WsConnectErrorKind,
};
use kata_login_store::{GatewayAuthConfig, GatewayRefillOutcome, WorkerAuth};
use kata_types::agent::{AdapterKind, AgentProviderConfig, OpenAiGatewayApi};
use parking_lot::{Mutex, RwLock};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rustls::pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

/// Maximum automatic `SliceRefill` retries per single logical Model Gateway
/// request before returning the 429 with `x-should-retry: false`.
pub const MAX_SLICE_REFILL_ATTEMPTS: usize = 8;

/// Hard upper bound on a relayed or decoded Model Gateway request body
/// (32 MiB) so a compressed payload (`gzip` / `deflate`) or oversized chunk
/// stream can never cause unbounded host memory allocation.
pub const MAX_GATEWAY_DECODED_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Maximum error body bytes buffered when inspecting a Gateway HTTP 429 for
/// `SliceGrantExhausted`.
const MAX_GATEWAY_429_INSPECT_BYTES: usize = 256 * 1024;

/// Default connect timeout for outbound model HTTP and WebSocket connections.
const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

const OPENAI_API_BASE_URL: &str = "https://api.openai.com/v1";
const OPENAI_WS_URL: &str = "wss://api.openai.com/v1/responses";
const CHATGPT_API_BASE_URL: &str = "https://chatgpt.com/backend-api/codex";
const CHATGPT_WS_URL: &str = "wss://chatgpt.com/backend-api/codex/responses";
const OPENROUTER_API_BASE_URL: &str = "https://openrouter.ai/api/v1";
const VERCEL_API_BASE_URL: &str = "https://ai-gateway.vercel.sh/v1";
const CLOUDFLARE_API_BASE_URL: &str = "https://api.cloudflare.com/client/v4/accounts";
const CLOUDFLARE_GATEWAY_BASE_URL: &str = "https://gateway.ai.cloudflare.com/v1";
const OPENCODE_GO_API_BASE_URL: &str = "https://opencode.ai/inference/go/openai/v1";
const ANTHROPIC_MESSAGES_URL: &str = "https://api.anthropic.com/v1/messages";
const ANTHROPIC_SUBSCRIPTION_MESSAGES_URL: &str = "https://api.anthropic.com/v1/messages?beta=true";
const GEMINI_DEFAULT_BASE_URL: &str = "https://generativelanguage.googleapis.com";
const VERTEX_GLOBAL_BASE_URL: &str = "https://aiplatform.googleapis.com";
const ANTIGRAVITY_SUBSCRIPTION_BASE_URL: &str = "https://daily-cloudcode-pa.googleapis.com";

/// A mock provider endpoint. Test support only: no production config key names
/// an arbitrary model endpoint.
#[cfg(feature = "test-support")]
#[derive(Clone, Debug)]
pub struct TestEndpoint {
    /// The Responses API base URL (`…/v1`), the Messages URL for Anthropic, or
    /// the Antigravity/Gemini base URL.
    pub url: String,
    /// Optional Responses WebSocket URL (`ws://…`); `None` uses HTTPS.
    pub websocket_url: Option<String>,
}

/// Where a turn's host relay connects. Production always resolves canonical
/// upstream endpoints; only `test-support` can point it at a loopback mock.
#[derive(Clone, Debug, Default)]
pub(crate) struct Endpoint {
    #[cfg(feature = "test-support")]
    pub(crate) test: Option<TestEndpoint>,
}

impl Endpoint {
    #[cfg_attr(not(feature = "test-support"), allow(clippy::unused_self))]
    fn test_http_url(&self) -> Option<&str> {
        #[cfg(feature = "test-support")]
        {
            self.test.as_ref().map(|t| t.url.as_str())
        }
        #[cfg(not(feature = "test-support"))]
        {
            None
        }
    }

    #[cfg_attr(not(feature = "test-support"), allow(clippy::unused_self))]
    fn test_ws_url(&self) -> Option<&str> {
        #[cfg(feature = "test-support")]
        {
            self.test.as_ref().and_then(|t| t.websocket_url.as_deref())
        }
        #[cfg(not(feature = "test-support"))]
        {
            None
        }
    }
}

/// Ensure the `rustls` ring crypto provider is installed once per process.
fn ensure_rustls_provider() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn unix_now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis().max(0)).unwrap_or(0)
}

/// Derive the credential-free, URL-free [`ModelTransportMode`] handed to
/// in-capsule `kata-harness` on `WorkerToHarness::RunTurn`.
///
/// Validates that `auth` matches `kind` and that `provider` (if present) is
/// compatible with both `kind` and `auth`, refusing incompatible combinations
/// before any capsule process or model call runs.
pub(crate) fn derive_transport_mode(
    kind: AdapterKind,
    provider: Option<&AgentProviderConfig>,
    auth: &WorkerAuth,
    endpoint: &Endpoint,
) -> Result<ModelTransportMode, String> {
    if !auth.matches_adapter(kind) {
        return Err(format!(
            "credential_unavailable: loaded worker auth does not match adapter `{}`",
            kind.as_label()
        ));
    }

    match (kind, auth) {
        (AdapterKind::NanocodeOpenai, WorkerAuth::Gateway(gw)) => {
            if provider.is_some_and(AgentProviderConfig::uses_chat_completions) {
                return Ok(ModelTransportMode::OpenAiChatCompletions);
            }
            if gw.wants_websocket() {
                if gw.login_mode == LoginMode::ChatGptOAuth {
                    Ok(ModelTransportMode::ChatGptSubscriptionWebSocket)
                } else {
                    Ok(ModelTransportMode::OpenAiResponsesWebSocket)
                }
            } else if gw.login_mode == LoginMode::ChatGptOAuth {
                Ok(ModelTransportMode::ChatGptSubscriptionHttp)
            } else {
                Ok(ModelTransportMode::OpenAiResponsesHttp)
            }
        }
        (AdapterKind::NanocodeOpenai, WorkerAuth::ChatGptOAuth { .. }) => {
            if let Some(cfg) = provider {
                if cfg.uses_chat_completions() {
                    Ok(ModelTransportMode::OpenAiChatCompletions)
                } else {
                    Ok(ModelTransportMode::OpenAiResponsesHttp)
                }
            } else if endpoint.test_ws_url().is_some() {
                Ok(ModelTransportMode::ChatGptSubscriptionWebSocket)
            } else if endpoint.test_http_url().is_some() {
                Ok(ModelTransportMode::ChatGptSubscriptionHttp)
            } else {
                Ok(ModelTransportMode::ChatGptSubscriptionWebSocket)
            }
        }
        (AdapterKind::NanocodeOpenai, WorkerAuth::OpenAiApiKey(_)) => {
            if let Some(cfg) = provider {
                if cfg.uses_chat_completions() {
                    Ok(ModelTransportMode::OpenAiChatCompletions)
                } else {
                    Ok(ModelTransportMode::OpenAiResponsesHttp)
                }
            } else if endpoint.test_ws_url().is_some() {
                Ok(ModelTransportMode::OpenAiResponsesWebSocket)
            } else {
                Ok(ModelTransportMode::OpenAiResponsesHttp)
            }
        }
        (AdapterKind::NanocodeAnthropic, WorkerAuth::Gateway(gw)) => {
            if gw.login_mode == LoginMode::ClaudeOAuth {
                Ok(ModelTransportMode::AnthropicMessagesSubscription)
            } else {
                Ok(ModelTransportMode::AnthropicMessagesApiKey)
            }
        }
        (AdapterKind::NanocodeAnthropic, WorkerAuth::ClaudeOAuth { .. }) => {
            Ok(ModelTransportMode::AnthropicMessagesSubscription)
        }
        (AdapterKind::NanocodeAnthropic, WorkerAuth::AnthropicApiKey(_)) => {
            Ok(ModelTransportMode::AnthropicMessagesApiKey)
        }
        (AdapterKind::NanocodeAntigravity, WorkerAuth::Gateway(gw)) => match gw.login_mode {
            LoginMode::GoogleOAuth => Ok(ModelTransportMode::GoogleAntigravity),
            LoginMode::ApiKey => Ok(ModelTransportMode::GoogleGeminiApiKey),
            other => Err(format!(
                "credential_unavailable: Model Gateway login_mode `{}` is not valid for \
                 `nanocode_antigravity`",
                other.as_str()
            )),
        },
        (AdapterKind::NanocodeAntigravity, WorkerAuth::GoogleAntigravityOAuth { .. }) => {
            if let Some(other) = provider {
                return Err(format!(
                    "provider_config_invalid: Antigravity subscription auth cannot be combined \
                     with provider `{}`",
                    other.kind_label()
                ));
            }
            Ok(ModelTransportMode::GoogleAntigravity)
        }
        (AdapterKind::NanocodeAntigravity, WorkerAuth::GoogleAiPlanOAuth { .. }) => {
            match provider {
                Some(AgentProviderConfig::GoogleAiPlan { .. }) => {
                    Ok(ModelTransportMode::GoogleAiPlan)
                }
                None => Err(
                    "provider_config_invalid: Google AI Plan credential requires `provider = { kind = \"google_ai_plan\" }`"
                        .to_owned(),
                ),
                Some(other) => Err(format!(
                    "provider_config_invalid: Google AI Plan auth cannot be combined with \
                     provider `{}`",
                    other.kind_label()
                )),
            }
        }
        (AdapterKind::NanocodeAntigravity, WorkerAuth::GoogleApiKey(_)) => match provider {
            None
            | Some(
                AgentProviderConfig::CustomEndpoint { .. }
                | AgentProviderConfig::Vertex { .. }
                | AgentProviderConfig::VertexExpress { .. },
            ) => Ok(ModelTransportMode::GoogleGeminiApiKey),
            Some(AgentProviderConfig::AntigravityGateway { .. }) => {
                Ok(ModelTransportMode::GoogleAntigravity)
            }
            Some(AgentProviderConfig::GoogleAiPlan { .. }) => Err(
                "credential_unavailable: `google_ai_plan` requires subscription login \
                 (`kata-worker login google --ai-plan`)"
                    .to_owned(),
            ),
            Some(other) => Err(format!(
                "provider_config_invalid: provider `{}` is not valid for `nanocode_antigravity`",
                other.kind_label()
            )),
        },
        _ => Err(format!(
            "credential_unavailable: incompatible worker auth for adapter `{}`",
            kind.as_label()
        )),
    }
}

/// Returns `true` if `name` is an auth, identity, gateway-signing, Cloudflare
/// Access, or hop-by-hop header that MUST be stripped unconditionally from
/// every capsule-supplied request (ADR 0003 §5).
#[must_use]
pub fn is_stripped_capsule_request_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    if lower.starts_with("x-kata-")
        || lower.starts_with("cf-access-")
        || lower.starts_with("sec-websocket-")
    {
        return true;
    }
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "x-goog-api-key"
            | "x-goog-user-project"
            | "chatgpt-account-id"
            | "x-openai-fedramp"
            | "dpop"
            | "cookie"
            | "cf-aig-authorization"
            | "cf-aig-byok-alias"
            | "cf-aig-gateway-id"
            | "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
            | "expect"
    )
}

/// Returns `true` if `name` is a hop-by-hop HTTP response header that should
/// not be forwarded verbatim back to `kata-harness`.
fn is_stripped_upstream_response_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Validate a capsule-supplied `path_and_query` strictly fail-closed before
/// resolving any upstream endpoint.
///
/// Refuses non-`/` start, scheme-relative `//`, scheme injection (`://`),
/// authority/userinfo injection (`@`), path traversal (`..`, `.`, `%2e`, `%2f`,
/// `%5c`), backslashes, fragments (`#`), NUL/CR/LF, or ASCII control bytes.
pub fn validate_path_and_query(path_and_query: &str) -> Result<(&str, Option<&str>), String> {
    if !path_and_query.starts_with('/') {
        return Err(format!(
            "relay_path_refused: path_and_query must start with `/`, got `{path_and_query}`"
        ));
    }
    if path_and_query.starts_with("//") {
        return Err("relay_path_refused: scheme-relative `//` path is forbidden".to_owned());
    }
    if path_and_query
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b'#')
    {
        return Err(
            "relay_path_refused: control character, backslash, or fragment in path_and_query"
                .to_owned(),
        );
    }
    if path_and_query.contains("://") {
        return Err("relay_path_refused: scheme injection `://` in path_and_query".to_owned());
    }
    if path_and_query.contains('@') {
        return Err("relay_path_refused: `@` authority injection in path_and_query".to_owned());
    }
    if path_and_query.contains("..") {
        return Err("relay_path_refused: path traversal `..` in path_and_query".to_owned());
    }

    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let lower_path = path.to_ascii_lowercase();
    for forbidden in ["%2e", "%2f", "%5c", "%00", "%40", "%0d", "%0a"] {
        if lower_path.contains(forbidden) {
            return Err(format!(
                "relay_path_refused: percent-encoded escape `{forbidden}` in path"
            ));
        }
    }
    for segment in path.split('/').skip(1) {
        if segment == "." || segment == ".." {
            return Err("relay_path_refused: dot path segment in path".to_owned());
        }
    }
    if let Some(q) = query {
        let lower_q = q.to_ascii_lowercase();
        if lower_q.contains("%00") || lower_q.contains("%0d") || lower_q.contains("%0a") {
            return Err("relay_path_refused: encoded control byte in query".to_owned());
        }
    }
    Ok((path, query))
}

fn custom_anthropic_messages_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/messages") {
        trimmed.to_owned()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/messages")
    } else {
        format!("{trimmed}/v1/messages")
    }
}

fn http_base_from_gateway(base_url: &str) -> Result<String, String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("wss://") {
        Ok(format!("https://{rest}"))
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        Ok(format!("http://{rest}"))
    } else if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        Ok(trimmed.to_owned())
    } else {
        Err(format!(
            "relay_upstream_invalid: unsupported gateway URL scheme in {base_url:?}"
        ))
    }
}

fn ws_base_from_url(base_url: &str) -> Result<String, String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://") {
        Ok(format!("wss://{rest}"))
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        Ok(format!("ws://{rest}"))
    } else if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
        Ok(trimmed.to_owned())
    } else {
        Err(format!(
            "relay_upstream_invalid: unsupported WebSocket base URL scheme in {base_url:?}"
        ))
    }
}

fn vertex_base_url(location: &str) -> String {
    if location == "global" {
        VERTEX_GLOBAL_BASE_URL.to_owned()
    } else {
        format!("https://{location}-aiplatform.googleapis.com")
    }
}

/// Maximum concurrent pending HTTP streams buffered from `kata-harness` at once
/// (prevents an untrusted capsule from allocating `MAX_GATEWAY_DECODED_BODY_BYTES * N`
/// in worker host RAM).
const MAX_CONCURRENT_HTTP_STREAMS: usize = 8;

/// Resolved upstream target for a validated HTTP relay request.
#[derive(Clone, Debug)]
struct ResolvedUpstreamHttp {
    method: reqwest::Method,
    url: String,
    /// Canonical gateway signing path (Some iff `WorkerAuth::Gateway`).
    gateway_canonical_path: Option<&'static str>,
    /// Validated capsule request path for Gateway `GoogleAntigravity | GoogleGemini`
    /// requests so the host relay derives `HEADER_MODEL` and `HEADER_UPSTREAM_ACTION`
    /// after decoding the body (matching `AntigravityWireSender::send`).
    gateway_antigravity_path: Option<String>,
    /// Extra host-owned headers injected from `AgentProviderConfig` (e.g.
    /// OpenRouter `HTTP-Referer`/`X-OpenRouter-Title`, Cloudflare
    /// `cf-aig-gateway-id`/`cf-aig-byok-alias`, Vertex `x-goog-user-project`).
    extra_headers: Vec<(String, String)>,
    /// How direct auth headers should be mapped for provider-specific auth
    /// overrides (e.g. Cloudflare Gateway BYOK, Antigravity Gateway Bearer,
    /// Vertex Bearer).
    direct_auth_override: DirectAuthOverride,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectAuthOverride {
    Standard,
    /// Send the OpenAI API key in `cf-aig-authorization: Bearer <key>` instead
    /// of `Authorization`.
    CloudflareGatewayByok,
    /// Send the Google API key as `Authorization: Bearer <key>` instead of
    /// `x-goog-api-key` (used by `AntigravityGateway` and `Vertex`).
    GoogleBearerToken,
}

/// Strictly validate `protocol`, `method`, and `path_and_query` against the
/// worker's own `(kind, provider, auth, endpoint)` and derive the canonical
/// upstream URL and host headers.
fn resolve_upstream_http(
    kind: AdapterKind,
    provider: Option<&AgentProviderConfig>,
    auth: &WorkerAuth,
    endpoint: &Endpoint,
    protocol: RelayedProtocol,
    method_raw: &str,
    path_and_query: &str,
) -> Result<ResolvedUpstreamHttp, String> {
    let (path, query) = validate_path_and_query(path_and_query)?;
    let method_upper = method_raw.trim().to_ascii_uppercase();

    // 1. Validate protocol against this turn's adapter, provider, and auth.
    let protocol_allowed = match (kind, auth, provider) {
        (AdapterKind::NanocodeOpenai, _, Some(cfg)) if cfg.uses_chat_completions() => {
            protocol == RelayedProtocol::OpenAiChatCompletions
        }
        (AdapterKind::NanocodeOpenai, _, _) => protocol == RelayedProtocol::OpenAiResponses,
        (AdapterKind::NanocodeAnthropic, _, _) => protocol == RelayedProtocol::AnthropicMessages,
        (AdapterKind::NanocodeAntigravity, WorkerAuth::Gateway(gw), _) => match gw.login_mode {
            LoginMode::GoogleOAuth => protocol == RelayedProtocol::GoogleAntigravity,
            LoginMode::ApiKey => matches!(
                protocol,
                RelayedProtocol::GoogleGemini | RelayedProtocol::GoogleAntigravity
            ),
            _ => false,
        },
        (AdapterKind::NanocodeAntigravity, WorkerAuth::GoogleAntigravityOAuth { .. }, None) => {
            protocol == RelayedProtocol::GoogleAntigravity
        }
        (
            AdapterKind::NanocodeAntigravity,
            WorkerAuth::GoogleAiPlanOAuth { .. },
            Some(AgentProviderConfig::GoogleAiPlan { .. }),
        ) => protocol == RelayedProtocol::GoogleAiPlan,
        (
            AdapterKind::NanocodeAntigravity,
            WorkerAuth::GoogleApiKey(_),
            Some(AgentProviderConfig::AntigravityGateway { .. }),
        ) => matches!(
            protocol,
            RelayedProtocol::GoogleAntigravity | RelayedProtocol::GoogleGemini
        ),
        (
            AdapterKind::NanocodeAntigravity,
            WorkerAuth::GoogleApiKey(_),
            None
            | Some(
                AgentProviderConfig::CustomEndpoint { .. }
                | AgentProviderConfig::Vertex { .. }
                | AgentProviderConfig::VertexExpress { .. },
            ),
        ) => protocol == RelayedProtocol::GoogleGemini,
        _ => false,
    };
    if !protocol_allowed {
        return Err(format!(
            "relay_protocol_mismatch: protocol `{protocol:?}` is not permitted for adapter `{}`",
            kind.as_label()
        ));
    }

    // 2. Validate HTTP method per protocol & mode.
    let method = if matches!(auth, WorkerAuth::Gateway(_)) {
        if method_upper != "POST" {
            return Err(format!(
                "relay_method_refused: Model Gateway relay permits only POST, got `{method_raw}`"
            ));
        }
        reqwest::Method::POST
    } else {
        match (protocol, method_upper.as_str()) {
            (
                RelayedProtocol::OpenAiResponses
                | RelayedProtocol::OpenAiChatCompletions
                | RelayedProtocol::AnthropicMessages
                | RelayedProtocol::GoogleAntigravity
                | RelayedProtocol::GoogleGemini
                | RelayedProtocol::GoogleAiPlan,
                "POST",
            ) => reqwest::Method::POST,
            (RelayedProtocol::GoogleGemini | RelayedProtocol::GoogleAiPlan, "GET") => {
                reqwest::Method::GET
            }
            (RelayedProtocol::GoogleGemini, "DELETE") => reqwest::Method::DELETE,
            _ => {
                return Err(format!(
                    "relay_method_refused: HTTP method `{method_raw}` is not permitted for \
                     protocol `{protocol:?}`"
                ));
            }
        }
    };

    // 3. Gateway mode: canonical `/v1/{responses,messages,chat/completions,antigravity}`.
    if let WorkerAuth::Gateway(gw) = auth {
        let base = http_base_from_gateway(&gw.base_url)?;
        let canonical = match protocol {
            RelayedProtocol::OpenAiResponses => ModelProtocol::OpenAiResponses.canonical_path(),
            RelayedProtocol::OpenAiChatCompletions => {
                ModelProtocol::OpenAiChatCompletions.canonical_path()
            }
            RelayedProtocol::AnthropicMessages => ModelProtocol::AnthropicMessages.canonical_path(),
            RelayedProtocol::GoogleAntigravity | RelayedProtocol::GoogleGemini => {
                ModelProtocol::GoogleAntigravity.canonical_path()
            }
            RelayedProtocol::GoogleAiPlan => {
                return Err(
                    "relay_protocol_mismatch: Google AI Plan is not served via Model Gateway"
                        .to_owned(),
                );
            }
        };
        let gateway_antigravity_path = matches!(
            protocol,
            RelayedProtocol::GoogleAntigravity | RelayedProtocol::GoogleGemini
        )
        .then(|| path.to_owned());
        return Ok(ResolvedUpstreamHttp {
            method,
            url: format!("{base}{canonical}"),
            gateway_canonical_path: Some(canonical),
            gateway_antigravity_path,
            extra_headers: Vec::new(),
            direct_auth_override: DirectAuthOverride::Standard,
        });
    }

    let test_url = endpoint.test_http_url();

    // 4. Direct / OAuth / provider-configured canonical upstream resolution.
    match kind {
        AdapterKind::NanocodeOpenai => {
            let (base, suffix, extra_headers, direct_auth_override) = match provider {
                Some(AgentProviderConfig::Openrouter {
                    api,
                    base_url,
                    app_title,
                    app_url,
                }) => {
                    let base = base_url
                        .as_deref()
                        .or(test_url)
                        .unwrap_or(OPENROUTER_API_BASE_URL)
                        .trim_end_matches('/')
                        .to_owned();
                    let suffix = if *api == Some(OpenAiGatewayApi::Chat) {
                        "/chat/completions"
                    } else {
                        "/responses"
                    };
                    let mut extra = Vec::new();
                    if let Some(title) = app_title.as_deref().filter(|s| !s.trim().is_empty()) {
                        extra.push(("x-openrouter-title".to_owned(), title.trim().to_owned()));
                    }
                    if let Some(referer) = app_url.as_deref().filter(|s| !s.trim().is_empty()) {
                        extra.push(("http-referer".to_owned(), referer.trim().to_owned()));
                    }
                    (base, suffix, extra, DirectAuthOverride::Standard)
                }
                Some(AgentProviderConfig::Vercel { base_url }) => {
                    let base = base_url
                        .as_deref()
                        .or(test_url)
                        .unwrap_or(VERCEL_API_BASE_URL)
                        .trim_end_matches('/')
                        .to_owned();
                    (base, "/responses", Vec::new(), DirectAuthOverride::Standard)
                }
                Some(AgentProviderConfig::Cloudflare {
                    account_id,
                    gateway_id,
                    api,
                    base_url,
                }) => {
                    let is_chat = *api == Some(OpenAiGatewayApi::Chat);
                    let base = base_url.as_deref().or(test_url).map_or_else(
                        || format!("{CLOUDFLARE_API_BASE_URL}/{account_id}/ai/v1"),
                        |u| u.trim_end_matches('/').to_owned(),
                    );
                    let suffix = if is_chat {
                        "/chat/completions"
                    } else {
                        "/responses"
                    };
                    let mut extra = Vec::new();
                    if !is_chat
                        && let Some(gid) = gateway_id.as_deref().filter(|s| !s.trim().is_empty())
                    {
                        extra.push(("cf-aig-gateway-id".to_owned(), gid.trim().to_owned()));
                    }
                    (base, suffix, extra, DirectAuthOverride::Standard)
                }
                Some(AgentProviderConfig::CloudflareGateway {
                    account_id,
                    gateway_id,
                    byok_alias,
                    base_url,
                }) => {
                    let base = base_url.as_deref().or(test_url).map_or_else(
                        || {
                            format!(
                                "{CLOUDFLARE_GATEWAY_BASE_URL}/{account_id}/{gateway_id}/openai"
                            )
                        },
                        |u| u.trim_end_matches('/').to_owned(),
                    );
                    let mut extra = Vec::new();
                    let auth_override = if let Some(alias) =
                        byok_alias.as_deref().filter(|s| !s.trim().is_empty())
                    {
                        extra.push(("cf-aig-byok-alias".to_owned(), alias.trim().to_owned()));
                        DirectAuthOverride::CloudflareGatewayByok
                    } else {
                        DirectAuthOverride::Standard
                    };
                    (base, "/responses", extra, auth_override)
                }
                Some(AgentProviderConfig::OpencodeGo { api, base_url }) => {
                    let base = base_url
                        .as_deref()
                        .or(test_url)
                        .unwrap_or(OPENCODE_GO_API_BASE_URL)
                        .trim_end_matches('/')
                        .to_owned();
                    let suffix = if *api == Some(OpenAiGatewayApi::Chat) {
                        "/chat/completions"
                    } else {
                        "/responses"
                    };
                    (base, suffix, Vec::new(), DirectAuthOverride::Standard)
                }
                Some(AgentProviderConfig::CustomEndpoint { base_url }) => (
                    base_url.trim_end_matches('/').to_owned(),
                    "/responses",
                    Vec::new(),
                    DirectAuthOverride::Standard,
                ),
                None => {
                    let default_base = match auth {
                        WorkerAuth::ChatGptOAuth { .. } => CHATGPT_API_BASE_URL,
                        _ => OPENAI_API_BASE_URL,
                    };
                    let base = test_url
                        .unwrap_or(default_base)
                        .trim_end_matches('/')
                        .to_owned();
                    (base, "/responses", Vec::new(), DirectAuthOverride::Standard)
                }
                Some(other) => {
                    return Err(format!(
                        "provider_config_invalid: provider `{}` is not valid for `nanocode_openai`",
                        other.kind_label()
                    ));
                }
            };

            let path_ok = if suffix == "/chat/completions" {
                path == "/chat/completions" || path == "/v1/chat/completions"
            } else {
                path == "/responses" || path == "/v1/responses"
            };
            if !path_ok {
                return Err(format!(
                    "relay_path_refused: OpenAI path `{path}` is not permitted for `{suffix}`"
                ));
            }
            let url = match query {
                Some(q) => format!("{base}{suffix}?{q}"),
                None => format!("{base}{suffix}"),
            };
            Ok(ResolvedUpstreamHttp {
                method,
                url,
                gateway_canonical_path: None,
                gateway_antigravity_path: None,
                extra_headers,
                direct_auth_override,
            })
        }
        AdapterKind::NanocodeAnthropic => {
            if path != "/messages" && path != "/v1/messages" {
                return Err(format!(
                    "relay_path_refused: Anthropic path `{path}` is not permitted; only \
                     `/messages` or `/v1/messages` is allowed"
                ));
            }
            let base_url = match (provider, auth) {
                (Some(AgentProviderConfig::CustomEndpoint { base_url }), _) => {
                    custom_anthropic_messages_url(base_url)
                }
                (None, WorkerAuth::ClaudeOAuth { .. }) => match test_url {
                    Some(u) if u.contains('?') => u.to_owned(),
                    Some(u) => format!("{u}?beta=true"),
                    None => ANTHROPIC_SUBSCRIPTION_MESSAGES_URL.to_owned(),
                },
                (None, _) => test_url.unwrap_or(ANTHROPIC_MESSAGES_URL).to_owned(),
                (Some(other), _) => {
                    return Err(format!(
                        "provider_config_invalid: provider `{}` is not valid for \
                         `nanocode_anthropic`",
                        other.kind_label()
                    ));
                }
            };
            let url = match query {
                Some(q) if !base_url.contains('?') => format!("{base_url}?{q}"),
                _ => base_url,
            };
            Ok(ResolvedUpstreamHttp {
                method,
                url,
                gateway_canonical_path: None,
                gateway_antigravity_path: None,
                extra_headers: Vec::new(),
                direct_auth_override: DirectAuthOverride::Standard,
            })
        }
        AdapterKind::NanocodeAntigravity => {
            resolve_antigravity_direct_http(provider, auth, test_url, method, path, query)
        }
    }
}

fn resolve_antigravity_direct_http(
    provider: Option<&AgentProviderConfig>,
    auth: &WorkerAuth,
    test_url: Option<&str>,
    method: reqwest::Method,
    path: &str,
    query: Option<&str>,
) -> Result<ResolvedUpstreamHttp, String> {
    let suffix_with_query = |p: &str| match query {
        Some(q) => format!("{p}?{q}"),
        None => p.to_owned(),
    };

    match (auth, provider) {
        (WorkerAuth::GoogleAntigravityOAuth { .. }, None) => {
            if !path.starts_with("/v1internal:") {
                return Err(format!(
                    "relay_path_refused: Antigravity subscription path `{path}` must start with \
                     `/v1internal:`"
                ));
            }
            let base = test_url
                .unwrap_or(ANTIGRAVITY_SUBSCRIPTION_BASE_URL)
                .trim_end_matches('/');
            Ok(ResolvedUpstreamHttp {
                method,
                url: format!("{base}{}", suffix_with_query(path)),
                gateway_canonical_path: None,
                gateway_antigravity_path: None,
                extra_headers: Vec::new(),
                direct_auth_override: DirectAuthOverride::Standard,
            })
        }
        (
            WorkerAuth::GoogleAiPlanOAuth { .. },
            Some(AgentProviderConfig::GoogleAiPlan { base_url }),
        ) => {
            if !path.starts_with("/v1beta/interactions") {
                return Err(format!(
                    "relay_path_refused: Google AI Plan path `{path}` must start with \
                     `/v1beta/interactions`"
                ));
            }
            let base = base_url
                .as_deref()
                .or(test_url)
                .unwrap_or(GEMINI_DEFAULT_BASE_URL)
                .trim_end_matches('/');
            Ok(ResolvedUpstreamHttp {
                method,
                url: format!("{base}{}", suffix_with_query(path)),
                gateway_canonical_path: None,
                gateway_antigravity_path: None,
                extra_headers: Vec::new(),
                direct_auth_override: DirectAuthOverride::Standard,
            })
        }
        (
            WorkerAuth::GoogleApiKey(_),
            Some(AgentProviderConfig::AntigravityGateway { base_url }),
        ) => {
            if !path.starts_with("/v1beta/models/") && !path.starts_with("/v1beta/cachedContents") {
                return Err(format!(
                    "relay_path_refused: Antigravity gateway path `{path}` is not permitted"
                ));
            }
            let base = base_url.trim_end_matches('/');
            Ok(ResolvedUpstreamHttp {
                method,
                url: format!("{base}{}", suffix_with_query(path)),
                gateway_canonical_path: None,
                gateway_antigravity_path: None,
                extra_headers: Vec::new(),
                direct_auth_override: DirectAuthOverride::GoogleBearerToken,
            })
        }
        (
            WorkerAuth::GoogleApiKey(_),
            Some(AgentProviderConfig::Vertex {
                project,
                location,
                base_url,
            }),
        ) => {
            let loc = location.as_deref().unwrap_or("global");
            let base = base_url.as_deref().or(test_url).map_or_else(
                || vertex_base_url(loc),
                |u| u.trim_end_matches('/').to_owned(),
            );
            // Rewrite any placeholder `/v1/projects/<x>/locations/<y>/...` or
            // `/v1/publishers/google/models/...` to the host's authoritative
            // project & location so the capsule can never address another GCP
            // project.
            let tail = if let Some(rest) = path.strip_prefix("/v1/publishers/google/models/") {
                format!("publishers/google/models/{rest}")
            } else if let Some(rest) = path.strip_prefix("/v1/projects/") {
                let parts: Vec<&str> = rest.splitn(4, '/').collect();
                if parts.len() == 4 && parts[1] == "locations" {
                    let remainder = parts[3];
                    if remainder.starts_with("publishers/google/models/")
                        || remainder.starts_with("cachedContents")
                    {
                        remainder.to_owned()
                    } else {
                        return Err(format!(
                            "relay_path_refused: Vertex path `{path}` is outside allowed model/\
                             cache endpoints"
                        ));
                    }
                } else {
                    return Err(format!(
                        "relay_path_refused: malformed Vertex path `{path}`"
                    ));
                }
            } else if let Some(rest) = path.strip_prefix("/v1/cachedContents") {
                format!("cachedContents{rest}")
            } else {
                return Err(format!(
                    "relay_path_refused: Vertex path `{path}` is not permitted"
                ));
            };
            let canonical_path = format!("/v1/projects/{project}/locations/{loc}/{tail}");
            Ok(ResolvedUpstreamHttp {
                method,
                url: format!("{base}{}", suffix_with_query(&canonical_path)),
                gateway_canonical_path: None,
                gateway_antigravity_path: None,
                extra_headers: vec![("x-goog-user-project".to_owned(), project.clone())],
                direct_auth_override: DirectAuthOverride::GoogleBearerToken,
            })
        }
        (WorkerAuth::GoogleApiKey(_), Some(AgentProviderConfig::VertexExpress { base_url })) => {
            if !path.starts_with("/v1/publishers/google/models/") {
                return Err(format!(
                    "relay_path_refused: Vertex Express path `{path}` must start with \
                     `/v1/publishers/google/models/`"
                ));
            }
            let base = base_url
                .as_deref()
                .or(test_url)
                .unwrap_or(VERTEX_GLOBAL_BASE_URL)
                .trim_end_matches('/');
            Ok(ResolvedUpstreamHttp {
                method,
                url: format!("{base}{}", suffix_with_query(path)),
                gateway_canonical_path: None,
                gateway_antigravity_path: None,
                extra_headers: Vec::new(),
                direct_auth_override: DirectAuthOverride::Standard,
            })
        }
        (WorkerAuth::GoogleApiKey(_), None | Some(AgentProviderConfig::CustomEndpoint { .. })) => {
            if !path.starts_with("/v1beta/models/") && !path.starts_with("/v1beta/cachedContents") {
                return Err(format!(
                    "relay_path_refused: Gemini path `{path}` must start with `/v1beta/models/` \
                     or `/v1beta/cachedContents`"
                ));
            }
            let custom = match provider {
                Some(AgentProviderConfig::CustomEndpoint { base_url }) => Some(base_url.as_str()),
                _ => None,
            };
            let base = custom
                .or(test_url)
                .unwrap_or(GEMINI_DEFAULT_BASE_URL)
                .trim_end_matches('/');
            Ok(ResolvedUpstreamHttp {
                method,
                url: format!("{base}{}", suffix_with_query(path)),
                gateway_canonical_path: None,
                gateway_antigravity_path: None,
                extra_headers: Vec::new(),
                direct_auth_override: DirectAuthOverride::Standard,
            })
        }
        _ => Err("relay_protocol_mismatch: incompatible Antigravity auth/provider".to_owned()),
    }
}

/// Extract `(model, upstream_action)` for Model Gateway `GoogleAntigravity` /
/// `GoogleGemini` routing from the validated capsule path (`/v1beta/models/{model}:{action}`
/// or `/v1internal:{action}`) and decoded JSON body, matching
/// `crates/agent-nanocode/src/adapter/wire.rs::parse_antigravity_gateway_target`.
fn parse_antigravity_gateway_target(path: &str, body: &[u8]) -> (Option<String>, String) {
    let without_query = path.split('?').next().unwrap_or(path);
    if let Some((_, rest)) = without_query.rsplit_once("/models/")
        && let Some((model, action)) = rest.split_once(':')
        && !model.is_empty()
        && !action.is_empty()
    {
        return (Some(model.to_owned()), action.to_owned());
    }
    let body_model = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("model")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        });
    if let Some((_, action)) = without_query.rsplit_once("/v1internal:")
        && !action.is_empty()
    {
        return (body_model, action.to_owned());
    }
    (body_model, "streamGenerateContent".to_owned())
}

/// Inject the host login's managed Antigravity `project` into a direct
/// `GoogleAntigravityOAuth` JSON envelope when the credential-free capsule left
/// `"project"` absent or empty.
fn inject_antigravity_project_if_missing(raw_body: &[u8], project: &str) -> Vec<u8> {
    let Ok(mut parsed) = serde_json::from_slice::<serde_json::Value>(raw_body) else {
        return raw_body.to_vec();
    };
    let Some(obj) = parsed.as_object_mut() else {
        return raw_body.to_vec();
    };
    let needs_proj = obj
        .get("project")
        .and_then(serde_json::Value::as_str)
        .is_none_or(|p| p.trim().is_empty());
    if !needs_proj {
        return raw_body.to_vec();
    }
    obj.insert(
        "project".to_owned(),
        serde_json::Value::String(project.to_owned()),
    );
    serde_json::to_vec(&parsed).unwrap_or_else(|_| raw_body.to_vec())
}

/// Resolve the canonical Responses WebSocket upstream URL strictly from host
/// assignment (never from capsule data).
fn resolve_upstream_ws_url(
    kind: AdapterKind,
    provider: Option<&AgentProviderConfig>,
    auth: &WorkerAuth,
    endpoint: &Endpoint,
) -> Result<String, String> {
    if kind != AdapterKind::NanocodeOpenai {
        return Err(format!(
            "relay_ws_refused: WebSocket relay is only permitted for `nanocode_openai`, not `{}`",
            kind.as_label()
        ));
    }
    if provider.is_some_and(AgentProviderConfig::uses_chat_completions) {
        return Err(
            "relay_ws_refused: WebSocket relay is not permitted for Chat Completions providers"
                .to_owned(),
        );
    }
    match auth {
        WorkerAuth::Gateway(gw) => {
            let ws_base = ws_base_from_url(&gw.base_url)?;
            Ok(format!(
                "{ws_base}{}",
                ModelProtocol::OpenAiResponses.canonical_path()
            ))
        }
        WorkerAuth::ChatGptOAuth { .. } => {
            if provider.is_some() {
                return Err(
                    "relay_ws_refused: custom provider configs use HTTPS, not WebSocket".to_owned(),
                );
            }
            Ok(endpoint.test_ws_url().unwrap_or(CHATGPT_WS_URL).to_owned())
        }
        WorkerAuth::OpenAiApiKey(_) => {
            if provider.is_some() {
                return Err(
                    "relay_ws_refused: custom provider configs use HTTPS, not WebSocket".to_owned(),
                );
            }
            Ok(endpoint.test_ws_url().unwrap_or(OPENAI_WS_URL).to_owned())
        }
        _ => Err("relay_ws_refused: incompatible worker auth for OpenAI WebSocket".to_owned()),
    }
}

/// Decode a Model Gateway request body into plain UTF-8 JSON bytes while
/// strictly enforcing `max_bytes` so a compressed zip bomb cannot cause
/// unbounded host memory allocation.
pub fn decode_gateway_request_body_capped(
    raw: &[u8],
    content_encoding: Option<&str>,
    max_bytes: usize,
) -> Result<(bool, Vec<u8>), String> {
    let coding = content_encoding.map_or("", str::trim);
    if coding.is_empty() || coding.eq_ignore_ascii_case("identity") {
        if raw.len() > max_bytes {
            return Err(format!(
                "kata_gateway_body_unreadable: request body exceeds maximum {max_bytes} bytes"
            ));
        }
        return Ok((false, raw.to_vec()));
    }
    if coding.eq_ignore_ascii_case("gzip") {
        let decoded = inflate_capped(raw, true, 31, max_bytes)
            .map_err(|err| format!("kata_gateway_body_unreadable: invalid gzip body: {err}"))?;
        return Ok((true, decoded));
    }
    if coding.eq_ignore_ascii_case("deflate") {
        // RFC 9110 `deflate` is zlib-wrapped, with raw-deflate fallback for
        // non-compliant senders.
        let decoded = inflate_capped(raw, true, 15, max_bytes)
            .or_else(|_| inflate_capped(raw, false, 15, max_bytes))
            .map_err(|err| format!("kata_gateway_body_unreadable: invalid deflate body: {err}"))?;
        return Ok((true, decoded));
    }
    Err(format!(
        "kata_gateway_body_unreadable: unsupported request content-encoding `{coding}`"
    ))
}

fn inflate_capped(
    input: &[u8],
    zlib_header: bool,
    window_bits: u8,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut inflate = zlib_rs::Inflate::new(zlib_header, window_bits);
    let mut out = Vec::new();
    let mut scratch = [0_u8; 16 * 1024];
    let mut in_offset = 0_usize;
    loop {
        let before_in = inflate.total_in();
        let before_out = inflate.total_out();
        let status = inflate
            .decompress(
                &input[in_offset..],
                &mut scratch,
                zlib_rs::InflateFlush::NoFlush,
            )
            .map_err(|err| format!("inflate error: {}", err.as_str()))?;
        let consumed = usize::try_from(inflate.total_in().saturating_sub(before_in)).unwrap_or(0);
        let produced = usize::try_from(inflate.total_out().saturating_sub(before_out)).unwrap_or(0);
        in_offset = in_offset.saturating_add(consumed);
        if produced > 0 {
            if out.len().saturating_add(produced) > max_bytes {
                return Err(format!("decoded body exceeds maximum {max_bytes} bytes"));
            }
            out.extend_from_slice(&scratch[..produced]);
        }
        match status {
            zlib_rs::Status::StreamEnd => return Ok(out),
            zlib_rs::Status::Ok => {
                if consumed == 0 && produced == 0 {
                    return Err("stalled or truncated compressed stream".to_owned());
                }
            }
            zlib_rs::Status::BufError => {
                if in_offset >= input.len() && produced == 0 {
                    return Err("truncated compressed stream".to_owned());
                }
            }
        }
    }
}

/// Filter capsule-supplied headers into a clean `HeaderMap`, dropping every
/// forbidden auth/identity/hop-by-hop header and returning any original
/// `content-encoding` value separately.
fn sanitize_capsule_headers(raw_headers: &[(String, String)]) -> (HeaderMap, Option<String>) {
    let mut out = HeaderMap::new();
    let mut content_encoding = None;
    for (name, value) in raw_headers {
        let trimmed_name = name.trim();
        if is_stripped_capsule_request_header(trimmed_name) {
            continue;
        }
        if value.contains(['\r', '\n', '\0']) {
            continue;
        }
        let lower = trimmed_name.to_ascii_lowercase();
        let Ok(hname) = HeaderName::from_bytes(lower.as_bytes()) else {
            continue;
        };
        let Ok(hval) = HeaderValue::from_str(value) else {
            continue;
        };
        if lower == "content-encoding" {
            content_encoding = Some(value.clone());
        }
        out.append(hname, hval);
    }
    (out, content_encoding)
}

fn filter_upstream_response_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if is_stripped_upstream_response_header(&lower) {
            continue;
        }
        if let Ok(text) = value.to_str() {
            out.push((lower, text.to_owned()));
        }
    }
    out
}

fn record_scrub_values(target: &RwLock<Vec<String>>, values: &[String]) {
    if values.is_empty() {
        return;
    }
    let mut guard = target.write();
    for val in values {
        if !val.is_empty() && !guard.iter().any(|existing| existing == val) {
            guard.push(val.clone());
        }
    }
}

struct PendingHttpRequest {
    resolved: ResolvedUpstreamHttp,
    headers: HeaderMap,
    content_encoding: Option<String>,
    body: Vec<u8>,
}

enum WsCommand {
    SendText(String),
    Close,
}

struct ActiveWsStream {
    tx: mpsc::Sender<WsCommand>,
    handle: tokio::task::JoinHandle<()>,
}

/// Shared relay execution state cloned into spawned HTTP and WebSocket tasks.
#[derive(Clone)]
struct RelayShared {
    kind: AdapterKind,
    provider: Option<AgentProviderConfig>,
    auth: WorkerAuth,
    endpoint: Endpoint,
    client: reqwest::Client,
    outbound: mpsc::Sender<WorkerToHarness>,
    watermark: Arc<Mutex<IssuanceWatermark>>,
    ever_issued: Arc<AtomicBool>,
    extra_secrets: Arc<RwLock<Vec<String>>>,
    cancel_closed: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    proactive_refill_disabled: Arc<AtomicBool>,
}

#[derive(Clone, Copy)]
enum RelayHttpFailure {
    RefusedUnsent,
    SetupFailed {
        unsent: bool,
    },
    Cancelled {
        unsent: bool,
    },
    Transport {
        retryable: bool,
        timeout: bool,
        unsent: bool,
    },
    BodyRead {
        interrupted: bool,
    },
}

impl RelayShared {
    fn is_closed(&self) -> bool {
        self.cancel_closed.load(Ordering::Acquire)
    }

    /// Atomically check that the turn has not been cancelled and mark the host
    /// `IssuanceWatermark` under the watermark lock BEFORE the first upstream
    /// byte leaves the worker. Returns `false` if `close_gate()` already closed
    /// the relay, guaranteeing a cancelled task never poisons the watermark.
    #[must_use]
    fn try_mark_model_issuance(&self) -> bool {
        let mut guard = self.watermark.lock();
        if self.cancel_closed.load(Ordering::Acquire) {
            return false;
        }
        let _marked = kata_agent::adapter::observe_frame(&mut guard, IssuanceFrame::ModelToken);
        self.ever_issued.store(true, Ordering::Release);
        true
    }

    async fn send_frame(&self, frame: WorkerToHarness) {
        let _ = self.outbound.send(frame).await;
    }

    async fn send_http_error(&self, stream_id: u64, detail: String, failure: RelayHttpFailure) {
        let (retryable, timeout, unsent, interrupted) = match failure {
            RelayHttpFailure::RefusedUnsent => (false, false, true, false),
            RelayHttpFailure::SetupFailed { unsent } => (false, false, unsent, false),
            RelayHttpFailure::Cancelled { unsent } => (false, false, unsent, true),
            RelayHttpFailure::Transport {
                retryable,
                timeout,
                unsent,
            } => (retryable, timeout, unsent, false),
            RelayHttpFailure::BodyRead { interrupted } => (false, false, false, interrupted),
        };
        self.send_frame(WorkerToHarness::HttpError {
            stream_id,
            detail,
            retryable,
            timeout,
            unsent,
            interrupted,
        })
        .await;
    }
}

/// Pure-Rust host-side Model Relay serving one in-capsule `kata-harness` turn.
pub struct HarnessModelRelay {
    shared: RelayShared,
    pending_http: HashMap<u64, PendingHttpRequest>,
    rejected_http: HashSet<u64>,
    active_http: HashMap<u64, tokio::task::JoinHandle<()>>,
    active_ws: HashMap<u64, ActiveWsStream>,
}

impl HarnessModelRelay {
    /// Create a host relay bound to one turn's assignment and credential.
    pub(crate) fn new(
        kind: AdapterKind,
        provider: Option<AgentProviderConfig>,
        auth: WorkerAuth,
        endpoint: Endpoint,
        outbound: mpsc::Sender<WorkerToHarness>,
        watermark: Arc<Mutex<IssuanceWatermark>>,
        extra_secrets: Arc<RwLock<Vec<String>>>,
    ) -> Result<Self, String> {
        ensure_rustls_provider();
        record_scrub_values(&extra_secrets, &auth.scrub_values());
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(RELAY_CONNECT_TIMEOUT)
            .build()
            .map_err(|err| format!("relay_client_build_failed: {err}"))?;
        Ok(Self {
            shared: RelayShared {
                kind,
                provider,
                auth,
                endpoint,
                client,
                outbound,
                watermark,
                ever_issued: Arc::new(AtomicBool::new(false)),
                extra_secrets,
                cancel_closed: Arc::new(AtomicBool::new(false)),
                cancel_notify: Arc::new(Notify::new()),
                proactive_refill_disabled: Arc::new(AtomicBool::new(false)),
            },
            pending_http: HashMap::new(),
            rejected_http: HashSet::new(),
            active_http: HashMap::new(),
            active_ws: HashMap::new(),
        })
    }

    /// True once the host relay has crossed the model-issuance watermark for
    /// this turn (before sending byte 1 of any upstream HTTP/WS request).
    #[must_use]
    pub fn ever_issued_model_request(&self) -> bool {
        self.shared.ever_issued.load(Ordering::Acquire)
    }

    /// Close the host relay gate immediately: no further upstream HTTP or
    /// WebSocket request may leave the host, and every in-flight upstream task
    /// wakes immediately from `wait_cancel` to drop its upstream request/socket
    /// and notify `kata-harness` (`HttpError { interrupted: true }` / `WsClosed`).
    pub fn close_gate(&mut self) {
        // Synchronize under the watermark lock so `try_mark_model_issuance` can
        // never observe `cancel_closed == false` once `close_gate` returns.
        {
            let _guard = self.shared.watermark.lock();
            self.shared.cancel_closed.store(true, Ordering::Release);
        }
        self.shared.cancel_notify.notify_waiters();
        self.pending_http.clear();
    }

    /// Hard-abort any still-running background relay tasks on drop.
    fn abort_all_tasks(&mut self) {
        for (_, handle) in self.active_http.drain() {
            handle.abort();
        }
        for (_, ws) in self.active_ws.drain() {
            ws.handle.abort();
        }
    }

    /// Reap finished HTTP/WS task handles to keep maps bounded over long turns.
    fn prune_finished(&mut self) {
        self.active_http.retain(|_, handle| !handle.is_finished());
        self.active_ws.retain(|_, ws| !ws.handle.is_finished());
    }

    /// Handle one relay-scoped frame from `kata-harness`.
    pub async fn handle_frame(&mut self, frame: HarnessToWorker) {
        self.prune_finished();
        match frame {
            HarnessToWorker::HttpRequestHead {
                stream_id,
                protocol,
                method,
                path_and_query,
                headers,
            } => {
                self.handle_http_head(stream_id, protocol, &method, &path_and_query, &headers)
                    .await;
            }
            HarnessToWorker::HttpRequestChunk {
                stream_id,
                data_b64,
                end,
            } => {
                self.handle_http_chunk(stream_id, data_b64, end).await;
            }
            HarnessToWorker::HttpCancel { stream_id } => {
                self.pending_http.remove(&stream_id);
                self.rejected_http.remove(&stream_id);
                if let Some(handle) = self.active_http.remove(&stream_id) {
                    handle.abort();
                }
            }
            HarnessToWorker::WsConnect { stream_id, headers } => {
                self.handle_ws_connect(stream_id, headers).await;
            }
            HarnessToWorker::WsSendText { stream_id, text } => {
                if self.shared.is_closed() {
                    self.shared
                        .send_frame(WorkerToHarness::WsClosed {
                            stream_id,
                            detail: "cancelled by worker".to_owned(),
                        })
                        .await;
                    return;
                }
                if let Some(ws) = self.active_ws.get(&stream_id) {
                    let _ = ws.tx.send(WsCommand::SendText(text)).await;
                } else {
                    self.shared
                        .send_frame(WorkerToHarness::WsClosed {
                            stream_id,
                            detail: "unknown or closed WebSocket stream".to_owned(),
                        })
                        .await;
                }
            }
            HarnessToWorker::WsClose { stream_id } => {
                if let Some(ws) = self.active_ws.remove(&stream_id) {
                    let _ = ws.tx.try_send(WsCommand::Close);
                }
            }
            HarnessToWorker::Hello(_)
            | HarnessToWorker::Observation { .. }
            | HarnessToWorker::TurnFinished { .. } => {}
        }
    }

    async fn handle_http_head(
        &mut self,
        stream_id: u64,
        protocol: RelayedProtocol,
        method: &str,
        path_and_query: &str,
        raw_headers: &[(String, String)],
    ) {
        if self.shared.is_closed() {
            self.rejected_http.insert(stream_id);
            self.shared
                .send_http_error(
                    stream_id,
                    "relay_cancelled: turn was cancelled before request left the worker".to_owned(),
                    RelayHttpFailure::Cancelled { unsent: true },
                )
                .await;
            return;
        }
        if self.pending_http.contains_key(&stream_id) || self.active_http.contains_key(&stream_id) {
            self.rejected_http.insert(stream_id);
            self.shared
                .send_http_error(
                    stream_id,
                    format!("relay_duplicate_stream: HTTP stream_id {stream_id} is already active"),
                    RelayHttpFailure::RefusedUnsent,
                )
                .await;
            return;
        }
        if self.pending_http.len() >= MAX_CONCURRENT_HTTP_STREAMS {
            self.rejected_http.insert(stream_id);
            self.shared
                .send_http_error(
                    stream_id,
                    format!(
                        "relay_too_many_pending_streams: concurrent pending HTTP streams capped \
                         at {MAX_CONCURRENT_HTTP_STREAMS}"
                    ),
                    RelayHttpFailure::RefusedUnsent,
                )
                .await;
            return;
        }
        let resolved = match resolve_upstream_http(
            self.shared.kind,
            self.shared.provider.as_ref(),
            &self.shared.auth,
            &self.shared.endpoint,
            protocol,
            method,
            path_and_query,
        ) {
            Ok(resolved) => resolved,
            Err(detail) => {
                self.rejected_http.insert(stream_id);
                self.shared
                    .send_http_error(stream_id, detail, RelayHttpFailure::RefusedUnsent)
                    .await;
                return;
            }
        };
        let (headers, content_encoding) = sanitize_capsule_headers(raw_headers);
        self.pending_http.insert(
            stream_id,
            PendingHttpRequest {
                resolved,
                headers,
                content_encoding,
                body: Vec::new(),
            },
        );
    }

    async fn handle_http_chunk(&mut self, stream_id: u64, data: Chunk, end: bool) {
        if self.rejected_http.contains(&stream_id) {
            if end {
                self.rejected_http.remove(&stream_id);
            }
            return;
        }
        let Some(pending) = self.pending_http.get_mut(&stream_id) else {
            self.shared
                .send_http_error(
                    stream_id,
                    format!("relay_unknown_stream: HTTP chunk for unknown stream_id {stream_id}"),
                    RelayHttpFailure::RefusedUnsent,
                )
                .await;
            return;
        };
        let bytes = data.as_bytes();
        if pending.body.len().saturating_add(bytes.len()) > MAX_GATEWAY_DECODED_BODY_BYTES {
            self.pending_http.remove(&stream_id);
            if !end {
                self.rejected_http.insert(stream_id);
            }
            self.shared
                .send_http_error(
                    stream_id,
                    format!(
                        "relay_body_too_large: request body exceeds maximum \
                         {MAX_GATEWAY_DECODED_BODY_BYTES} bytes"
                    ),
                    RelayHttpFailure::RefusedUnsent,
                )
                .await;
            return;
        }
        pending.body.extend_from_slice(bytes);
        if !end {
            return;
        }
        let Some(req) = self.pending_http.remove(&stream_id) else {
            return;
        };
        if self.shared.is_closed() {
            self.shared
                .send_http_error(
                    stream_id,
                    "relay_cancelled: turn was cancelled before request left the worker".to_owned(),
                    RelayHttpFailure::Cancelled { unsent: true },
                )
                .await;
            return;
        }
        let shared = self.shared.clone();
        let handle = tokio::spawn(async move {
            execute_relayed_http(shared, stream_id, req).await;
        });
        self.active_http.insert(stream_id, handle);
    }

    async fn handle_ws_connect(&mut self, stream_id: u64, raw_headers: Vec<(String, String)>) {
        if self.shared.is_closed() {
            self.shared
                .send_frame(WorkerToHarness::WsConnectError {
                    stream_id,
                    kind: WsConnectErrorKind::Interrupted {
                        detail: "relay_cancelled: turn was cancelled before WebSocket connect"
                            .to_owned(),
                    },
                })
                .await;
            return;
        }
        if self.active_ws.contains_key(&stream_id) {
            self.shared
                .send_frame(WorkerToHarness::WsConnectError {
                    stream_id,
                    kind: WsConnectErrorKind::Transport {
                        detail: format!(
                            "relay_duplicate_stream: WebSocket stream_id {stream_id} already active"
                        ),
                        reconnectable: false,
                    },
                })
                .await;
            return;
        }
        let ws_url = match resolve_upstream_ws_url(
            self.shared.kind,
            self.shared.provider.as_ref(),
            &self.shared.auth,
            &self.shared.endpoint,
        ) {
            Ok(url) => url,
            Err(detail) => {
                self.shared
                    .send_frame(WorkerToHarness::WsConnectError {
                        stream_id,
                        kind: WsConnectErrorKind::Transport {
                            detail,
                            reconnectable: false,
                        },
                    })
                    .await;
                return;
            }
        };
        let (headers, _) = sanitize_capsule_headers(&raw_headers);
        let (tx, rx) = mpsc::channel(128);
        let shared = self.shared.clone();
        let handle = tokio::spawn(async move {
            run_relayed_ws(shared, stream_id, ws_url, headers, rx).await;
        });
        self.active_ws
            .insert(stream_id, ActiveWsStream { tx, handle });
    }
}

impl Drop for HarnessModelRelay {
    fn drop(&mut self) {
        self.close_gate();
        self.abort_all_tasks();
    }
}

async fn execute_relayed_http(shared: RelayShared, stream_id: u64, req: PendingHttpRequest) {
    match &shared.auth {
        WorkerAuth::Gateway(gw) => {
            let gw = (**gw).clone();
            execute_gateway_http(shared, stream_id, gw, req).await;
        }
        _ => {
            execute_direct_http(shared, stream_id, req).await;
        }
    }
}

async fn execute_gateway_http(
    shared: RelayShared,
    stream_id: u64,
    gw: GatewayAuthConfig,
    mut req: PendingHttpRequest,
) {
    let Some(canonical_path) = req.resolved.gateway_canonical_path else {
        shared
            .send_http_error(
                stream_id,
                "relay_internal: missing canonical gateway path".to_owned(),
                RelayHttpFailure::RefusedUnsent,
            )
            .await;
        return;
    };

    let (was_encoded, decoded_body) = match decode_gateway_request_body_capped(
        &req.body,
        req.content_encoding.as_deref(),
        MAX_GATEWAY_DECODED_BODY_BYTES,
    ) {
        Ok(decoded) => decoded,
        Err(reason) => {
            shared
                .send_http_error(stream_id, reason, RelayHttpFailure::RefusedUnsent)
                .await;
            return;
        }
    };
    if was_encoded {
        req.headers.remove("content-encoding");
    }
    req.headers.remove("accept-encoding");

    for attempt in 0..=MAX_SLICE_REFILL_ATTEMPTS {
        if shared.is_closed() {
            shared
                .send_http_error(
                    stream_id,
                    "relay_cancelled: turn was cancelled".to_owned(),
                    RelayHttpFailure::Cancelled {
                        unsent: attempt == 0,
                    },
                )
                .await;
            return;
        }

        let mut headers = req.headers.clone();
        for (k, v) in &req.resolved.extra_headers {
            if let (Ok(hname), Ok(hval)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                headers.insert(hname, hval);
            }
        }
        if let Some(agy_path) = req.resolved.gateway_antigravity_path.as_deref() {
            let (model, action) = parse_antigravity_gateway_target(agy_path, &decoded_body);
            if let Some(model) = model
                && let Ok(hval) = HeaderValue::from_str(&model)
            {
                headers.insert(HeaderName::from_static(HEADER_MODEL), hval);
            }
            if let Ok(hval) = HeaderValue::from_str(&action) {
                headers.insert(HeaderName::from_static(HEADER_UPSTREAM_ACTION), hval);
            }
        }
        let now_ms = unix_now_ms();
        let resolved_auth =
            match shared
                .auth
                .resolve_gateway_http_auth(canonical_path, &decoded_body, now_ms)
            {
                Ok(auth) => auth,
                Err(err) => {
                    shared
                        .send_http_error(
                            stream_id,
                            format!("relay_gateway_auth_failed: {err}"),
                            RelayHttpFailure::SetupFailed {
                                unsent: attempt == 0,
                            },
                        )
                        .await;
                    return;
                }
            };
        record_scrub_values(&shared.extra_secrets, resolved_auth.scrub_values());
        if let Err(err) = resolved_auth.apply_headers(&mut headers) {
            shared
                .send_http_error(
                    stream_id,
                    format!("relay_gateway_header_failed: {err}"),
                    RelayHttpFailure::SetupFailed {
                        unsent: attempt == 0,
                    },
                )
                .await;
            return;
        }

        // CRITICAL SECURITY INVARIANT: mark host watermark BEFORE first byte leaves.
        if !shared.try_mark_model_issuance() {
            shared
                .send_http_error(
                    stream_id,
                    "relay_cancelled: turn was cancelled before gateway request left".to_owned(),
                    RelayHttpFailure::Cancelled {
                        unsent: attempt == 0,
                    },
                )
                .await;
            return;
        }

        let send_fut = shared
            .client
            .request(req.resolved.method.clone(), &req.resolved.url)
            .headers(headers)
            .body(decoded_body.clone())
            .send();

        let response = tokio::select! {
            biased;
            () = wait_cancel(&shared) => {
                shared
                    .send_http_error(
                        stream_id,
                        "relay_cancelled: cancelled while awaiting gateway response".to_owned(),
                        RelayHttpFailure::Cancelled { unsent: false },
                    )
                    .await;
                return;
            }
            res = send_fut => match res {
                Ok(resp) => resp,
                Err(err) => {
                    let is_timeout = err.is_timeout();
                    let is_connect = err.is_connect();
                    shared
                        .send_http_error(
                            stream_id,
                            format!("relay_http_transport: {err}"),
                            RelayHttpFailure::Transport {
                                retryable: is_timeout || is_connect,
                                timeout: is_timeout,
                                unsent: is_connect,
                            },
                        )
                        .await;
                    return;
                }
            }
        };

        let status_u16 = response.status().as_u16();
        if (200..=299).contains(&status_u16) {
            let low_water = response
                .headers()
                .get(HEADER_SLICE_LOW_WATER)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if low_water
                && !shared.proactive_refill_disabled.load(Ordering::Acquire)
                && let Some(refiller) = gw.refill_requester.clone()
            {
                let slice_id = gw.slice_id.clone();
                let attempt_id = gw.attempt_id.clone();
                let disabled = Arc::clone(&shared.proactive_refill_disabled);
                tokio::spawn(async move {
                    match refiller.request_refill(&slice_id, &attempt_id).await {
                        GatewayRefillOutcome::Refilled { .. } => {}
                        GatewayRefillOutcome::Exhausted { .. }
                        | GatewayRefillOutcome::Frozen { .. }
                        | GatewayRefillOutcome::Fenced { .. } => {
                            disabled.store(true, Ordering::Release);
                        }
                    }
                });
            }
            stream_reqwest_response(&shared, stream_id, response).await;
            return;
        }

        if status_u16 == 429
            && let Some(refiller) = gw.refill_requester.as_ref()
        {
            let mut resp_headers = filter_upstream_response_headers(response.headers());
            let (body_bytes, truncated) =
                match read_capped_body(&shared, response, MAX_GATEWAY_429_INSPECT_BYTES).await {
                    Ok(pair) => pair,
                    Err(detail) => {
                        shared
                            .send_http_error(
                                stream_id,
                                detail,
                                RelayHttpFailure::BodyRead {
                                    interrupted: shared.is_closed(),
                                },
                            )
                            .await;
                        return;
                    }
                };
            if !truncated
                && let Ok(err_body) = serde_json::from_slice::<GatewayErrorBody>(&body_bytes)
                && err_body.code == GatewayRefusalCode::SliceGrantExhausted
            {
                if attempt < MAX_SLICE_REFILL_ATTEMPTS {
                    let refill_outcome = tokio::select! {
                        biased;
                        () = wait_cancel(&shared) => {
                            shared
                                .send_http_error(
                                    stream_id,
                                    "relay_cancelled: cancelled while refilling slice".to_owned(),
                                    RelayHttpFailure::Cancelled { unsent: false },
                                )
                                .await;
                            return;
                        }
                        outcome = refiller.request_refill(&gw.slice_id, &gw.attempt_id) => outcome,
                    };
                    match refill_outcome {
                        GatewayRefillOutcome::Refilled { .. } => continue,
                        outcome @ (GatewayRefillOutcome::Exhausted { .. }
                        | GatewayRefillOutcome::Frozen { .. }
                        | GatewayRefillOutcome::Fenced { .. }) => {
                            shared
                                .proactive_refill_disabled
                                .store(true, Ordering::Release);
                            let (code, reason) = match outcome {
                                GatewayRefillOutcome::Exhausted { reason } => {
                                    ("bound_exhausted", reason)
                                }
                                GatewayRefillOutcome::Frozen { reason } => ("scope_frozen", reason),
                                GatewayRefillOutcome::Fenced { reason } => ("slice_fenced", reason),
                                GatewayRefillOutcome::Refilled { .. } => unreachable!(),
                            };
                            resp_headers.retain(|(k, _)| {
                                k != "content-length"
                                    && k != "x-should-retry"
                                    && k != "content-type"
                            });
                            resp_headers.push(("x-should-retry".to_owned(), "false".to_owned()));
                            resp_headers
                                .push(("content-type".to_owned(), "application/json".to_owned()));
                            let denied_body = serde_json::json!({
                                "code": code,
                                "message": format!("gateway slice refill denied: {reason}"),
                                "should_retry": false,
                            })
                            .to_string()
                            .into_bytes();
                            send_buffered_response(
                                &shared,
                                stream_id,
                                status_u16,
                                resp_headers,
                                &denied_body,
                            )
                            .await;
                            return;
                        }
                    }
                }
                resp_headers.retain(|(k, _)| k != "x-should-retry");
                resp_headers.push(("x-should-retry".to_owned(), "false".to_owned()));
            }
            if truncated {
                resp_headers.retain(|(k, _)| k != "content-length");
            }
            send_buffered_response(&shared, stream_id, status_u16, resp_headers, &body_bytes).await;
            return;
        }

        stream_reqwest_response(&shared, stream_id, response).await;
        return;
    }
}

async fn execute_direct_http(shared: RelayShared, stream_id: u64, req: PendingHttpRequest) {
    let mut resolved_auth = tokio::select! {
        biased;
        () = wait_cancel(&shared) => {
            shared
                .send_http_error(
                    stream_id,
                    "relay_cancelled: turn was cancelled before credential resolution".to_owned(),
                    RelayHttpFailure::Cancelled { unsent: true },
                )
                .await;
            return;
        }
        res = shared.auth.resolve_http_auth() => match res {
            Ok(auth) => auth,
            Err(err) => {
                shared
                    .send_http_error(
                        stream_id,
                        format!("credential_unavailable: {err}"),
                        RelayHttpFailure::RefusedUnsent,
                    )
                    .await;
                return;
            }
        }
    };
    record_scrub_values(&shared.extra_secrets, resolved_auth.scrub_values());

    let mut dpop_nonce: Option<String> = None;
    let is_oauth = matches!(
        shared.auth,
        WorkerAuth::ChatGptOAuth { .. }
            | WorkerAuth::ClaudeOAuth { .. }
            | WorkerAuth::GoogleAntigravityOAuth { .. }
            | WorkerAuth::GoogleAiPlanOAuth { .. }
    );

    for attempt in 0..=1_u8 {
        if shared.is_closed() {
            shared
                .send_http_error(
                    stream_id,
                    "relay_cancelled: turn was cancelled".to_owned(),
                    RelayHttpFailure::Cancelled {
                        unsent: attempt == 0,
                    },
                )
                .await;
            return;
        }

        let mut headers = req.headers.clone();
        for (k, v) in &req.resolved.extra_headers {
            if let (Ok(hname), Ok(hval)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                headers.insert(hname, hval);
            }
        }

        match req.resolved.direct_auth_override {
            DirectAuthOverride::Standard => {
                if let Err(err) = resolved_auth.apply_headers(&mut headers) {
                    shared
                        .send_http_error(
                            stream_id,
                            format!("relay_auth_header_failed: {err}"),
                            RelayHttpFailure::SetupFailed {
                                unsent: attempt == 0,
                            },
                        )
                        .await;
                    return;
                }
            }
            DirectAuthOverride::CloudflareGatewayByok => {
                let Some(token) = resolved_auth.bearer_token() else {
                    shared
                        .send_http_error(
                            stream_id,
                            "credential_unavailable: Cloudflare Gateway BYOK requires a bearer \
                             token"
                                .to_owned(),
                            RelayHttpFailure::SetupFailed {
                                unsent: attempt == 0,
                            },
                        )
                        .await;
                    return;
                };
                match HeaderValue::from_str(&format!("Bearer {token}")) {
                    Ok(mut val) => {
                        val.set_sensitive(true);
                        headers.insert(HeaderName::from_static("cf-aig-authorization"), val);
                    }
                    Err(err) => {
                        shared
                            .send_http_error(
                                stream_id,
                                format!("relay_auth_header_failed: {err}"),
                                RelayHttpFailure::SetupFailed {
                                    unsent: attempt == 0,
                                },
                            )
                            .await;
                        return;
                    }
                }
            }
            DirectAuthOverride::GoogleBearerToken => {
                let raw_key = match &shared.auth {
                    WorkerAuth::GoogleApiKey(key) => key.as_str(),
                    _ => "",
                };
                match HeaderValue::from_str(&format!("Bearer {raw_key}")) {
                    Ok(mut val) => {
                        val.set_sensitive(true);
                        headers.insert(reqwest::header::AUTHORIZATION, val);
                    }
                    Err(err) => {
                        shared
                            .send_http_error(
                                stream_id,
                                format!("relay_auth_header_failed: {err}"),
                                RelayHttpFailure::SetupFailed {
                                    unsent: attempt == 0,
                                },
                            )
                            .await;
                        return;
                    }
                }
            }
        }

        // Attach ES256 DPoP proof when using Google AI Plan OAuth.
        let htu = req
            .resolved
            .url
            .split_once('?')
            .map_or(req.resolved.url.as_str(), |(base, _)| base);
        match shared.auth.dpop_proof_for_url(
            req.resolved.method.as_str(),
            htu,
            dpop_nonce.as_deref(),
        ) {
            Ok(Some(proof)) => match HeaderValue::from_str(&proof) {
                Ok(mut val) => {
                    val.set_sensitive(true);
                    headers.insert(HeaderName::from_static("dpop"), val);
                }
                Err(err) => {
                    shared
                        .send_http_error(
                            stream_id,
                            format!("relay_dpop_header_failed: {err}"),
                            RelayHttpFailure::SetupFailed {
                                unsent: attempt == 0,
                            },
                        )
                        .await;
                    return;
                }
            },
            Ok(None) => {}
            Err(err) => {
                shared
                    .send_http_error(
                        stream_id,
                        format!("relay_dpop_sign_failed: {err}"),
                        RelayHttpFailure::SetupFailed {
                            unsent: attempt == 0,
                        },
                    )
                    .await;
                return;
            }
        }

        // CRITICAL SECURITY INVARIANT: mark host watermark BEFORE first byte leaves.
        if !shared.try_mark_model_issuance() {
            shared
                .send_http_error(
                    stream_id,
                    "relay_cancelled: turn was cancelled before upstream request left".to_owned(),
                    RelayHttpFailure::Cancelled {
                        unsent: attempt == 0,
                    },
                )
                .await;
            return;
        }

        let outbound_body = if matches!(shared.auth, WorkerAuth::GoogleAntigravityOAuth { .. })
            && let Some(project) = resolved_auth.project_id().filter(|p| !p.trim().is_empty())
        {
            inject_antigravity_project_if_missing(&req.body, project)
        } else {
            req.body.clone()
        };

        let send_fut = shared
            .client
            .request(req.resolved.method.clone(), &req.resolved.url)
            .headers(headers)
            .body(outbound_body)
            .send();

        let response = tokio::select! {
            biased;
            () = wait_cancel(&shared) => {
                shared
                    .send_http_error(
                        stream_id,
                        "relay_cancelled: cancelled while awaiting upstream response".to_owned(),
                        RelayHttpFailure::Cancelled { unsent: false },
                    )
                    .await;
                return;
            }
            res = send_fut => match res {
                Ok(resp) => resp,
                Err(err) => {
                    let is_timeout = err.is_timeout();
                    let is_connect = err.is_connect();
                    shared
                        .send_http_error(
                            stream_id,
                            format!("relay_http_transport: {err}"),
                            RelayHttpFailure::Transport {
                                retryable: is_timeout || is_connect,
                                timeout: is_timeout,
                                unsent: is_connect,
                            },
                        )
                        .await;
                    return;
                }
            }
        };

        // Reactive HTTP 401 refresh for host-managed OAuth logins (once per request).
        if response.status().as_u16() == 401 && attempt == 0 && is_oauth {
            let server_nonce = response
                .headers()
                .get("dpop-nonce")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            if matches!(shared.auth, WorkerAuth::GoogleAiPlanOAuth { .. })
                && server_nonce.is_some()
                && dpop_nonce != server_nonce
            {
                dpop_nonce = server_nonce;
                continue;
            }
            if let Some(rejected) = resolved_auth.bearer_token() {
                let refreshed_res = tokio::select! {
                    biased;
                    () = wait_cancel(&shared) => {
                        shared
                            .send_http_error(
                                stream_id,
                                "relay_cancelled: cancelled while refreshing OAuth credential"
                                    .to_owned(),
                                RelayHttpFailure::Cancelled { unsent: false },
                            )
                            .await;
                        return;
                    }
                    res = shared.auth.refresh_http_auth_after_unauthorized(rejected) => res,
                };
                if let Ok(refreshed) = refreshed_res {
                    record_scrub_values(&shared.extra_secrets, refreshed.scrub_values());
                    resolved_auth = refreshed;
                    if let Some(nonce) = server_nonce {
                        dpop_nonce = Some(nonce);
                    }
                    continue;
                }
            }
        }

        stream_reqwest_response(&shared, stream_id, response).await;
        return;
    }
}

async fn read_capped_body(
    shared: &RelayShared,
    response: reqwest::Response,
    cap: usize,
) -> Result<(Vec<u8>, bool), String> {
    let mut stream = response.bytes_stream();
    let mut buf = Vec::new();
    let mut truncated = false;
    loop {
        tokio::select! {
            biased;
            () = wait_cancel(shared) => {
                return Err("relay_cancelled: cancelled while reading upstream body".to_owned());
            }
            item = stream.next() => match item {
                Some(Ok(bytes)) => {
                    if buf.len().saturating_add(bytes.len()) > cap {
                        let remaining = cap.saturating_sub(buf.len());
                        buf.extend_from_slice(&bytes[..remaining]);
                        truncated = true;
                        break;
                    }
                    buf.extend_from_slice(&bytes);
                }
                Some(Err(err)) => {
                    return Err(format!("relay_http_body_read: {err}"));
                }
                None => break,
            }
        }
    }
    Ok((buf, truncated))
}

async fn send_buffered_response(
    shared: &RelayShared,
    stream_id: u64,
    status: u16,
    headers: Vec<(String, String)>,
    body: &[u8],
) {
    shared
        .send_frame(WorkerToHarness::HttpResponseHead {
            stream_id,
            status,
            headers,
        })
        .await;
    if body.is_empty() {
        shared
            .send_frame(WorkerToHarness::HttpResponseChunk {
                stream_id,
                data_b64: Chunk::new(Vec::new()).expect("empty chunk fits MAX_CHUNK_BYTES"),
                end: true,
            })
            .await;
        return;
    }
    let total = body.len();
    let mut offset = 0;
    while offset < total {
        let end_idx = (offset + MAX_CHUNK_BYTES).min(total);
        let is_last = end_idx == total;
        let chunk = Chunk::new(body[offset..end_idx].to_vec())
            .expect("chunk slice is bounded by MAX_CHUNK_BYTES");
        shared
            .send_frame(WorkerToHarness::HttpResponseChunk {
                stream_id,
                data_b64: chunk,
                end: is_last,
            })
            .await;
        offset = end_idx;
    }
}

async fn stream_reqwest_response(
    shared: &RelayShared,
    stream_id: u64,
    response: reqwest::Response,
) {
    let status = response.status().as_u16();
    let headers = filter_upstream_response_headers(response.headers());
    shared
        .send_frame(WorkerToHarness::HttpResponseHead {
            stream_id,
            status,
            headers,
        })
        .await;

    let mut body = response.bytes_stream();
    loop {
        tokio::select! {
            biased;
            () = wait_cancel(shared) => {
                shared
                    .send_http_error(
                        stream_id,
                        "relay_cancelled: cancelled while streaming response body".to_owned(),
                        RelayHttpFailure::Cancelled { unsent: false },
                    )
                    .await;
                return;
            }
            next = body.next() => match next {
                Some(Ok(bytes)) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    for slice in bytes.chunks(MAX_CHUNK_BYTES) {
                        let chunk = Chunk::new(slice.to_vec())
                            .expect("chunk slice is bounded by MAX_CHUNK_BYTES");
                        shared
                            .send_frame(WorkerToHarness::HttpResponseChunk {
                                stream_id,
                                data_b64: chunk,
                                end: false,
                            })
                            .await;
                    }
                }
                Some(Err(err)) => {
                    shared
                        .send_http_error(
                            stream_id,
                            format!("relay_http_stream: {err}"),
                            RelayHttpFailure::Transport {
                                retryable: err.is_timeout(),
                                timeout: err.is_timeout(),
                                unsent: false,
                            },
                        )
                        .await;
                    return;
                }
                None => {
                    shared
                        .send_frame(WorkerToHarness::HttpResponseChunk {
                            stream_id,
                            data_b64: Chunk::new(Vec::new())
                                .expect("empty chunk fits MAX_CHUNK_BYTES"),
                            end: true,
                        })
                        .await;
                    return;
                }
            }
        }
    }
}

/// Upstream TCP or TLS stream carrying an outbound WebSocket connection.
enum UpstreamWsStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamWsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamWsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

enum WsDialFailure {
    Rejected {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    },
    Transport(String),
}

async fn dial_ws_upstream(
    ws_url: &str,
    sanitized_headers: &HeaderMap,
    injected_auth: &[(String, String)],
) -> Result<
    (
        WebSocketStream<UpstreamWsStream>,
        u16,
        Vec<(String, String)>,
    ),
    WsDialFailure,
> {
    let parsed = reqwest::Url::parse(ws_url)
        .map_err(|err| WsDialFailure::Transport(format!("invalid upstream WS URL: {err}")))?;
    let is_tls = match parsed.scheme() {
        "wss" => true,
        "ws" => false,
        other => {
            return Err(WsDialFailure::Transport(format!(
                "unsupported upstream WS scheme `{other}`"
            )));
        }
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| WsDialFailure::Transport("upstream WS URL missing host".to_owned()))?
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| WsDialFailure::Transport("upstream WS URL missing port".to_owned()))?;
    let addr = format!("{host}:{port}");
    let tcp = tokio::time::timeout(RELAY_CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| WsDialFailure::Transport(format!("connect upstream WS {addr}: timed out")))?
        .map_err(|err| WsDialFailure::Transport(format!("connect upstream WS {addr}: {err}")))?;

    let stream = if is_tls {
        ensure_rustls_provider();
        let tls_cfg = rustls::ClientConfig::builder()
            .with_platform_verifier()
            .map_err(|err| WsDialFailure::Transport(format!("init TLS verifier: {err}")))?
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&host)
            .to_owned();
        let server_name = ServerName::try_from(sni_host)
            .map_err(|err| WsDialFailure::Transport(format!("invalid TLS SNI host: {err}")))?;
        let tls = tokio::time::timeout(RELAY_CONNECT_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| WsDialFailure::Transport(format!("TLS handshake {addr}: timed out")))?
            .map_err(|err| WsDialFailure::Transport(format!("TLS handshake {addr}: {err}")))?;
        UpstreamWsStream::Tls(Box::new(tls))
    } else {
        UpstreamWsStream::Plain(tcp)
    };

    let mut req = ws_url
        .into_client_request()
        .map_err(|err| WsDialFailure::Transport(format!("build upstream WS request: {err}")))?;
    let req_headers = req.headers_mut();
    for (name, val) in sanitized_headers {
        if let (Ok(hname), Ok(hval)) = (
            tokio_tungstenite::tungstenite::http::HeaderName::from_bytes(name.as_str().as_bytes()),
            tokio_tungstenite::tungstenite::http::HeaderValue::from_bytes(val.as_bytes()),
        ) {
            req_headers.append(hname, hval);
        }
    }
    for (k, v) in injected_auth {
        if let (Ok(hname), Ok(hval)) = (
            tokio_tungstenite::tungstenite::http::HeaderName::from_bytes(
                k.to_ascii_lowercase().as_bytes(),
            ),
            tokio_tungstenite::tungstenite::http::HeaderValue::from_str(v),
        ) {
            req_headers.insert(hname, hval);
        }
    }

    match tokio_tungstenite::client_async(req, stream).await {
        Ok((ws, resp)) => {
            let status = resp.status().as_u16();
            let resp_headers = resp
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    let lower = k.as_str().to_ascii_lowercase();
                    if is_stripped_upstream_response_header(&lower) {
                        return None;
                    }
                    v.to_str().ok().map(|s| (lower, s.to_owned()))
                })
                .collect();
            Ok((ws, status, resp_headers))
        }
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            let status = resp.status().as_u16();
            let headers = resp
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    let lower = k.as_str().to_ascii_lowercase();
                    if is_stripped_upstream_response_header(&lower) {
                        return None;
                    }
                    v.to_str().ok().map(|s| (lower, s.to_owned()))
                })
                .collect();
            let body = resp
                .body()
                .as_ref()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            Err(WsDialFailure::Rejected {
                status,
                headers,
                body,
            })
        }
        Err(err) => Err(WsDialFailure::Transport(format!(
            "upstream WS handshake failed: {err}"
        ))),
    }
}

async fn run_relayed_ws(
    shared: RelayShared,
    stream_id: u64,
    ws_url: String,
    sanitized_headers: HeaderMap,
    mut cmd_rx: mpsc::Receiver<WsCommand>,
) {
    let mut attempt = 0_u8;
    let mut rejected_bearer: Option<String> = None;

    let (mut ws, status, resp_headers) = loop {
        if shared.is_closed() {
            shared
                .send_frame(WorkerToHarness::WsConnectError {
                    stream_id,
                    kind: WsConnectErrorKind::Interrupted {
                        detail: "relay_cancelled: turn cancelled before WS handshake".to_owned(),
                    },
                })
                .await;
            return;
        }

        let (auth_headers, used_bearer) = if let WorkerAuth::Gateway(gw) = &shared.auth {
            let bearer = gw.sign_ws_upgrade_bearer(unix_now_ms());
            let mut hdrs = vec![("authorization".to_owned(), format!("Bearer {bearer}"))];
            if let Some(cf) = &gw.cf_access {
                hdrs.push((HEADER_CF_ACCESS_CLIENT_ID.to_owned(), cf.client_id.clone()));
                hdrs.push((
                    HEADER_CF_ACCESS_CLIENT_SECRET.to_owned(),
                    cf.client_secret.clone(),
                ));
                if !cf.client_secret.is_empty() {
                    record_scrub_values(
                        &shared.extra_secrets,
                        std::slice::from_ref(&cf.client_secret),
                    );
                }
            }
            (hdrs, None)
        } else {
            let resolved = tokio::select! {
                biased;
                () = wait_cancel(&shared) => {
                    shared
                        .send_frame(WorkerToHarness::WsConnectError {
                            stream_id,
                            kind: WsConnectErrorKind::Interrupted {
                                detail: "relay_cancelled: turn cancelled during WS credential \
                                         resolution"
                                    .to_owned(),
                            },
                        })
                        .await;
                    return;
                }
                res = async {
                    if let Some(rejected) = rejected_bearer.as_deref() {
                        shared
                            .auth
                            .refresh_http_auth_after_unauthorized(rejected)
                            .await
                    } else {
                        shared.auth.resolve_http_auth().await
                    }
                } => res,
            };
            match resolved {
                Ok(auth) => {
                    record_scrub_values(&shared.extra_secrets, auth.scrub_values());
                    let bearer = auth.bearer_token().map(ToOwned::to_owned);
                    (auth.headers().to_vec(), bearer)
                }
                Err(err) => {
                    shared
                        .send_frame(WorkerToHarness::WsConnectError {
                            stream_id,
                            kind: WsConnectErrorKind::Transport {
                                detail: format!("credential_unavailable: {err}"),
                                reconnectable: false,
                            },
                        })
                        .await;
                    return;
                }
            }
        };

        // Mark host watermark BEFORE dialing upstream WebSocket, atomically
        // refusing if `close_gate()` fired while resolving/refreshing auth.
        if !shared.try_mark_model_issuance() {
            shared
                .send_frame(WorkerToHarness::WsConnectError {
                    stream_id,
                    kind: WsConnectErrorKind::Interrupted {
                        detail: "relay_cancelled: turn cancelled before WS handshake".to_owned(),
                    },
                })
                .await;
            return;
        }

        let dial_res = tokio::select! {
            biased;
            () = wait_cancel(&shared) => {
                shared
                    .send_frame(WorkerToHarness::WsConnectError {
                        stream_id,
                        kind: WsConnectErrorKind::Interrupted {
                            detail: "relay_cancelled: cancelled during WS handshake".to_owned(),
                        },
                    })
                    .await;
                return;
            }
            res = dial_ws_upstream(&ws_url, &sanitized_headers, &auth_headers) => res,
        };

        match dial_res {
            Ok(ok) => break ok,
            Err(WsDialFailure::Rejected { status: 401, .. })
                if attempt == 0 && matches!(shared.auth, WorkerAuth::ChatGptOAuth { .. }) =>
            {
                attempt = 1;
                rejected_bearer = used_bearer;
            }
            Err(WsDialFailure::Rejected {
                status,
                headers,
                body,
            }) => {
                shared
                    .send_frame(WorkerToHarness::WsConnectError {
                        stream_id,
                        kind: WsConnectErrorKind::HandshakeRejected {
                            status,
                            headers,
                            body,
                        },
                    })
                    .await;
                return;
            }
            Err(WsDialFailure::Transport(detail)) => {
                shared
                    .send_frame(WorkerToHarness::WsConnectError {
                        stream_id,
                        kind: WsConnectErrorKind::Transport {
                            detail,
                            reconnectable: true,
                        },
                    })
                    .await;
                return;
            }
        }
    };

    shared
        .send_frame(WorkerToHarness::WsConnected {
            stream_id,
            status,
            headers: resp_headers,
        })
        .await;

    loop {
        tokio::select! {
            biased;
            () = wait_cancel(&shared) => {
                let _ = ws.close(None).await;
                shared
                    .send_frame(WorkerToHarness::WsClosed {
                        stream_id,
                        detail: "cancelled by worker".to_owned(),
                    })
                    .await;
                break;
            }
            cmd = cmd_rx.recv() => match cmd {
                Some(WsCommand::SendText(text)) => {
                    if let Err(err) = ws.send(Message::Text(text.into())).await {
                        shared
                            .send_frame(WorkerToHarness::WsClosed {
                                stream_id,
                                detail: format!("ws_send_failed: {err}"),
                            })
                            .await;
                        break;
                    }
                }
                Some(WsCommand::Close) | None => {
                    let _ = ws.close(None).await;
                    shared
                        .send_frame(WorkerToHarness::WsClosed {
                            stream_id,
                            detail: "closed by harness".to_owned(),
                        })
                        .await;
                    break;
                }
            },
            incoming = ws.next() => match incoming {
                Some(Ok(Message::Text(text))) => {
                    shared
                        .send_frame(WorkerToHarness::WsRecvText {
                            stream_id,
                            text: text.to_string(),
                        })
                        .await;
                }
                Some(Ok(Message::Ping(payload))) => {
                    let _ = ws.send(Message::Pong(payload)).await;
                }
                Some(Ok(Message::Pong(_))) => {}
                Some(Ok(Message::Close(frame))) => {
                    let detail = frame.map_or_else(
                        || "upstream closed".to_owned(),
                        |f| format!("upstream closed ({}: {})", f.code, f.reason),
                    );
                    shared
                        .send_frame(WorkerToHarness::WsClosed { stream_id, detail })
                        .await;
                    break;
                }
                Some(Ok(Message::Binary(_) | Message::Frame(_))) => {
                    let _ = ws.close(None).await;
                    shared
                        .send_frame(WorkerToHarness::WsClosed {
                            stream_id,
                            detail: "unexpected binary WebSocket frame from upstream".to_owned(),
                        })
                        .await;
                    break;
                }
                Some(Err(err)) => {
                    shared
                        .send_frame(WorkerToHarness::WsClosed {
                            stream_id,
                            detail: format!("ws_recv_failed: {err}"),
                        })
                        .await;
                    break;
                }
                None => {
                    shared
                        .send_frame(WorkerToHarness::WsClosed {
                            stream_id,
                            detail: "upstream WebSocket EOF".to_owned(),
                        })
                        .await;
                    break;
                }
            }
        }
    }
}

async fn wait_cancel(shared: &RelayShared) {
    if shared.is_closed() {
        return;
    }
    let notified = shared.cancel_notify.notified();
    if shared.is_closed() {
        return;
    }
    notified.await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stripped_header_set_drops_all_credentials_gateway_and_hop_headers() {
        for forbidden in [
            "Authorization",
            "authorization",
            "X-API-Key",
            "x-goog-api-key",
            "x-goog-user-project",
            "ChatGPT-Account-Id",
            "x-openai-fedramp",
            "x-kata-node-sig",
            "X-Kata-Slice-Id",
            "CF-Access-Client-Id",
            "cf-access-client-secret",
            "cf-aig-authorization",
            "DPoP",
            "Cookie",
            "Host",
            "Content-Length",
            "Transfer-Encoding",
            "Connection",
            "Upgrade",
            "Sec-WebSocket-Key",
            "Sec-WebSocket-Version",
        ] {
            assert!(
                is_stripped_capsule_request_header(forbidden),
                "header `{forbidden}` must be stripped"
            );
        }
        for allowed in [
            "content-type",
            "accept",
            "anthropic-version",
            "anthropic-beta",
            "openai-beta",
            "user-agent",
            "x-client-request-id",
            "content-encoding",
        ] {
            assert!(
                !is_stripped_capsule_request_header(allowed),
                "safe header `{allowed}` should not be stripped"
            );
        }
    }

    #[test]
    fn path_validation_refuses_traversal_authority_and_scheme_injection() {
        for bad in [
            "https://evil.example/v1/responses",
            "http://169.254.169.254/latest/meta-data",
            "//evil.example/v1/responses",
            "/v1/../admin",
            "/v1/%2e%2e/admin",
            "/v1/responses@evil.example",
            "/v1/responses?redirect=https://evil.example",
            "/v1/responses#frag",
            "/v1/responses\r\nX-Injected: 1",
            "/v1/responses\x01",
            "/v1/./responses",
            "/v1/responses?a=%00",
            "/v1/responses?a=%0d",
            "/v1/responses?a=%0a",
            "/v1\\responses",
            "responses",
        ] {
            assert!(
                validate_path_and_query(bad).is_err(),
                "malicious path `{bad:?}` must be refused"
            );
        }
        for good in [
            "/responses",
            "/v1/responses",
            "/v1/messages?beta=true",
            "/v1/chat/completions",
            "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse",
            "/v1internal:streamGenerateContent?alt=sse",
        ] {
            assert!(
                validate_path_and_query(good).is_ok(),
                "legitimate path `{good}` must pass validation"
            );
        }
    }

    #[test]
    fn gateway_body_decode_inflates_gzip_deflate_and_caps_zip_bombs() {
        let compress = |data: &[u8], window_bits: i32| -> Vec<u8> {
            let mut out = vec![0_u8; data.len() + 128];
            let cfg = zlib_rs::DeflateConfig {
                window_bits,
                ..zlib_rs::DeflateConfig::default()
            };
            let (written, rc) = zlib_rs::compress_slice(&mut out, data, cfg);
            assert_eq!(rc, zlib_rs::ReturnCode::Ok);
            written.to_vec()
        };

        let plain = br#"{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}"#;
        let gz = compress(plain, 15 + 16);
        let (encoded, decoded) =
            decode_gateway_request_body_capped(&gz, Some("gzip"), 4096).expect("gzip decodes");
        assert!(encoded);
        assert_eq!(decoded, plain);

        let zlib_deflate = compress(plain, 15);
        let (encoded, decoded) =
            decode_gateway_request_body_capped(&zlib_deflate, Some("deflate"), 4096)
                .expect("zlib deflate decodes");
        assert!(encoded);
        assert_eq!(decoded, plain);

        let raw_deflate = compress(plain, -15);
        let (encoded, decoded) =
            decode_gateway_request_body_capped(&raw_deflate, Some("deflate"), 4096)
                .expect("raw deflate decodes");
        assert!(encoded);
        assert_eq!(decoded, plain);

        // High-ratio gzip bomb: 64 KiB of zeroes compresses to < 128 bytes,
        // rejected fail-closed at the 4 KiB cap without allocating 64 KiB.
        let zeros = vec![0_u8; 65_536];
        let bomb_gz = compress(&zeros, 15 + 16);
        assert!(bomb_gz.len() < 256, "bomb len = {}", bomb_gz.len());
        let err = decode_gateway_request_body_capped(&bomb_gz, Some("gzip"), 4096)
            .expect_err("gzip bomb must be refused");
        assert!(err.contains("exceeds maximum 4096 bytes"), "{err}");

        // Plain body over cap also refused.
        let err = decode_gateway_request_body_capped(&vec![b'a'; 5000], None, 4096)
            .expect_err("oversize plain body must be refused");
        assert!(err.contains("exceeds maximum 4096 bytes"), "{err}");

        // Unsupported content-encoding refused fail-closed.
        let err = decode_gateway_request_body_capped(plain, Some("br"), 4096)
            .expect_err("unsupported br must be refused");
        assert!(
            err.contains("unsupported request content-encoding"),
            "{err}"
        );

        // Exact max_bytes boundary passes for both plain and gzip bodies.
        let (_, eq_plain) = decode_gateway_request_body_capped(plain, None, plain.len())
            .expect("plain body at exact max_bytes must pass");
        assert_eq!(eq_plain, plain);
        let (_, eq_gz) = decode_gateway_request_body_capped(&gz, Some("gzip"), plain.len())
            .expect("gzip body at exact max_bytes must pass");
        assert_eq!(eq_gz, plain);

        // Multi-chunk gzip payload (> 16 KiB scratch buffer) under cap decodes completely.
        let multi = vec![b'Z'; 40_000];
        let multi_gz = compress(&multi, 15 + 16);
        let (_, decoded_multi) =
            decode_gateway_request_body_capped(&multi_gz, Some("gzip"), 65_536)
                .expect("multi-chunk gzip under cap must decode");
        assert_eq!(decoded_multi, multi);

        // Truncated gzip stream fails closed instead of returning partial plaintext.
        let truncated_gz = &gz[..gz.len().saturating_sub(10)];
        let err = decode_gateway_request_body_capped(truncated_gz, Some("gzip"), 4096)
            .expect_err("truncated gzip stream must fail");
        assert!(err.contains("invalid gzip body"), "{err}");
    }

    fn test_gateway_auth(login_mode: LoginMode, use_websocket: bool) -> WorkerAuth {
        WorkerAuth::Gateway(Box::new(GatewayAuthConfig {
            base_url: "https://gw.example.test".to_owned(),
            slice_id: "s".to_owned(),
            attempt_id: "a".to_owned(),
            node_signing_key: kata_crypto::SigningKey::from_seed([0x11; 32]),
            node_incarnation: 1,
            login_mode,
            cf_access: None,
            refill_requester: None,
            use_websocket,
        }))
    }

    fn seed_oauth_logins() -> (tempfile::TempDir, WorkerAuth, WorkerAuth, WorkerAuth) {
        use base64::Engine as _;
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let logins = kata_login_store::logins_dir(dir.path());
        std::fs::create_dir_all(&logins).unwrap();
        std::fs::set_permissions(&logins, std::fs::Permissions::from_mode(0o700)).unwrap();

        let far_secs = u64::try_from(chrono::Utc::now().timestamp().max(0)).unwrap() + 7200;
        let far_ms = far_secs * 1000;

        let write_json = |file: kata_login_store::LoginFile, value: serde_json::Value| {
            let p = file.path(&logins);
            std::fs::write(&p, value.to_string()).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        write_json(
            kata_login_store::LoginFile::OpenAiChatGpt,
            serde_json::json!({
                "revision": 1,
                "state": {
                    "credential": {
                        "access_token": "chatgpt-tok",
                        "refresh_token": "chatgpt-ref",
                        "account_id": "acct-1",
                        "expires_at": far_ms
                    }
                }
            }),
        );
        write_json(
            kata_login_store::LoginFile::AnthropicClaude,
            serde_json::json!({
                "revision": 1,
                "state": {
                    "state": {
                        "kind": "Ready",
                        "token": {
                            "access": "claude-tok",
                            "refresh": "claude-ref",
                            "expires_at": far_ms
                        }
                    }
                }
            }),
        );
        write_json(
            kata_login_store::LoginFile::GoogleAiPlan,
            serde_json::json!({
                "client": {
                    "client_id": "plan-client",
                    "client_secret": "plan-secret"
                },
                "access_token": "plan-tok",
                "refresh_token": "plan-ref",
                "expires_at": far_secs,
                "dpop_key": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([1_u8; 32])
            }),
        );

        let issuer = kata_login_store::Issuer::default();
        let chatgpt = kata_login_store::load_for_provider(
            &logins,
            AdapterKind::NanocodeOpenai,
            kata_types::metering::CredentialMode::Subscription,
            None,
            &issuer,
        )
        .unwrap()
        .auth;
        let claude = kata_login_store::load_for_provider(
            &logins,
            AdapterKind::NanocodeAnthropic,
            kata_types::metering::CredentialMode::Subscription,
            None,
            &issuer,
        )
        .unwrap()
        .auth;
        let ai_plan = kata_login_store::load_for_provider(
            &logins,
            AdapterKind::NanocodeAntigravity,
            kata_types::metering::CredentialMode::Subscription,
            Some(&AgentProviderConfig::GoogleAiPlan { base_url: None }),
            &issuer,
        )
        .unwrap()
        .auth;
        (dir, chatgpt, claude, ai_plan)
    }

    #[test]
    fn transport_mode_url_helpers_and_upstream_resolution_cover_all_providers_and_rewrites() {
        let (_dir, chatgpt, claude, ai_plan) = seed_oauth_logins();
        let ep = Endpoint::default();
        let openai_key = WorkerAuth::OpenAiApiKey("sk-oai".into());
        let anth_key = WorkerAuth::AnthropicApiKey("sk-ant".into());
        let goog_key = WorkerAuth::GoogleApiKey("goog-k".into());

        // URL helpers.
        assert_eq!(
            custom_anthropic_messages_url("https://a.test/"),
            "https://a.test/v1/messages"
        );
        assert_eq!(
            custom_anthropic_messages_url("https://a.test/v1/"),
            "https://a.test/v1/messages"
        );
        assert_eq!(
            custom_anthropic_messages_url("https://a.test/v1/messages"),
            "https://a.test/v1/messages"
        );
        assert_eq!(ws_base_from_url("ws://a.test/").unwrap(), "ws://a.test");
        assert_eq!(ws_base_from_url("wss://a.test/").unwrap(), "wss://a.test");
        assert_eq!(vertex_base_url("global"), VERTEX_GLOBAL_BASE_URL);
        assert_eq!(
            vertex_base_url("us-central1"),
            "https://us-central1-aiplatform.googleapis.com"
        );

        // derive_transport_mode across Gateway WS, Anthropic Gateway/OAuth, and Google AI Plan.
        assert_eq!(
            derive_transport_mode(
                AdapterKind::NanocodeOpenai,
                None,
                &test_gateway_auth(LoginMode::ChatGptOAuth, true),
                &ep,
            )
            .unwrap(),
            ModelTransportMode::ChatGptSubscriptionWebSocket
        );
        assert_eq!(
            derive_transport_mode(
                AdapterKind::NanocodeOpenai,
                None,
                &test_gateway_auth(LoginMode::ApiKey, true),
                &ep,
            )
            .unwrap(),
            ModelTransportMode::OpenAiResponsesWebSocket
        );
        assert_eq!(
            derive_transport_mode(
                AdapterKind::NanocodeAnthropic,
                None,
                &test_gateway_auth(LoginMode::ClaudeOAuth, false),
                &ep,
            )
            .unwrap(),
            ModelTransportMode::AnthropicMessagesSubscription
        );
        assert_eq!(
            derive_transport_mode(
                AdapterKind::NanocodeAnthropic,
                None,
                &test_gateway_auth(LoginMode::ApiKey, false),
                &ep,
            )
            .unwrap(),
            ModelTransportMode::AnthropicMessagesApiKey
        );
        assert_eq!(
            derive_transport_mode(AdapterKind::NanocodeAnthropic, None, &claude, &ep).unwrap(),
            ModelTransportMode::AnthropicMessagesSubscription
        );
        assert_eq!(
            derive_transport_mode(
                AdapterKind::NanocodeAntigravity,
                Some(&AgentProviderConfig::GoogleAiPlan { base_url: None }),
                &ai_plan,
                &ep,
            )
            .unwrap(),
            ModelTransportMode::GoogleAiPlan
        );

        // OpenAI provider routing: OpenRouter, Cloudflare, CloudflareGateway, OpencodeGo, ChatGPT.
        let or_chat = AgentProviderConfig::Openrouter {
            api: Some(OpenAiGatewayApi::Chat),
            base_url: None,
            app_title: Some("kata".into()),
            app_url: Some("https://kata.test".into()),
        };
        let r = resolve_upstream_http(
            AdapterKind::NanocodeOpenai,
            Some(&or_chat),
            &openai_key,
            &ep,
            RelayedProtocol::OpenAiChatCompletions,
            "POST",
            "/chat/completions",
        )
        .unwrap();
        assert_eq!(r.url, format!("{OPENROUTER_API_BASE_URL}/chat/completions"));
        assert!(
            r.extra_headers
                .contains(&("x-openrouter-title".into(), "kata".into()))
        );
        assert!(
            r.extra_headers
                .contains(&("http-referer".into(), "https://kata.test".into()))
        );
        assert!(
            resolve_upstream_http(
                AdapterKind::NanocodeOpenai,
                Some(&or_chat),
                &openai_key,
                &ep,
                RelayedProtocol::OpenAiChatCompletions,
                "POST",
                "/v1/chat/completions",
            )
            .is_ok()
        );
        assert!(
            resolve_upstream_http(
                AdapterKind::NanocodeOpenai,
                Some(&or_chat),
                &openai_key,
                &ep,
                RelayedProtocol::OpenAiChatCompletions,
                "POST",
                "/responses",
            )
            .is_err()
        );
        assert!(
            resolve_upstream_http(
                AdapterKind::NanocodeOpenai,
                Some(&or_chat),
                &openai_key,
                &ep,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/responses",
            )
            .is_err()
        );

        let or_resp = AgentProviderConfig::Openrouter {
            api: Some(OpenAiGatewayApi::Responses),
            base_url: None,
            app_title: Some("   ".into()),
            app_url: Some(String::new()),
        };
        let r = resolve_upstream_http(
            AdapterKind::NanocodeOpenai,
            Some(&or_resp),
            &openai_key,
            &ep,
            RelayedProtocol::OpenAiResponses,
            "POST",
            "/responses",
        )
        .unwrap();
        assert_eq!(r.url, format!("{OPENROUTER_API_BASE_URL}/responses"));
        assert!(r.extra_headers.is_empty());

        let cf_resp = AgentProviderConfig::Cloudflare {
            account_id: "acct".into(),
            gateway_id: Some("gw1".into()),
            api: None,
            base_url: None,
        };
        let r = resolve_upstream_http(
            AdapterKind::NanocodeOpenai,
            Some(&cf_resp),
            &openai_key,
            &ep,
            RelayedProtocol::OpenAiResponses,
            "POST",
            "/v1/responses",
        )
        .unwrap();
        assert_eq!(
            r.url,
            format!("{CLOUDFLARE_API_BASE_URL}/acct/ai/v1/responses")
        );
        assert_eq!(
            r.extra_headers,
            vec![("cf-aig-gateway-id".into(), "gw1".into())]
        );

        let cf_chat = AgentProviderConfig::Cloudflare {
            account_id: "acct".into(),
            gateway_id: Some("gw1".into()),
            api: Some(OpenAiGatewayApi::Chat),
            base_url: None,
        };
        let r = resolve_upstream_http(
            AdapterKind::NanocodeOpenai,
            Some(&cf_chat),
            &openai_key,
            &ep,
            RelayedProtocol::OpenAiChatCompletions,
            "POST",
            "/v1/chat/completions",
        )
        .unwrap();
        assert_eq!(
            r.url,
            format!("{CLOUDFLARE_API_BASE_URL}/acct/ai/v1/chat/completions")
        );
        assert!(r.extra_headers.is_empty());

        let cf_gw_byok = AgentProviderConfig::CloudflareGateway {
            account_id: "acct".into(),
            gateway_id: "gw".into(),
            byok_alias: Some("alias1".into()),
            base_url: None,
        };
        let r = resolve_upstream_http(
            AdapterKind::NanocodeOpenai,
            Some(&cf_gw_byok),
            &openai_key,
            &ep,
            RelayedProtocol::OpenAiResponses,
            "POST",
            "/responses",
        )
        .unwrap();
        assert_eq!(
            r.direct_auth_override,
            DirectAuthOverride::CloudflareGatewayByok
        );
        assert_eq!(
            r.extra_headers,
            vec![("cf-aig-byok-alias".into(), "alias1".into())]
        );

        let cf_gw_plain = AgentProviderConfig::CloudflareGateway {
            account_id: "acct".into(),
            gateway_id: "gw".into(),
            byok_alias: Some("  ".into()),
            base_url: None,
        };
        let r = resolve_upstream_http(
            AdapterKind::NanocodeOpenai,
            Some(&cf_gw_plain),
            &openai_key,
            &ep,
            RelayedProtocol::OpenAiResponses,
            "POST",
            "/responses",
        )
        .unwrap();
        assert_eq!(r.direct_auth_override, DirectAuthOverride::Standard);
        assert!(r.extra_headers.is_empty());

        let go_chat = AgentProviderConfig::OpencodeGo {
            api: Some(OpenAiGatewayApi::Chat),
            base_url: None,
        };
        assert_eq!(
            resolve_upstream_http(
                AdapterKind::NanocodeOpenai,
                Some(&go_chat),
                &openai_key,
                &ep,
                RelayedProtocol::OpenAiChatCompletions,
                "POST",
                "/chat/completions",
            )
            .unwrap()
            .url,
            format!("{OPENCODE_GO_API_BASE_URL}/chat/completions")
        );
        let go_resp = AgentProviderConfig::OpencodeGo {
            api: None,
            base_url: None,
        };
        assert_eq!(
            resolve_upstream_http(
                AdapterKind::NanocodeOpenai,
                Some(&go_resp),
                &openai_key,
                &ep,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/responses",
            )
            .unwrap()
            .url,
            format!("{OPENCODE_GO_API_BASE_URL}/responses")
        );

        assert_eq!(
            resolve_upstream_http(
                AdapterKind::NanocodeOpenai,
                None,
                &chatgpt,
                &ep,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/responses",
            )
            .unwrap()
            .url,
            format!("{CHATGPT_API_BASE_URL}/responses")
        );
        assert_eq!(
            resolve_upstream_ws_url(AdapterKind::NanocodeOpenai, None, &openai_key, &ep).unwrap(),
            OPENAI_WS_URL
        );

        // Anthropic paths, query preservation, and ClaudeOAuth beta query.
        let r = resolve_upstream_http(
            AdapterKind::NanocodeAnthropic,
            None,
            &anth_key,
            &ep,
            RelayedProtocol::AnthropicMessages,
            "POST",
            "/messages?foo=1",
        )
        .unwrap();
        assert_eq!(r.url, format!("{ANTHROPIC_MESSAGES_URL}?foo=1"));
        assert!(
            resolve_upstream_http(
                AdapterKind::NanocodeAnthropic,
                None,
                &anth_key,
                &ep,
                RelayedProtocol::AnthropicMessages,
                "POST",
                "/v1/other",
            )
            .is_err()
        );
        let r = resolve_upstream_http(
            AdapterKind::NanocodeAnthropic,
            None,
            &claude,
            &ep,
            RelayedProtocol::AnthropicMessages,
            "POST",
            "/v1/messages?extra=2",
        )
        .unwrap();
        assert_eq!(r.url, ANTHROPIC_SUBSCRIPTION_MESSAGES_URL);

        // Antigravity / Google AI Plan / AntigravityGateway / Vertex / VertexExpress / Gemini.
        let plan_cfg = AgentProviderConfig::GoogleAiPlan { base_url: None };
        assert_eq!(
            resolve_upstream_http(
                AdapterKind::NanocodeAntigravity,
                Some(&plan_cfg),
                &ai_plan,
                &ep,
                RelayedProtocol::GoogleAiPlan,
                "GET",
                "/v1beta/interactions/123",
            )
            .unwrap()
            .url,
            format!("{GEMINI_DEFAULT_BASE_URL}/v1beta/interactions/123")
        );
        assert!(
            resolve_upstream_http(
                AdapterKind::NanocodeAntigravity,
                Some(&plan_cfg),
                &ai_plan,
                &ep,
                RelayedProtocol::GoogleAiPlan,
                "POST",
                "/v1beta/models/gemini:generateContent",
            )
            .is_err()
        );
        assert!(
            resolve_upstream_http(
                AdapterKind::NanocodeAntigravity,
                Some(&plan_cfg),
                &ai_plan,
                &ep,
                RelayedProtocol::GoogleGemini,
                "POST",
                "/v1beta/interactions/123",
            )
            .is_err()
        );

        let agy_gw = AgentProviderConfig::AntigravityGateway {
            base_url: "https://agy.test".into(),
        };
        for ok_path in [
            "/v1beta/models/m:generateContent",
            "/v1beta/cachedContents/c1",
        ] {
            let r = resolve_upstream_http(
                AdapterKind::NanocodeAntigravity,
                Some(&agy_gw),
                &goog_key,
                &ep,
                RelayedProtocol::GoogleAntigravity,
                "POST",
                ok_path,
            )
            .unwrap();
            assert_eq!(r.url, format!("https://agy.test{ok_path}"));
            assert_eq!(
                r.direct_auth_override,
                DirectAuthOverride::GoogleBearerToken
            );
        }
        assert!(
            resolve_upstream_http(
                AdapterKind::NanocodeAntigravity,
                Some(&agy_gw),
                &goog_key,
                &ep,
                RelayedProtocol::GoogleAntigravity,
                "POST",
                "/v1/evil",
            )
            .is_err()
        );

        let vertex = AgentProviderConfig::Vertex {
            project: "host-proj".into(),
            location: Some("us-central1".into()),
            base_url: None,
        };
        let r = resolve_upstream_http(
            AdapterKind::NanocodeAntigravity,
            Some(&vertex),
            &goog_key,
            &ep,
            RelayedProtocol::GoogleGemini,
            "POST",
            "/v1/projects/evil/locations/bad/publishers/google/models/g:generateContent",
        )
        .unwrap();
        assert_eq!(
            r.url,
            "https://us-central1-aiplatform.googleapis.com/v1/projects/host-proj/locations/us-central1/publishers/google/models/g:generateContent"
        );
        assert_eq!(
            r.extra_headers,
            vec![("x-goog-user-project".into(), "host-proj".into())]
        );
        let r = resolve_upstream_http(
            AdapterKind::NanocodeAntigravity,
            Some(&vertex),
            &goog_key,
            &ep,
            RelayedProtocol::GoogleGemini,
            "DELETE",
            "/v1/projects/evil/locations/bad/cachedContents/c1",
        )
        .unwrap();
        assert_eq!(
            r.url,
            "https://us-central1-aiplatform.googleapis.com/v1/projects/host-proj/locations/us-central1/cachedContents/c1"
        );
        for bad_vertex in [
            "/v1/projects/evil/notlocations/bad/publishers/google/models/g",
            "/v1/projects/evil/locations/bad",
            "/v1/projects/evil/locations/bad/secrets/x",
            "/v1beta/models/g:generateContent",
        ] {
            assert!(
                resolve_upstream_http(
                    AdapterKind::NanocodeAntigravity,
                    Some(&vertex),
                    &goog_key,
                    &ep,
                    RelayedProtocol::GoogleGemini,
                    "POST",
                    bad_vertex,
                )
                .is_err(),
                "bad vertex path must refuse: {bad_vertex}"
            );
        }

        let vex = AgentProviderConfig::VertexExpress { base_url: None };
        assert_eq!(
            resolve_upstream_http(
                AdapterKind::NanocodeAntigravity,
                Some(&vex),
                &goog_key,
                &ep,
                RelayedProtocol::GoogleGemini,
                "POST",
                "/v1/publishers/google/models/g:generateContent",
            )
            .unwrap()
            .url,
            format!("{VERTEX_GLOBAL_BASE_URL}/v1/publishers/google/models/g:generateContent")
        );
        assert!(
            resolve_upstream_http(
                AdapterKind::NanocodeAntigravity,
                Some(&vex),
                &goog_key,
                &ep,
                RelayedProtocol::GoogleGemini,
                "POST",
                "/v1beta/models/g:generateContent",
            )
            .is_err()
        );

        let custom_gem = AgentProviderConfig::CustomEndpoint {
            base_url: "https://gem.custom.test".into(),
        };
        assert_eq!(
            resolve_upstream_http(
                AdapterKind::NanocodeAntigravity,
                Some(&custom_gem),
                &goog_key,
                &ep,
                RelayedProtocol::GoogleGemini,
                "GET",
                "/v1beta/cachedContents/c1",
            )
            .unwrap()
            .url,
            "https://gem.custom.test/v1beta/cachedContents/c1"
        );
    }

    #[tokio::test]
    async fn relay_refuses_duplicate_pending_stream_and_oversize_chunk_silently_drops_tail() {
        let (tx, mut rx) = mpsc::channel(16);
        let mut relay = HarnessModelRelay::new(
            AdapterKind::NanocodeOpenai,
            None,
            WorkerAuth::OpenAiApiKey("sk-test".into()),
            Endpoint::default(),
            tx,
            Arc::new(Mutex::new(IssuanceWatermark::clean())),
            Arc::new(RwLock::new(Vec::new())),
        )
        .unwrap();

        // 1. Duplicate stream_id while still pending in `pending_http` must be refused unsent.
        relay
            .handle_http_head(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                &[],
            )
            .await;
        relay
            .handle_http_head(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                &[],
            )
            .await;
        let dup_err = rx.try_recv().expect("duplicate stream error");
        assert!(
            matches!(dup_err, WorkerToHarness::HttpError { stream_id: 1, ref detail, unsent: true, .. } if detail.contains("relay_duplicate_stream")),
            "{dup_err:?}"
        );
        relay.pending_http.remove(&1);
        relay.rejected_http.remove(&1);

        // 2. Exact MAX_GATEWAY_DECODED_BODY_BYTES is accepted; +1 byte with end=false emits
        //    relay_body_too_large and inserts stream_id into rejected_http so tail end=true is
        //    silently dropped instead of emitting relay_unknown_stream.
        relay
            .handle_http_head(
                2,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                &[],
            )
            .await;
        relay
            .pending_http
            .get_mut(&2)
            .unwrap()
            .body
            .resize(MAX_GATEWAY_DECODED_BODY_BYTES - 1, b'a');
        relay
            .handle_http_chunk(2, Chunk::new(vec![b'b']).unwrap(), false)
            .await;
        assert!(rx.try_recv().is_err(), "exact max_bytes must not error");
        assert_eq!(
            relay.pending_http.get(&2).unwrap().body.len(),
            MAX_GATEWAY_DECODED_BODY_BYTES
        );

        // One more byte overflows MAX_GATEWAY_DECODED_BODY_BYTES.
        relay
            .handle_http_chunk(2, Chunk::new(vec![b'c']).unwrap(), false)
            .await;
        let big_err = rx.try_recv().expect("oversize error");
        assert!(
            matches!(big_err, WorkerToHarness::HttpError { stream_id: 2, ref detail, unsent: true, .. } if detail.contains("relay_body_too_large")),
            "{big_err:?}"
        );
        // Follow-up chunk with end=true must be silently ignored via rejected_http.
        relay
            .handle_http_chunk(2, Chunk::new(vec![b'd']).unwrap(), true)
            .await;
        assert!(
            rx.try_recv().is_err(),
            "trailing chunk after rejected overflow must not emit relay_unknown_stream"
        );
        assert!(!relay.rejected_http.contains(&2));
    }
}
