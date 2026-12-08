//! Backend-neutral Model Gateway wire contract (ADR 0003 §5, ADR 0005 Layer 4).
//!
//! Single source of truth for BOTH:
//! * **Topology A (All-Linux):** `crates/gateway` + `bin/kata-gateway` (pure Rust + SQLite)
//! * **Topology B (Cloudflare edge):** `cloudflare/gateway/` (`GatewayDO` + streaming Worker)
//!
//! Every wire type derives `Serialize`, `Deserialize`, and `JsonSchema`
//! (`schemars`), and [`export_gateway_schemas`] produces the deterministic
//! JSON Schema bundle checked byte-for-byte against
//! `cloudflare/generated/gateway-schemas.json` in L0/L1.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Wire version of the kata Model Gateway protocol.
pub const GATEWAY_PROTOCOL_VERSION: u32 = 2;

/// Domain prefix for Ed25519 node-to-gateway request signatures.
pub const GATEWAY_NODE_AUTH_DOMAIN: &str = "kata.gateway.node.v1\0";

/// Maximum clock skew accepted on signed node-to-gateway requests (30 seconds).
pub const MAX_AUTH_SKEW_MS: u64 = 30_000;

/// Default gateway settlement grace `G` (60 seconds, ADR 0003 §5).
pub const DEFAULT_GATEWAY_SETTLEMENT_GRACE_MS: u64 = 60_000;

/// Node authentication & attempt-fencing headers sent on every model proxy call.
pub const HEADER_NODE_PUBKEY: &str = "x-kata-node-pubkey";
pub const HEADER_NODE_SIG: &str = "x-kata-node-sig";
pub const HEADER_NODE_TIMESTAMP: &str = "x-kata-node-ts";
pub const HEADER_SLICE_ID: &str = "x-kata-slice-id";
pub const HEADER_ATTEMPT_ID: &str = "x-kata-attempt-id";
pub const HEADER_NODE_INCARNATION: &str = "x-kata-node-incarnation";
pub const HEADER_LOGIN_MODE: &str = "x-kata-login-mode";
/// Optional model declaration header used for `ModelProtocol::GoogleAntigravity`
/// where standard Gemini request bodies carry the model name in the URL path
/// rather than a top-level JSON field. Validated against `slice.allowed_models`.
pub const HEADER_MODEL: &str = "x-kata-model";
/// Optional upstream action header for `ModelProtocol::GoogleAntigravity`
/// (strictly `"streamGenerateContent"` or `"generateContent"`).
pub const HEADER_UPSTREAM_ACTION: &str = "x-kata-upstream-action";

/// Prefix for Ed25519-signed WebSocket upgrade bearer envelopes carrying ZERO
/// provider credentials (`Authorization: Bearer kata-ws-v1.<base64url(json)>`).
pub const GATEWAY_WS_BEARER_PREFIX: &str = "kata-ws-v1.";

/// SHA-256 hex digest of an empty byte slice (`""`), used when signing
/// body-less `GET` WebSocket upgrade handshakes.
pub const EMPTY_BODY_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Retry-suppression header stamped `false` on every `Unknown` gateway error
/// and on every streaming HTTP 200 head so `nanocode` / `kata-agent-nanocode`
/// sends at most one request per mark even on post-head stream cuts (ADR 0003 §5 M0 F3).
pub const HEADER_SHOULD_RETRY: &str = "x-should-retry";

/// Advisory response header stamped `"true"` when a bounded slice's remaining
/// escrowed chunk falls below 25%, allowing proactive background refill.
pub const HEADER_SLICE_LOW_WATER: &str = "x-kata-slice-low-water";

/// Optional Cloudflare Access Service Token headers attached when a Model
/// Gateway runs behind a Cloudflare Access Service Auth policy.
/// Never listed in [`ALLOWED_CLIENT_FORWARD_HEADERS`] so gateways never leak
/// edge auth credentials upstream to model providers.
pub const HEADER_CF_ACCESS_CLIENT_ID: &str = "cf-access-client-id";
pub const HEADER_CF_ACCESS_CLIENT_SECRET: &str = "cf-access-client-secret";

/// Optional Cloudflare Access Service Token credentials attached to outbound
/// requests targeting a Model Gateway behind Cloudflare Access Service Auth.
#[derive(Clone, PartialEq, Eq)]
pub struct CfAccessAuth {
    /// Service Token client ID (`CF-Access-Client-Id`).
    pub client_id: String,
    /// Service Token client secret (`CF-Access-Client-Secret`), redacted in `Debug`.
    pub client_secret: String,
}

impl std::fmt::Debug for CfAccessAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CfAccessAuth")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .finish()
    }
}

impl CfAccessAuth {
    fn invalid(message: impl Into<String>) -> GatewayContractError {
        GatewayContractError::Refused {
            code: GatewayRefusalCode::InvalidRequest,
            message: message.into(),
            should_retry: false,
        }
    }

    /// Construct and validate a Cloudflare Access Service Token pair.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Result<Self, GatewayContractError> {
        let client_id = client_id.into().trim().to_owned();
        let client_secret = client_secret.into().trim().to_owned();
        if client_id.is_empty() {
            return Err(Self::invalid(
                "Cloudflare Access client_id must be non-empty",
            ));
        }
        if client_secret.is_empty() {
            return Err(Self::invalid(
                "Cloudflare Access client_secret must be non-empty",
            ));
        }
        if client_id.contains(['\r', '\n']) || client_secret.contains(['\r', '\n']) {
            return Err(Self::invalid(
                "Cloudflare Access credentials must not contain CR/LF",
            ));
        }
        Ok(Self {
            client_id,
            client_secret,
        })
    }

    /// Load `client_secret` from an owner-only (`0600`) regular file (refusing
    /// symlinks and group/world-readable permissions on Unix).
    pub fn from_id_and_secret_file(
        client_id: impl Into<String>,
        secret_file: &std::path::Path,
    ) -> Result<Self, GatewayContractError> {
        let meta = std::fs::symlink_metadata(secret_file).map_err(|err| {
            Self::invalid(format!(
                "stat Cloudflare Access secret file {}: {err}",
                secret_file.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(Self::invalid(format!(
                "Cloudflare Access secret file {} must be a regular non-symlink file",
                secret_file.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(Self::invalid(format!(
                    "Cloudflare Access secret file {} has mode {mode:04o}; must be owner-only (0600)",
                    secret_file.display()
                )));
            }
        }
        let raw_secret = std::fs::read_to_string(secret_file).map_err(|err| {
            Self::invalid(format!(
                "read Cloudflare Access secret file {}: {err}",
                secret_file.display()
            ))
        })?;
        Self::new(client_id, raw_secret)
    }

    /// Resolve optional Cloudflare Access credentials from CLI/env inputs.
    /// Refuses partial configurations (client ID without secret or vice versa)
    /// and ambiguous configurations (both secret file and inline secret set).
    pub fn resolve_optional(
        client_id: Option<&str>,
        secret_file: Option<&std::path::Path>,
        inline_secret: Option<&str>,
    ) -> Result<Option<Self>, GatewayContractError> {
        let id = client_id.map(str::trim).filter(|s| !s.is_empty());
        let inline = inline_secret.map(str::trim).filter(|s| !s.is_empty());
        let file = secret_file.filter(|p| !p.as_os_str().is_empty());
        match (id, file, inline) {
            (None, None, None) => Ok(None),
            (Some(id), Some(path), None) => Self::from_id_and_secret_file(id, path).map(Some),
            (Some(id), None, Some(secret)) => Self::new(id, secret).map(Some),
            (Some(_), Some(_), Some(_)) => Err(Self::invalid(
                "specify either Cloudflare Access secret file or inline secret, not both",
            )),
            (Some(_), None, None) => Err(Self::invalid(
                "Cloudflare Access client_id set without secret file or secret",
            )),
            (None, Some(_), _) | (None, None, Some(_)) => Err(Self::invalid(
                "Cloudflare Access secret set without client_id",
            )),
        }
    }
}

/// Strict allowlist of client headers forwarded upstream by the gateway.
/// Every credential header (`authorization`, `x-api-key`, `x-goog-api-key`,
/// `chatgpt-account-id`, `cookie`, `proxy-authorization`, etc.) is dropped
/// before forwarding and replaced with the gateway's own credential.
pub const ALLOWED_CLIENT_FORWARD_HEADERS: &[&str] = &[
    "content-type",
    "accept",
    "anthropic-version",
    "anthropic-beta",
    "openai-beta",
    "x-openai-internal-codex-responses-lite",
    "session-id",
    "thread-id",
    "x-client-request-id",
    "x-codex-turn-state",
    "x-responsesapi-include-timing-metrics",
];

/// Supported model wire protocols spoken by `nanocode` (ADR 0003 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ModelProtocol {
    /// OpenAI Responses API (`/v1/responses`, HTTP/SSE and WebSocket).
    OpenAiResponses,
    /// Anthropic Messages API (`/v1/messages`).
    AnthropicMessages,
    /// OpenAI-compatible Chat Completions (`/v1/chat/completions`).
    OpenAiChatCompletions,
    /// Google Gemini / Antigravity generateContent API (`/v1/antigravity`).
    GoogleAntigravity,
}

impl ModelProtocol {
    /// Canonical relative request path for this protocol.
    #[must_use]
    pub const fn canonical_path(self) -> &'static str {
        match self {
            Self::OpenAiResponses => "/v1/responses",
            Self::AnthropicMessages => "/v1/messages",
            Self::OpenAiChatCompletions => "/v1/chat/completions",
            Self::GoogleAntigravity => "/v1/antigravity",
        }
    }

    /// Resolve a protocol from its exact canonical request path.
    #[must_use]
    pub fn from_canonical_path(path: &str) -> Option<Self> {
        match path {
            "/v1/responses" => Some(Self::OpenAiResponses),
            "/v1/messages" => Some(Self::AnthropicMessages),
            "/v1/chat/completions" => Some(Self::OpenAiChatCompletions),
            "/v1/antigravity" => Some(Self::GoogleAntigravity),
            _ => None,
        }
    }

    /// Stable snake_case identifier for SQLite / JSON storage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiResponses => "open_ai_responses",
            Self::AnthropicMessages => "anthropic_messages",
            Self::OpenAiChatCompletions => "open_ai_chat_completions",
            Self::GoogleAntigravity => "google_antigravity",
        }
    }

    /// Parse from canonical snake_case identifier.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "open_ai_responses" => Some(Self::OpenAiResponses),
            "anthropic_messages" => Some(Self::AnthropicMessages),
            "open_ai_chat_completions" => Some(Self::OpenAiChatCompletions),
            "google_antigravity" => Some(Self::GoogleAntigravity),
            _ => None,
        }
    }
}

/// Upstream credential mode permitted by a slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LoginMode {
    /// Provider API key held by the gateway.
    ApiKey,
    /// Rotating ChatGPT subscription OAuth credential managed by the gateway's single refresher.
    #[serde(rename = "chat_gpt_oauth")]
    ChatGptOAuth,
    /// Rotating Claude subscription OAuth credential managed by the gateway's single refresher.
    #[serde(rename = "claude_oauth")]
    ClaudeOAuth,
    /// Rotating Google Antigravity / AI Plan OAuth credential managed by the gateway's single refresher.
    #[serde(rename = "google_oauth")]
    GoogleOAuth,
}

impl LoginMode {
    /// Stable snake_case string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::ChatGptOAuth => "chat_gpt_oauth",
            Self::ClaudeOAuth => "claude_oauth",
            Self::GoogleOAuth => "google_oauth",
        }
    }

    /// Parse from canonical snake_case string.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "api_key" => Some(Self::ApiKey),
            "chat_gpt_oauth" => Some(Self::ChatGptOAuth),
            "claude_oauth" => Some(Self::ClaudeOAuth),
            "google_oauth" => Some(Self::GoogleOAuth),
            _ => None,
        }
    }

    /// Whether this login mode uses a gateway-managed rotating OAuth subscription.
    #[must_use]
    pub const fn is_oauth(self) -> bool {
        matches!(
            self,
            Self::ChatGptOAuth | Self::ClaudeOAuth | Self::GoogleOAuth
        )
    }
}

/// Exact refusal codes specified by ADR 0003 §5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GatewayRefusalCode {
    /// Slice missing, closed, wrong node key, wrong incarnation, or wrong attempt id.
    AttemptFenced,
    /// Node public key is present in the gateway's revocation mirror.
    NodeRevoked,
    /// Requested model is not listed in the slice's `allowed_models`.
    ModelUndeclared,
    /// Requested login mode does not match the slice's `login_mode`.
    LoginModeMismatch,
    /// Request path/endpoint does not match the slice's declared protocol.
    EndpointOutsideProtocol,
    /// Slice wall deadline has passed.
    DeadlinePassed,
    /// Enclosing bounded scope summed known usage reached its ceiling (M0 F2)
    /// or an unscoped slice exhausted its grant. Terminal (`should_retry = false`).
    BoundExhausted,
    /// This slice's escrowed chunk is spent, while at least one enclosing
    /// bounded scope has NOT hit its ceiling yet. Zero bytes went upstream and
    /// no mark was opened (`should_retry = true` after `SliceRefill`, ADR 0003 §5).
    SliceGrantExhausted,
    /// An enclosing bounded scope holds an `Unknown` mark, making bounds unprovable.
    BoundUnprovableAfterUnknownUsage,
    /// Node Ed25519 signature missing, malformed, stale, or invalid.
    InvalidSignature,
    /// Request body or headers malformed.
    InvalidRequest,
}

impl GatewayRefusalCode {
    /// Canonical snake_case refusal label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AttemptFenced => "attempt_fenced",
            Self::NodeRevoked => "node_revoked",
            Self::ModelUndeclared => "model_undeclared",
            Self::LoginModeMismatch => "login_mode_mismatch",
            Self::EndpointOutsideProtocol => "endpoint_outside_protocol",
            Self::DeadlinePassed => "deadline_passed",
            Self::BoundExhausted => "bound_exhausted",
            Self::SliceGrantExhausted => "slice_grant_exhausted",
            Self::BoundUnprovableAfterUnknownUsage => "bound_unprovable_after_unknown_usage",
            Self::InvalidSignature => "invalid_signature",
            Self::InvalidRequest => "invalid_request",
        }
    }
}

/// Structured refusal body returned by both Rust and Cloudflare gateway backends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GatewayErrorBody {
    /// Machine-readable refusal code.
    pub code: GatewayRefusalCode,
    /// Human-readable refusal detail.
    pub message: String,
    /// Whether the caller may retry (`false` for every `Unknown` outcome, M0 F3).
    pub should_retry: bool,
}

/// Enclosing bounded scope attached to a spend slice (`token_bound` / `cost_bound`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScopeBound {
    /// Unique enclosing scope identifier (e.g. `exec:<id>` or `loop:<id>`).
    pub scope_id: String,
    /// Optional total token ceiling summed across EVERY slice sharing `scope_id`.
    pub max_tokens: Option<u64>,
    /// Optional total cost ceiling in micro-USD ($1 = 1_000_000 micros) across EVERY slice.
    pub max_cost_micros: Option<u64>,
}

/// Per-model integer pricing rates in micro-USD per million tokens supplied by
/// `kata-control` on [`SliceGrantRequest`] so both Rust and Cloudflare gateways
/// price Anthropic and OpenAI wire usage deterministically without duplicating
/// the pricing table (ADR 0003 §5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ModelPricingRate {
    /// Uncached input token rate (micro-USD per 1,000,000 tokens).
    pub input_micro_usd_per_mtok: u64,
    /// Output token rate (micro-USD per 1,000,000 tokens).
    pub output_micro_usd_per_mtok: u64,
    /// Prompt-cache read token rate (micro-USD per 1,000,000 tokens).
    pub cache_read_micro_usd_per_mtok: u64,
    /// Prompt-cache write/creation token rate (micro-USD per 1,000,000 tokens).
    pub cache_write_micro_usd_per_mtok: u64,
}

impl ModelPricingRate {
    /// Compute ceiling micro-USD cost for a 4-bucket token count so small billed
    /// requests never round down to `0` micro-USD.
    #[must_use]
    pub fn price_tokens_ceil_micros(
        &self,
        uncached_input_tokens: u64,
        output_tokens: u64,
        cache_read_tokens: u64,
        cache_creation_tokens: u64,
    ) -> u64 {
        let weighted = u128::from(uncached_input_tokens)
            .saturating_mul(u128::from(self.input_micro_usd_per_mtok))
            .saturating_add(
                u128::from(output_tokens)
                    .saturating_mul(u128::from(self.output_micro_usd_per_mtok)),
            )
            .saturating_add(
                u128::from(cache_read_tokens)
                    .saturating_mul(u128::from(self.cache_read_micro_usd_per_mtok)),
            )
            .saturating_add(
                u128::from(cache_creation_tokens)
                    .saturating_mul(u128::from(self.cache_write_micro_usd_per_mtok)),
            );
        if weighted == 0 {
            return 0;
        }
        let micros = weighted.saturating_add(999_999) / 1_000_000;
        u64::try_from(micros).unwrap_or(u64::MAX)
    }
}

/// Control-plane grant creating a slice before dispatching an embedded-harness attempt
/// (`POST /control/v1/slices`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SliceGrantRequest {
    /// Unique slice identifier.
    pub slice_id: String,
    /// Attempt identifier bound to this slice.
    pub attempt_id: String,
    /// Control-plane lease epoch of the attempt.
    pub lease_epoch: u64,
    /// Stable node ULID.
    pub node_id: String,
    /// Admitted node's Ed25519 verifying key (64 lowercase hex chars).
    pub node_public_key_hex: String,
    /// Active node incarnation bound to this slice.
    pub node_incarnation: u64,
    /// Node storage generation.
    pub node_generation: u64,
    /// Model wire protocol permitted on this slice.
    pub protocol: ModelProtocol,
    /// Credential mode permitted on this slice.
    pub login_mode: LoginMode,
    /// Exact model IDs permitted on this slice.
    pub allowed_models: Vec<String>,
    /// Unix epoch ms after which the gateway refuses new marks and cuts active streams.
    pub deadline_unix_ms: u64,
    /// Enclosing bounded scopes (token and/or cost). Empty means `time_bound` only.
    pub scopes: Vec<ScopeBound>,
    /// Optional token grant escrowed to this specific slice.
    pub grant_tokens: Option<u64>,
    /// Optional cost grant in micro-USD escrowed to this specific slice.
    pub grant_cost_micros: Option<u64>,
    /// Optional per-model micro-USD/MTok pricing table supplied by `kata-control`.
    #[serde(default)]
    pub model_rates: BTreeMap<String, ModelPricingRate>,
}

/// Acknowledgement returned once the gateway has durably journaled a slice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SliceGrantResponse {
    /// Gateway durable generation that journaled this slice.
    pub gateway_generation: u64,
    /// Echoed slice ID.
    pub slice_id: String,
    /// Unix epoch ms when journaled.
    pub journaled_at_unix_ms: u64,
}

/// Control-plane refill adding escrowed grant to an open slice (`POST /control/v1/slices/{id}/refill`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SliceRefillRequest {
    /// Additional tokens escrowed (used when `target_grant_tokens` is `None`).
    pub add_tokens: u64,
    /// Additional micro-USD escrowed (used when `target_grant_cost_micros` is `None`).
    pub add_cost_micros: u64,
    /// Optional idempotent target cumulative token grant (`MAX(grant_tokens, target)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_grant_tokens: Option<u64>,
    /// Optional idempotent target cumulative micro-USD grant (`MAX(grant_cost_micros, target)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_grant_cost_micros: Option<u64>,
}

/// Measured wire usage extracted from upstream provider responses (never harness-claimed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MarkUsage {
    /// Total input / prompt tokens reported by the upstream provider (inclusive of cache tokens).
    pub input_tokens: u64,
    /// Output / completion tokens reported by the upstream provider.
    pub output_tokens: u64,
    /// Subset of input tokens served from prompt cache.
    #[serde(default)]
    pub cache_read_tokens: u64,
    /// Subset of input tokens written into prompt cache.
    #[serde(default)]
    pub cache_creation_tokens: u64,
    /// Optional billed cost in micro-USD (e.g. from model price table or OpenRouter trailer).
    pub cost_micros: Option<u64>,
}

impl MarkUsage {
    /// Total tokens (`input_tokens + output_tokens`).
    #[must_use]
    pub const fn total_tokens(self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
}

/// Terminal state of a durable gateway mark (ADR 0003 §5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MarkTerminal {
    /// Mark fsync'd before forwarding; upstream call still in flight.
    Open,
    /// Upstream call finished cleanly with wire-measured usage.
    Completed {
        /// Wire-measured usage.
        usage: MarkUsage,
        /// Whether any model output byte reached the node.
        delivered: bool,
    },
    /// Upstream returned a pre-output not-billed rejection (e.g. 400/401/403/404/422).
    Rejected {
        /// Upstream HTTP status code.
        status_code: u16,
        /// Rejection reason.
        reason: String,
    },
    /// Request never left the gateway after mark open (e.g. pre-send connection error).
    NotForwarded {
        /// Failure reason.
        reason: String,
    },
    /// Ambiguous outcome (transient 5xx, mid-stream cut, gateway crash/restart, DO alarm).
    Unknown {
        /// Reason the outcome is unknown (`gateway_lost`, `upstream_5xx`, `slice_revoked_cut`, `alarm_orphan_timeout`, etc.).
        reason: String,
        /// Whether any output byte may have reached the node.
        delivered: bool,
    },
}

impl MarkTerminal {
    /// Whether this mark counts as having possibly delivered model output to the node.
    #[must_use]
    pub const fn delivered(&self) -> bool {
        match self {
            Self::Open => true,
            Self::Completed { delivered, .. } | Self::Unknown { delivered, .. } => *delivered,
            Self::Rejected { .. } | Self::NotForwarded { .. } => false,
        }
    }

    /// Whether this mark poisons enclosing bounded scopes (`Unknown` or unsettled `Open`).
    #[must_use]
    pub const fn is_unknown_usage(&self) -> bool {
        matches!(self, Self::Unknown { .. })
    }
}

/// Durable gateway mark row (`(gateway_generation, mark_seq)` is idempotent on adoption).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MarkRecord {
    /// Monotonic gateway restart generation.
    pub gateway_generation: u64,
    /// Monotonic mark sequence within `gateway_generation`.
    pub mark_seq: u64,
    /// Owning slice ID.
    pub slice_id: String,
    /// Owning attempt ID.
    pub attempt_id: String,
    /// Declared model ID used for this request.
    pub model: String,
    /// Model wire protocol.
    pub protocol: ModelProtocol,
    /// Unix epoch ms when mark was fsync'd before forwarding.
    pub opened_at_unix_ms: u64,
    /// Unix epoch ms when terminal state was committed (`None` while `Open`).
    pub closed_at_unix_ms: Option<u64>,
    /// Current or final mark state.
    pub terminal: MarkTerminal,
}

/// Control-plane slice revocation request (`POST /control/v1/slices/{id}/revoke`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SliceRevokeRequest {
    /// Reason recorded on any active `Open` mark cut during revocation.
    pub reason: String,
}

/// Response to `SliceRevoke` returning every mark of the now-closed slice (`SliceClosed`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SliceClosedResponse {
    /// Gateway generation answering `SliceClosed`.
    pub gateway_generation: u64,
    /// Closed slice identifier.
    pub slice_id: String,
    /// Every mark ever opened on this slice, with its terminal state.
    pub marks: Vec<MarkRecord>,
    /// Total known tokens consumed on this slice.
    pub total_tokens_used: u64,
    /// Total known micro-USD consumed on this slice.
    pub total_cost_micros_used: u64,
    /// Unspent token grant returned to enclosing scopes.
    pub unspent_tokens_returned: u64,
    /// Unspent cost grant returned to enclosing scopes.
    pub unspent_cost_micros_returned: u64,
    /// Whether any mark in this slice ended `Unknown`.
    pub has_unknown_usage: bool,
}

/// Control-plane node revocation mirror push (`POST /control/v1/revocations`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NodeRevocationSyncRequest {
    /// Revoked node ULID.
    pub node_id: String,
    /// Revoked node's Ed25519 public key (64 lowercase hex chars).
    pub node_public_key_hex: String,
    /// Unix epoch ms when revocation committed on `kata-control`.
    pub revoked_at_unix_ms: u64,
    /// Monotonic admission sequence from `kata-control`'s `admission.db` (ADR 0003 §2).
    #[serde(default)]
    pub admission_seq: u64,
}

/// One admitted node entry stored in the gateway's admission mirror (ADR 0003 §2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MirroredAdmittedNode {
    /// Stable node ULID.
    pub node_id: String,
    /// Operator-chosen node name.
    pub node_name: String,
    /// Node Ed25519 verifying key (64 lowercase hex chars).
    pub public_key_hex: String,
    /// Granted execution slot capacity.
    pub slots: u32,
    /// Unix epoch ms when admitted.
    pub admitted_at_unix_ms: u64,
}

/// One revoked node entry stored in the gateway's admission mirror (ADR 0003 §2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct MirroredRevocation {
    /// Revoked node ULID.
    pub node_id: String,
    /// Operator-chosen node name (may be empty for legacy single-revocation pushes).
    #[serde(default)]
    pub node_name: String,
    /// Revoked node Ed25519 verifying key (64 lowercase hex chars).
    pub public_key_hex: String,
    /// Unix epoch ms when revocation committed on `kata-control`.
    pub revoked_at_unix_ms: u64,
    /// Unix epoch ms when mirrored on the gateway.
    pub mirrored_at_unix_ms: u64,
}

/// Full admission + revocation mirror snapshot returned by `GET /control/v1/admission-mirror`
/// and attached to `AdmissionRolledBack` (ADR 0003 §2 & `Restore.tla`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdmissionMirrorSnapshot {
    /// Monotonic admission sequence mirrored by the gateway.
    pub admission_seq: u64,
    /// All currently admitted nodes as of `admission_seq`.
    pub admitted_nodes: Vec<MirroredAdmittedNode>,
    /// All permanently revoked nodes as of `admission_seq`.
    pub revoked_nodes: Vec<MirroredRevocation>,
}

/// Control-plane push synchronizing its full admission state to the gateway mirror
/// (`POST /control/v1/admission-mirror`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdmissionMirrorSyncRequest {
    /// Control-plane monotonic admission sequence.
    pub admission_seq: u64,
    /// All currently admitted nodes.
    pub admitted_nodes: Vec<MirroredAdmittedNode>,
    /// All revoked nodes.
    pub revoked_nodes: Vec<MirroredRevocation>,
}

/// Outcome of `POST /control/v1/admission-mirror` (ADR 0003 §2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AdmissionMirrorSyncResponse {
    /// Gateway mirror accepted and persisted `admission_seq` (`req.admission_seq >= mirror.admission_seq`).
    Accepted {
        /// New mirrored sequence.
        admission_seq: u64,
        /// Answering gateway generation.
        gateway_generation: u64,
        /// Unix epoch ms when synced.
        synced_at_unix_ms: u64,
    },
    /// Control plane presented an `admission_seq` strictly behind the gateway mirror
    /// (rolled-back `admission.db` after restore): control plane MUST adopt `mirror`
    /// before accepting any `Hello` or admission write!
    AdmissionRolledBack {
        /// Newer mirror snapshot held by the gateway.
        mirror: AdmissionMirrorSnapshot,
    },
}

/// Receipt proving the gateway mirror now holds a node revocation (feeds M0 F4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NodeRevocationSyncResponse {
    /// Echoed revoked node ULID.
    pub node_id: String,
    /// Echoed revoked public key hex.
    pub node_public_key_hex: String,
    /// Gateway generation holding the revocation.
    pub gateway_generation: u64,
    /// Unix epoch ms when durably mirrored.
    pub mirrored_at_unix_ms: u64,
}

/// Single-refresher OAuth token refresh lease request (`POST /control/v1/oauth/lock`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OAuthRefreshLockRequest {
    /// Provider key (e.g. `"openai_chatgpt"`).
    pub provider: String,
    /// Unique holder token attempting to refresh.
    pub holder_id: String,
    /// Lease duration in milliseconds.
    pub ttl_ms: u64,
}

/// Single-refresher OAuth lock outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OAuthRefreshLockResponse {
    /// `true` if `holder_id` now holds the exclusive refresh lease.
    pub acquired: bool,
    /// Current lease holder ID.
    pub current_holder_id: String,
    /// Unix epoch ms when the current lease expires.
    pub expires_at_unix_ms: u64,
}

/// Control-plane OAuth credential upsert request (`POST /control/v1/oauth/credentials`).
/// Never logged or returned in status responses.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OAuthCredentialUpsertRequest {
    /// OAuth provider mode (`"claude_oauth"`, `"chat_gpt_oauth"`, or `"google_oauth"`).
    pub provider: String,
    /// Current OAuth access token.
    pub access_token: String,
    /// Rotating OAuth refresh token.
    pub refresh_token: String,
    /// Optional Unix epoch ms when `access_token` expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    /// Optional provider account UUID / ChatGPT account ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// Optional provider organization UUID (Claude).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    /// Granted OAuth scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Whether the ChatGPT account uses FedRAMP routing.
    #[serde(default)]
    pub fedramp: bool,
    /// Optional Google Cloud / Antigravity project ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

impl std::fmt::Debug for OAuthCredentialUpsertRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthCredentialUpsertRequest")
            .field("provider", &self.provider)
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field("account_id", &self.account_id)
            .field("organization_id", &self.organization_id)
            .field("scopes", &self.scopes)
            .field("fedramp", &self.fedramp)
            .field("project", &self.project)
            .finish()
    }
}

/// Safe metadata-only OAuth credential status returned by
/// `GET /control/v1/oauth/credentials` (never exposes token material).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OAuthCredentialStatus {
    /// OAuth provider mode (`"claude_oauth"`, `"chat_gpt_oauth"`, or `"google_oauth"`).
    pub provider: String,
    /// Monotonic revision counter bumped on every upsert or token rotation.
    pub revision: u64,
    /// Optional Unix epoch ms when the current access token expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    /// Whether a non-empty refresh token is stored.
    pub has_refresh_token: bool,
    /// Optional account ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// Optional organization ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    /// Unix epoch ms when this credential row was last updated.
    pub updated_at_unix_ms: u64,
}

/// Signed WebSocket upgrade envelope encoded inside
/// `Authorization: Bearer kata-ws-v1.<base64url(json)>` when a WebSocket client
/// cannot attach custom `x-kata-node-*` headers directly (zero provider secrets).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WsAuthEnvelope {
    /// Admitted node's Ed25519 verifying key (64 lowercase hex chars).
    pub node_public_key_hex: String,
    /// Ed25519 signature hex over `node_request_signing_bytes("GET", "/v1/responses", ..., EMPTY_BODY_SHA256_HEX)`.
    pub signature_hex: String,
    /// Unix epoch ms timestamp covered by the signature.
    pub timestamp_ms: u64,
    /// Control-granted spend slice ID.
    pub slice_id: String,
    /// Attempt ID bound to `slice_id`.
    pub attempt_id: String,
    /// Active node incarnation bound to `slice_id`.
    pub node_incarnation: u64,
    /// Optional login mode asserted by the node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_mode: Option<LoginMode>,
}

/// Effect verdict for a closed slice per ADR 0003 §5's settlement table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SliceEffectVerdict {
    /// No model output reached the node: safe to re-run as a fresh attempt.
    ProvenNotPerformed,
    /// Model output reached the node AND the node reported a concrete outcome.
    OutcomeReported,
    /// Model output may have reached the node with no reported outcome: never auto-re-run.
    ProvenAmbiguous,
}

/// Pure settlement function implementing ADR 0003 §5's closed-slice verdict table.
#[must_use]
pub fn evaluate_slice_effect_verdict(
    marks: &[MarkRecord],
    node_reported_outcome: bool,
) -> SliceEffectVerdict {
    let any_delivered = marks.iter().any(|m| m.terminal.delivered());
    if !any_delivered {
        SliceEffectVerdict::ProvenNotPerformed
    } else if node_reported_outcome {
        SliceEffectVerdict::OutcomeReported
    } else {
        SliceEffectVerdict::ProvenAmbiguous
    }
}

/// Build the canonical Ed25519 signing preimage shared byte-for-byte between
/// Rust nodes (`kata-crypto`) and Cloudflare Workers (`crypto.subtle`).
#[must_use]
pub fn node_request_signing_bytes(
    method: &str,
    canonical_path: &str,
    slice_id: &str,
    attempt_id: &str,
    node_incarnation: u64,
    timestamp_ms: u64,
    body_sha256_hex: &str,
) -> Vec<u8> {
    format!(
        "{GATEWAY_NODE_AUTH_DOMAIN}{method}\n{canonical_path}\n{slice_id}\n{attempt_id}\n{node_incarnation}\n{timestamp_ms}\n{body_sha256_hex}"
    )
    .into_bytes()
}

/// Typed contract-level error.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum GatewayContractError {
    /// Gateway refused the request with a typed ADR 0003 §5 code.
    #[error("gateway refused ({code:?}): {message}")]
    Refused {
        /// Machine-readable refusal code.
        code: GatewayRefusalCode,
        /// Human-readable message.
        message: String,
        /// Whether retrying is allowed (`false` for `Unknown`).
        should_retry: bool,
    },
    /// Storage or transport error.
    #[error("gateway unavailable: {0}")]
    Unavailable(String),
}

/// Export the deterministic `schemars` JSON Schema bundle for ALL gateway wire
/// types (single source of truth verified against `cloudflare/generated/gateway-schemas.json`).
#[must_use]
pub fn export_gateway_schemas() -> serde_json::Value {
    let mut schemas: BTreeMap<&'static str, serde_json::Value> = BTreeMap::new();
    macro_rules! add_schema {
        ($ty:ty) => {
            schemas.insert(
                stringify!($ty),
                serde_json::to_value(schemars::schema_for!($ty))
                    .expect("schemars RootSchema always serializes to JSON"),
            );
        };
    }

    add_schema!(AdmissionMirrorSnapshot);
    add_schema!(AdmissionMirrorSyncRequest);
    add_schema!(AdmissionMirrorSyncResponse);
    add_schema!(GatewayErrorBody);
    add_schema!(GatewayRefusalCode);
    add_schema!(LoginMode);
    add_schema!(MarkRecord);
    add_schema!(MarkTerminal);
    add_schema!(MarkUsage);
    add_schema!(MirroredAdmittedNode);
    add_schema!(MirroredRevocation);
    add_schema!(ModelPricingRate);
    add_schema!(ModelProtocol);
    add_schema!(NodeRevocationSyncRequest);
    add_schema!(NodeRevocationSyncResponse);
    add_schema!(OAuthCredentialStatus);
    add_schema!(OAuthCredentialUpsertRequest);
    add_schema!(OAuthRefreshLockRequest);
    add_schema!(OAuthRefreshLockResponse);
    add_schema!(ScopeBound);
    add_schema!(SliceClosedResponse);
    add_schema!(SliceEffectVerdict);
    add_schema!(SliceGrantRequest);
    add_schema!(SliceGrantResponse);
    add_schema!(SliceRefillRequest);
    add_schema!(SliceRevokeRequest);
    add_schema!(WsAuthEnvelope);

    serde_json::json!({
        "protocol_version": GATEWAY_PROTOCOL_VERSION,
        "schemas": schemas,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_effect_verdict_matches_adr_0003_section_5_table() {
        let mk = |seq: u64, terminal: MarkTerminal| MarkRecord {
            gateway_generation: 1,
            mark_seq: seq,
            slice_id: "sl-1".to_owned(),
            attempt_id: "att-1".to_owned(),
            model: "claude-sonnet".to_owned(),
            protocol: ModelProtocol::AnthropicMessages,
            opened_at_unix_ms: 1000,
            closed_at_unix_ms: Some(1100),
            terminal,
        };

        // Empty or pre-output only (Rejected / NotForwarded / Unknown{delivered: false}) -> ProvenNotPerformed.
        assert_eq!(
            evaluate_slice_effect_verdict(&[], false),
            SliceEffectVerdict::ProvenNotPerformed
        );
        assert_eq!(
            evaluate_slice_effect_verdict(
                &[
                    mk(
                        1,
                        MarkTerminal::Rejected {
                            status_code: 400,
                            reason: "bad request".to_owned()
                        }
                    ),
                    mk(
                        2,
                        MarkTerminal::Unknown {
                            reason: "upstream_502_pre_output".to_owned(),
                            delivered: false
                        }
                    ),
                ],
                false
            ),
            SliceEffectVerdict::ProvenNotPerformed
        );

        // Delivered output without node outcome -> ProvenAmbiguous; with outcome -> OutcomeReported.
        let delivered = vec![mk(
            3,
            MarkTerminal::Completed {
                usage: MarkUsage {
                    input_tokens: 100,
                    output_tokens: 50,
                    cache_read_tokens: 0,
                    cache_creation_tokens: 0,
                    cost_micros: Some(500),
                },
                delivered: true,
            },
        )];
        assert_eq!(
            evaluate_slice_effect_verdict(&delivered, false),
            SliceEffectVerdict::ProvenAmbiguous
        );
        assert_eq!(
            evaluate_slice_effect_verdict(&delivered, true),
            SliceEffectVerdict::OutcomeReported
        );
    }

    #[test]
    fn signing_preimage_and_schema_export_are_deterministic() {
        let a =
            node_request_signing_bytes("POST", "/v1/messages", "s1", "a1", 2, 12345, "deadbeef");
        let b =
            node_request_signing_bytes("POST", "/v1/messages", "s1", "a1", 2, 12345, "deadbeef");
        assert_eq!(a, b);
        assert!(a.starts_with(GATEWAY_NODE_AUTH_DOMAIN.as_bytes()));

        let bundle = export_gateway_schemas();
        assert_eq!(bundle["protocol_version"], GATEWAY_PROTOCOL_VERSION);
        let schemas = bundle["schemas"].as_object().unwrap();
        assert_eq!(schemas.len(), 27);
        assert!(schemas.contains_key("SliceGrantRequest"));
        assert!(schemas.contains_key("MarkRecord"));
        assert!(schemas.contains_key("GatewayRefusalCode"));
        assert!(schemas.contains_key("AdmissionMirrorSnapshot"));
        assert!(schemas.contains_key("ModelPricingRate"));
        assert!(schemas.contains_key("OAuthCredentialUpsertRequest"));
        assert!(schemas.contains_key("OAuthCredentialStatus"));
        assert!(schemas.contains_key("WsAuthEnvelope"));
    }

    #[test]
    fn cf_access_auth_enforces_owner_only_files_redaction_and_completeness() {
        let auth = CfAccessAuth::new("  cid-123  ", "  sec-super-secret \n").unwrap();
        assert_eq!(auth.client_id, "cid-123");
        assert_eq!(auth.client_secret, "sec-super-secret");
        let dbg = format!("{auth:?}");
        assert!(dbg.contains("cid-123"));
        assert!(!dbg.contains("sec-super-secret"));

        assert!(CfAccessAuth::new("", "sec").is_err());
        assert!(CfAccessAuth::new("cid", "   ").is_err());
        assert!(CfAccessAuth::new("cid\r\nX", "sec").is_err());
        assert!(CfAccessAuth::new("cid", "sec\nbad").is_err());

        // `resolve_optional` refuses partial or ambiguous inputs.
        assert_eq!(
            CfAccessAuth::resolve_optional(None, None, None).unwrap(),
            None
        );
        assert!(CfAccessAuth::resolve_optional(Some("cid"), None, None).is_err());
        assert!(CfAccessAuth::resolve_optional(None, None, Some("sec")).is_err());

        let dir = std::env::temp_dir().join(format!(
            "kata-cf-access-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let secret_path = dir.join("access.secret");
        std::fs::write(&secret_path, "file-secret-value\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            // Group/world readable -> refused.
            std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(CfAccessAuth::from_id_and_secret_file("cid-f", &secret_path).is_err());
            // Owner-only 0600 -> accepted.
            std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let loaded = CfAccessAuth::resolve_optional(Some("cid-f"), Some(&secret_path), None)
                .unwrap()
                .expect("loaded auth");
            assert_eq!(loaded.client_secret, "file-secret-value");
            // Both file and inline secret -> refused.
            assert!(
                CfAccessAuth::resolve_optional(Some("cid-f"), Some(&secret_path), Some("inline"))
                    .is_err()
            );
            // Symlink -> refused.
            let link_path = dir.join("access.link");
            std::os::unix::fs::symlink(&secret_path, &link_path).unwrap();
            assert!(CfAccessAuth::from_id_and_secret_file("cid-f", &link_path).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
