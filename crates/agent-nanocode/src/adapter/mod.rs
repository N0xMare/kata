//! The nanocode adapter: kata's `AgentAdapter` for all three harness kinds:
//! [`AdapterKind::NanocodeOpenai`], [`AdapterKind::NanocodeAnthropic`], and
//! [`AdapterKind::NanocodeAntigravity`].
//!
//! # Where everything runs
//!
//! nanocode's agent loop runs HERE, in the process hosting the worker, and its
//! model connections leave from this process. The `InteractiveProcess` the worker
//! hands [`NanocodeAdapter::open`] is `kata-toolhost`, the
//! capsule's init, and every tool the model calls reaches it as a frame
//! (`seam.rs` over `toolhost_client.rs`). The adapter builds no `Command` and
//! names no host path; `crates/agent/tests/adapter_contract.rs` reads these
//! files.
//!
//! # What this adapter refuses, by name
//!
//! Every refusal is pre-watermark (`TurnOutcome::Refused`, nothing issued):
//! * `toolhost_absent` — the capsule's init stated no `Hello`;
//! * `toolhost_mismatch` — its `Hello` names another protocol or source digest;
//! * `credential_unavailable` — the prompt carries no harness credential of
//!   this kind's provider;
//! * `agent_effort_unsupported` — a declared effort nanocode does not name;
//! * `harness_tool_set_mismatch` — the host tool set is not exactly kata's, or
//!   carries a dynamic or attachable provider;
//! * `agent_model_undeclared` — the prompt names no model, and nanocode's own
//!   default is never chosen;
//! * `project_instructions_unreadable` — `/work/AGENTS.md` exists and is not
//!   readable as text (a toolhost `FileError`, or not UTF-8);
//! * `workspace_unreadable` — the Anthropic kind could not read whether
//!   `/work/.git` exists (a toolhost `FileError` other than `EISDIR`), which its
//!   environment states to the model;
//! * `harness_build_failed` — nanocode refused the configuration;
//! * `model_unreachable` — the turn failed before any Generation attempt;
//! * `toolhost_lost` — the toolhost broke before any Generation attempt;
//! * `one_turn_per_session` — one kata attempt is one nanocode turn.
//!
//! # Code Mode limits
//!
//! nanocode's Code Mode evaluates model-authored JavaScript in djs, through the
//! vendored engine crate, in an interpreter process of its own per cell
//! (`kata_code_mode_host`). Its memory, thread-stack, per-cell wall-time and
//! per-cell output limits and the live-host cap ([`crate::CODE_MODE_LIMITS`])
//! are process-global,
//! so the worker installs them once at start through
//! [`crate::install_code_mode_limits`], not per turn; this adapter installs
//! nothing. A limit hit ends that cell with an error the model reads, and the turn
//! goes on, within what [`crate::CODE_MODE_LIMITS`] states the wall limit can
//! interrupt (`tests/code_mode_through_adapter.rs`,
//! `tests/code_mode_wall_through_adapter.rs`). A session opened in a process that
//! never ran the installer evaluates its cells unbounded.

use kata_agent::adapter::{
    AgentAdapter, AgentSession, AttemptScope, InteractiveProcess, OpenRefusal,
};
use kata_types::agent::AdapterKind;

use std::sync::Arc;

pub(crate) mod events;
pub(crate) mod platform;
pub(crate) mod relay;
pub(crate) mod seam;
pub(crate) mod session;
pub(crate) mod toolhost_client;
pub(crate) mod wire;

pub use session::NanocodeSession;

pub(crate) use seam::{ANTIGRAVITY_APP_DATA, WORKSPACE, host_tool_definitions};
#[cfg(test)]
pub(crate) use session::BYPASS_STEERS;
pub(crate) use session::{
    CAPSULE_SHELL, CAPSULE_STATEMENT, PLATFORM, TIMEZONE, removed_system_blocks,
};

/// Credential-free Model Gateway configuration for a remote `kata-node`
/// (ADR 0003 §5, ADR 0005 Layer 4).
///
/// Holds ZERO provider API keys or OAuth tokens — only the gateway URL,
/// slice/attempt fence, and the node's own Ed25519 signing key. The gateway
/// Outcome of an automatic `SliceRefillRequest` sent to `kata-control` when a
/// Model Gateway slice chunk is exhausted or crosses low-water (ADR 0003 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayRefillOutcome {
    /// Additional chunk was escrowed and granted on the Model Gateway.
    Refilled {
        added_tokens: u64,
        added_cost_micros: u64,
    },
    /// Enclosing bounded scope is exhausted (no sibling escrow left to return).
    Exhausted { reason: String },
    /// Enclosing bounded scope is frozen by an `Unknown` mark, `unclosed`, or `lost` slice.
    Frozen { reason: String },
    /// Slice is closed, unknown, expired, or session terminated.
    Fenced { reason: String },
}

/// Callback implemented by `kata-worker` over the remote node WebSocket session
/// to request a `SliceRefill` from `kata-control` (works identically across
/// Topology A Linux `kata-gateway` and Topology B Cloudflare `gateway/`).
#[async_trait::async_trait]
pub trait SliceRefillRequester: Send + Sync {
    /// Request an additional escrowed chunk for `(slice_id, attempt_id)`.
    async fn request_refill(&self, slice_id: &str, attempt_id: &str) -> GatewayRefillOutcome;
}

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

/// The credential the worker loads for a harness turn, carried to the adapter
/// in a [`kata_types::agent::HarnessCredential`]. The worker builds it before
/// the container launches; the adapter refuses `credential_unavailable` when the
/// carrier holds anything else, or the other provider's arm.
#[derive(Clone)]
pub enum HarnessAuth {
    /// nanocode's OpenAI auth: an API key, or kata's own ChatGPT login source.
    OpenAi(nanocode_backend_codex::client::OpenAiAuth),
    /// An Anthropic API key.
    AnthropicApiKey(String),
    /// nanocode's Claude subscription auth (OAuth refreshable token source).
    AnthropicSubscription(Arc<dyn nanocode_backend_claude::ClaudeAuthProvider>),
    /// A Google API key, Vertex AI OAuth access token, Vertex Express key, or
    /// Antigravity gateway bearer token.
    GoogleApiKey(String),
    /// nanocode's Antigravity subscription auth (Google OAuth refreshable token source).
    GoogleAntigravity(nanocode_backend_antigravity::SubscriptionAuth),
    /// nanocode's Google AI Plan auth (Google OAuth + DPoP refreshable token source).
    GoogleAiPlan(nanocode_backend_antigravity::PlanAuth),
    /// Credential-free remote Model Gateway (Linux `kata-gateway` or `cloudflare/gateway/`).
    Gateway(Box<GatewayAuthConfig>),
}

impl HarnessAuth {
    /// Construct a credential-free Model Gateway carrier.
    #[must_use]
    pub fn gateway(config: GatewayAuthConfig) -> Self {
        Self::Gateway(Box::new(config))
    }

    /// An API key for `kind`'s provider: the carrier of an `env:<VAR>`
    /// credential, which the worker builds before the container launches.
    #[must_use]
    pub fn api_key(kind: AdapterKind, key: String) -> Self {
        match kind {
            AdapterKind::NanocodeOpenai => {
                Self::OpenAi(nanocode_backend_codex::client::OpenAiAuth::api_key(key))
            }
            AdapterKind::NanocodeAnthropic => Self::AnthropicApiKey(key),
            AdapterKind::NanocodeAntigravity => Self::GoogleApiKey(key),
        }
    }

    /// Whether nanocode's model clients can send `key`: each sends an API key
    /// as an HTTP header value (the Anthropic client's `x-api-key`, built by
    /// `http::HeaderValue::from_str` in `ClaudeClient::post`; the OpenAI
    /// client's `Authorization: Bearer <key>`, built by reqwest's
    /// `RequestBuilder::bearer_auth`), and `http`'s `HeaderValue` refuses
    /// exactly a value holding a byte below 0x20 other than a horizontal tab,
    /// or 0x7F. Such a key fails the turn's first model request before it is
    /// sent, so the worker refuses it before the container. An empty key, or
    /// one with spaces, is a header value: the provider answers it.
    #[must_use]
    pub fn is_sendable_api_key(key: &str) -> bool {
        reqwest::header::HeaderValue::from_str(key).is_ok()
    }
}

impl std::fmt::Debug for HarnessAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::OpenAi(_) => "HarnessAuth::OpenAi(<redacted>)",
            Self::AnthropicApiKey(_) => "HarnessAuth::AnthropicApiKey(<redacted>)",
            Self::AnthropicSubscription(_) => "HarnessAuth::AnthropicSubscription(<redacted>)",
            Self::GoogleApiKey(_) => "HarnessAuth::GoogleApiKey(<redacted>)",
            Self::GoogleAntigravity(_) => "HarnessAuth::GoogleAntigravity(<redacted>)",
            Self::GoogleAiPlan(_) => "HarnessAuth::GoogleAiPlan(<redacted>)",
            Self::Gateway(_) => "HarnessAuth::Gateway(<redacted>)",
        })
    }
}

/// Where a session's model client connects. Production uses nanocode's own
/// provider endpoints; only `test-support` can point it elsewhere.
#[derive(Clone, Debug, Default)]
pub(crate) struct Endpoint {
    #[cfg(feature = "test-support")]
    pub(crate) test: Option<TestEndpoint>,
}

/// A mock provider endpoint. Test support only: no production config key names
/// a model endpoint.
#[cfg(feature = "test-support")]
#[derive(Clone, Debug)]
pub struct TestEndpoint {
    /// The Responses API base URL (`…/v1`), or the Messages URL for the
    /// Anthropic kind.
    pub url: String,
    /// The Responses WebSocket URL; `None` runs the HTTPS transport.
    pub websocket_url: Option<String>,
}

/// The adapter for one harness kind. Stateless: a session holds the turn.
#[derive(Debug)]
pub struct NanocodeAdapter {
    kind: AdapterKind,
    endpoint: Endpoint,
}

impl NanocodeAdapter {
    /// The OpenAI Responses kind.
    #[must_use]
    pub fn openai() -> Self {
        Self {
            kind: AdapterKind::NanocodeOpenai,
            endpoint: Endpoint::default(),
        }
    }

    /// The Anthropic Messages kind.
    #[must_use]
    pub fn anthropic() -> Self {
        Self {
            kind: AdapterKind::NanocodeAnthropic,
            endpoint: Endpoint::default(),
        }
    }

    /// The Google Gemini / Vertex AI / Antigravity kind.
    #[must_use]
    pub fn antigravity() -> Self {
        Self {
            kind: AdapterKind::NanocodeAntigravity,
            endpoint: Endpoint::default(),
        }
    }

    /// Point every session at a mock provider.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: TestEndpoint) -> Self {
        self.endpoint.test = Some(endpoint);
        self
    }
}

impl AgentAdapter for NanocodeAdapter {
    fn kind(&self) -> AdapterKind {
        self.kind
    }

    /// Takes the toolhost's stdin and stdout (its stderr stays with the worker,
    /// which drains it into the capture spool) and checks the scope maps
    /// `/work`. Performs no model call and reads no frame: the handshake is the
    /// start of `prompt`.
    fn open(
        &self,
        scope: AttemptScope,
        mut process: Box<dyn InteractiveProcess>,
    ) -> Result<Box<dyn AgentSession>, OpenRefusal> {
        if !scope
            .guest_paths()
            .any(|path| path.as_str() == seam::WORKSPACE)
        {
            return Err(OpenRefusal::Scope {
                reason: format!(
                    "a nanocode turn needs the capsule's `{}` mapping, and this scope has none",
                    seam::WORKSPACE
                ),
            });
        }
        let stdin = process
            .take_stdin()
            .ok_or(OpenRefusal::StreamUnavailable { stream: "stdin" })?;
        let stdout = process
            .take_stdout()
            .ok_or(OpenRefusal::StreamUnavailable { stream: "stdout" })?;
        Ok(Box::new(NanocodeSession::new(
            self.kind,
            self.endpoint.clone(),
            scope,
            process,
            stdin,
            stdout,
        )))
    }
}

#[cfg(test)]
mod tests {
    use kata_types::agent::AdapterKind;

    use super::HarnessAuth;

    /// **A harness credential's `Debug` names its arm and never its key.** All a
    /// `{:?}` of the carrier (a log field, a panic message) may learn is which
    /// provider's credential it is.
    ///
    /// **Would red if:** the impl printed the key (a derived `Debug`), or
    /// printed nothing at all (the nightly mutation sample's `fmt ->
    /// Ok(Default::default())` survivor: an empty rendering that hides the arm).
    #[test]
    fn a_harness_credential_debug_names_its_arm_and_never_its_key() {
        let key = "sk-kata-redaction-probe-0123456789";
        for (auth, arm) in [
            (
                HarnessAuth::api_key(AdapterKind::NanocodeOpenai, key.to_owned()),
                "HarnessAuth::OpenAi(<redacted>)",
            ),
            (
                HarnessAuth::api_key(AdapterKind::NanocodeAnthropic, key.to_owned()),
                "HarnessAuth::AnthropicApiKey(<redacted>)",
            ),
            (
                HarnessAuth::api_key(AdapterKind::NanocodeAntigravity, key.to_owned()),
                "HarnessAuth::GoogleApiKey(<redacted>)",
            ),
            (
                HarnessAuth::gateway(super::GatewayAuthConfig {
                    base_url: "https://gw.example.test".to_owned(),
                    slice_id: "sl-1".to_owned(),
                    attempt_id: "att-1".to_owned(),
                    node_incarnation: 1,
                    login_mode: kata_gateway_contract::LoginMode::ApiKey,
                    node_signing_key: kata_crypto::SigningKey::from_seed([7u8; 32]),
                    refill_requester: None,
                    cf_access: Some(
                        kata_gateway_contract::CfAccessAuth::new("cid-1", key).unwrap(),
                    ),
                    use_websocket: false,
                }),
                "HarnessAuth::Gateway(<redacted>)",
            ),
        ] {
            for rendered in [format!("{auth:?}"), format!("{auth:#?}")] {
                assert_eq!(rendered, arm);
                assert!(!rendered.contains(key), "{rendered}");
            }
        }
    }

    #[test]
    fn gateway_auth_config_signs_ed25519_headers_without_any_provider_key() {
        let sk = kata_crypto::SigningKey::from_seed([9u8; 32]);
        let cfg = super::GatewayAuthConfig {
            base_url: "https://gw.example.test".to_owned(),
            slice_id: "sl-42".to_owned(),
            attempt_id: "att-42".to_owned(),
            node_incarnation: 3,
            login_mode: kata_gateway_contract::LoginMode::ApiKey,
            node_signing_key: sk.clone(),
            refill_requester: None,
            cf_access: None,
            use_websocket: false,
        };
        let body = br#"{"model":"claude-sonnet-4"}"#;
        let headers = cfg.sign_request_headers("/v1/messages", body, 1_700_000_000_000);
        let sig_hex = headers
            .iter()
            .find(|(k, _)| *k == kata_gateway_contract::HEADER_NODE_SIG)
            .map(|(_, v)| v.as_str())
            .expect("signature header present");
        let sig_bytes: [u8; 64] = hex::decode(sig_hex).unwrap().try_into().unwrap();
        let body_sha = {
            use sha2::Digest as _;
            hex::encode(sha2::Sha256::digest(body))
        };
        let preimage = kata_gateway_contract::node_request_signing_bytes(
            "POST",
            "/v1/messages",
            "sl-42",
            "att-42",
            3,
            1_700_000_000_000,
            &body_sha,
        );
        sk.verifying_key()
            .verify(&preimage, &kata_crypto::Signature::from_bytes(sig_bytes))
            .expect("Ed25519 gateway header signature must verify");
        assert!(format!("{cfg:?}").contains("<redacted>"));
    }
}
