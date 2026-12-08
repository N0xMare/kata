//! The wire between `kata-worker` and in-capsule `kata-harness` (ADR 0003
//! Stage S4).
//!
//! `kata-harness` runs inside the attempt's capsule as a child of
//! `kata-toolhost` with an empty environment and ZERO credentials. Every model
//! HTTP request and WebSocket frame leaves the capsule through this protocol,
//! carried as opaque [`Chunk`]s inside toolhost protocol v3
//! `WorkerFrame::Harness` / `ToolhostFrame::Harness` frames, and `kata-worker`
//! relays them upstream (injecting either Ed25519 gateway headers or local
//! host-side credentials).
//!
//! # Framing and strictness
//!
//! Frames reuse `kata_toolhost_protocol`'s length-prefixed JSON framing
//! (`[u32 BE body length][UTF-8 JSON]`, [`MAX_FRAME_BYTES`] = 8 MiB), sliced
//! into `<= MAX_CHUNK_BYTES` (64 KiB) [`Chunk`]s by [`stream::encode_harness_frame_chunks`]
//! and reassembled incrementally by [`stream::HarnessFrameDecoder`].
//!
//! Every frame type carries `#[serde(deny_unknown_fields)]`, adjacently tagged
//! envelopes (`{"kind": ..., "frame": ...}`), and `required_option` on every
//! `Option` field so an absent key is never silently decoded as `None`.

#![forbid(unsafe_code)]

use kata_types::agent::{AdapterKind, AgentProviderConfig, SessionEvidenceEvent};
use kata_types::cache::TokenUsage;
use kata_types::effect::ProviderFailureClass;
use serde::{Deserialize, Deserializer, Serialize};
use smol_str::SmolStr;

pub use kata_toolhost_protocol::{
    Chunk, ChunkTooLarge, FRAME_HEADER_BYTES, FrameError, MAX_CHUNK_BYTES, MAX_FRAME_BYTES,
    body_len, decode_frame, encode_frame, read_frame, write_frame,
};

pub mod stream;

pub use stream::{HarnessFrameDecoder, encode_harness_frame_chunks};

/// The harness wire protocol number: frame shapes and their meaning.
pub const HARNESS_PROTOCOL_VERSION: u32 = 1;

/// The blake3 hex digest of the in-tree harness source and pinned nanocode
/// revision as this build compiled it (`build.rs` names the roots and encoding).
pub const HARNESS_SOURCE_DIGEST: &str = env!("KATA_HARNESS_SOURCE_DIGEST");

/// The executor-term property value for this build's `kata-harness`.
pub fn harness_term_value() -> String {
    format!("kata-harness/{HARNESS_PROTOCOL_VERSION}/{HARNESS_SOURCE_DIGEST}")
}

/// The harness's opening statement of what it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessHello {
    pub protocol: u32,
    pub source_digest: String,
}

impl HarnessHello {
    /// The hello this build's harness sends.
    pub fn current() -> Self {
        Self {
            protocol: HARNESS_PROTOCOL_VERSION,
            source_digest: HARNESS_SOURCE_DIGEST.to_owned(),
        }
    }

    /// Admit the hello only if it states this build's protocol and source digest.
    ///
    /// Checks protocol first: a protocol mismatch is the more specific
    /// statement of why following frames cannot be decoded.
    pub fn check(&self) -> Result<(), HarnessMismatch> {
        let Self {
            protocol,
            source_digest,
        } = self;
        if *protocol != HARNESS_PROTOCOL_VERSION {
            return Err(HarnessMismatch::Protocol {
                stated: *protocol,
                expected: HARNESS_PROTOCOL_VERSION,
            });
        }
        if source_digest != HARNESS_SOURCE_DIGEST {
            return Err(HarnessMismatch::SourceDigest {
                stated: source_digest.clone(),
                expected: HARNESS_SOURCE_DIGEST,
            });
        }
        Ok(())
    }
}

/// A [`HarnessHello`] that does not match this build's harness.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HarnessMismatch {
    #[error("harness_mismatch: the harness speaks protocol {stated}, this build speaks {expected}")]
    Protocol { stated: u32, expected: u32 },
    #[error(
        "harness_mismatch: the harness was built from source {stated}, this build from \
         {expected}; a stale or foreign kata-harness is refused before any turn frame"
    )]
    SourceDigest {
        stated: String,
        expected: &'static str,
    },
}

/// Protocol shape `kata-harness` builds its model client for — carries ZERO
/// credentials, ZERO URLs, and ZERO API keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTransportMode {
    /// OpenAI Responses API over HTTPS (API key or Model Gateway).
    OpenAiResponsesHttp,
    /// OpenAI Responses API over WebSocket (direct or Model Gateway).
    OpenAiResponsesWebSocket,
    /// ChatGPT OAuth subscription Responses API over HTTPS.
    ChatGptSubscriptionHttp,
    /// ChatGPT OAuth subscription Responses API over WebSocket.
    ChatGptSubscriptionWebSocket,
    /// OpenAI-compatible Chat Completions (e.g. OpenRouter / Workers AI).
    OpenAiChatCompletions,
    /// Anthropic Messages API with API key (direct or Model Gateway).
    AnthropicMessagesApiKey,
    /// Anthropic Messages API with Claude OAuth subscription compatibility.
    AnthropicMessagesSubscription,
    /// Google Antigravity protocol (OAuth or Antigravity Gateway).
    GoogleAntigravity,
    /// Google Gemini API with API key (direct, Vertex Express, or custom base).
    GoogleGeminiApiKey,
    /// Google AI Plan (Interactions API).
    GoogleAiPlan,
}

/// Which upstream model protocol a relayed HTTP request speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayedProtocol {
    OpenAiResponses,
    OpenAiChatCompletions,
    AnthropicMessages,
    GoogleAntigravity,
    GoogleGemini,
    GoogleAiPlan,
}

/// Structured WebSocket connection failure relayed from `kata-worker` to
/// `kata-harness`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "frame",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WsConnectErrorKind {
    HandshakeRejected {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    },
    Transport {
        detail: String,
        reconnectable: bool,
    },
    Interrupted {
        detail: String,
    },
}

/// How the worker's progress emitter treats an observation inside its rate
/// window — 1:1 with `kata_agent::adapter::scope::ObservationClass`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireObservationClass {
    /// Streamed preview (e.g. `agent_message_chunk`) superseded by later
    /// observations of the same kind within one window.
    Stream,
    /// Lifecycle milestone emitted immediately without coalescing.
    Milestone,
}

/// What a turn may have issued before disconnecting — 1:1 with
/// `kata_agent::adapter::session::MayHaveIssued`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireMayHaveIssued {
    ModelTokens,
    ToolCall,
    PermissionGrant,
}

/// What a provider-failed turn is charged — 1:1 with
/// `kata_agent::adapter::session::FailedTurnCharge`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "frame",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WireFailedTurnCharge {
    Nothing,
    Metered { usage: TokenUsage },
    Unknown,
}

/// Wire representation of `kata_agent::adapter::session::TurnOutcome` — 100%
/// lossless across all five variants and every typed field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "frame",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WireTurnOutcome {
    Completed {
        response: String,
        #[serde(deserialize_with = "required_option")]
        usage: Option<TokenUsage>,
        #[serde(deserialize_with = "required_option")]
        model: Option<SmolStr>,
        response_exceeded: bool,
        #[serde(deserialize_with = "required_option")]
        stop_reason: Option<SmolStr>,
    },
    Cancelled {
        #[serde(deserialize_with = "required_option")]
        usage: Option<TokenUsage>,
    },
    Refused {
        reason: String,
    },
    ProviderFailed {
        class: ProviderFailureClass,
        reason: String,
        charge: WireFailedTurnCharge,
        tool_called: bool,
    },
    Ambiguous {
        issued: WireMayHaveIssued,
        evidence: String,
    },
}

/// Frames sent from `kata-worker` to in-capsule `kata-harness`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "frame",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[allow(clippy::large_enum_variant)]
pub enum WorkerToHarness {
    /// Start the attempt's single agent turn.
    RunTurn {
        kind: AdapterKind,
        session_id: String,
        prompt: String,
        #[serde(deserialize_with = "required_option")]
        model: Option<String>,
        #[serde(deserialize_with = "required_option")]
        effort: Option<String>,
        #[serde(deserialize_with = "required_option")]
        output_schema: Option<serde_json::Value>,
        #[serde(deserialize_with = "required_option")]
        provider: Option<AgentProviderConfig>,
        wall_time_ms: u64,
        output_bytes: u64,
        transport_mode: ModelTransportMode,
    },
    /// Request cooperative cancellation of the in-flight turn.
    Cancel,
    /// Upstream HTTP response head for a relayed `stream_id`.
    HttpResponseHead {
        stream_id: u64,
        status: u16,
        headers: Vec<(String, String)>,
    },
    /// Upstream HTTP response body chunk for a relayed `stream_id`.
    HttpResponseChunk {
        stream_id: u64,
        data_b64: Chunk,
        end: bool,
    },
    /// Upstream HTTP transport error for a relayed `stream_id`.
    HttpError {
        stream_id: u64,
        detail: String,
        retryable: bool,
        timeout: bool,
        unsent: bool,
        interrupted: bool,
    },
    /// Upstream WebSocket upgrade succeeded for `stream_id`.
    WsConnected {
        stream_id: u64,
        status: u16,
        headers: Vec<(String, String)>,
    },
    /// Upstream WebSocket connection failed for `stream_id`.
    WsConnectError {
        stream_id: u64,
        kind: WsConnectErrorKind,
    },
    /// Inbound WebSocket text message from upstream for `stream_id`.
    WsRecvText { stream_id: u64, text: String },
    /// Upstream WebSocket closed for `stream_id`.
    WsClosed { stream_id: u64, detail: String },
}

/// Frames sent from in-capsule `kata-harness` to `kata-worker`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "frame",
    rename_all = "snake_case",
    deny_unknown_fields
)]
#[allow(clippy::large_enum_variant)]
pub enum HarnessToWorker {
    /// Opening identity frame sent unsolicited at startup.
    Hello(HarnessHello),
    /// Ephemeral progress observation matching `SessionObservation`.
    Observation {
        kind: String,
        #[serde(deserialize_with = "required_option")]
        text: Option<String>,
        class: WireObservationClass,
    },
    /// Final turn result, cancel acknowledgement flag, and drained session
    /// evidence events.
    TurnFinished {
        outcome: WireTurnOutcome,
        acknowledged_cancel: bool,
        evidence_events: Vec<SessionEvidenceEvent>,
        evidence_dropped: u32,
    },
    /// Start an outbound HTTP model request on `stream_id`.
    HttpRequestHead {
        stream_id: u64,
        protocol: RelayedProtocol,
        method: String,
        path_and_query: String,
        headers: Vec<(String, String)>,
    },
    /// Body chunk for an outbound HTTP model request on `stream_id`.
    HttpRequestChunk {
        stream_id: u64,
        data_b64: Chunk,
        end: bool,
    },
    /// Cancel an in-flight relayed HTTP stream.
    HttpCancel { stream_id: u64 },
    /// Open an outbound Responses WebSocket on `stream_id`.
    WsConnect {
        stream_id: u64,
        headers: Vec<(String, String)>,
    },
    /// Send a text frame on an open relayed WebSocket.
    WsSendText { stream_id: u64, text: String },
    /// Close an open relayed WebSocket.
    WsClose { stream_id: u64 },
}

/// Deserialize an `Option` field whose key MUST be present on the wire (`null`
/// or a value, never omitted).
fn required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[cfg(test)]
mod tests;
