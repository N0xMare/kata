//! [`AgentAdapter`] and [`AgentSession`] driving in-capsule `kata-harness`
//! over Toolhost Protocol v3 + Harness Protocol v2 + host-side
//! [`HarnessModelRelay`] (ADR 0003 Stage S4).
//!
//! `kata-worker` links ZERO `nanocode-*`, `djs-*`, or `kata-code-mode-host`
//! crates. All three [`AdapterKind`]s (`nanocode_openai`, `nanocode_anthropic`,
//! `nanocode_antigravity`) run through [`CapsuleHarnessAdapter`]:
//!
//! 1. **Pre-watermark open handshake:**
//!    - Read unsolicited `ToolhostFrame::Hello` -> verify `Hello::check()`
//!      (`toolhost_absent` / `toolhost_mismatch`).
//!    - Send `WorkerFrame::StartHarness` -> await `ToolhostFrame::HarnessStarted`
//!      (`harness_spawn_failed` on `HarnessSpawnFailed`).
//!    - Read first `HarnessToWorker::Hello` over `ToolhostFrame::Harness` chunks
//!      -> verify `HarnessHello::check()` (`harness_absent` / `harness_mismatch`).
//! 2. **Credential-free, URL-free turn dispatch (`WorkerToHarness::RunTurn`):**
//!    - Only the prompt text, model/effort/schema, URL-free
//!      [`WireProviderProfile`], budgets, and [`ModelTransportMode`] cross into
//!      the capsule. Every credential, OAuth token, Ed25519 key, and upstream
//!      URL remains strictly on the worker host.
//! 3. **Host-enforced relay, scrubbing, cancel, and watermark:**
//!    - Every `HttpRequest*` / `Ws*` frame is served by [`HarnessModelRelay`],
//!      which strips capsule auth/hop-by-hop headers, resolves canonical
//!      upstream URLs, and marks [`IssuanceFrame::ModelToken`] ON THE HOST
//!      before byte 1 leaves the worker.
//!    - Every `HarnessToWorker::Observation` is scrubbed against host
//!      [`LiftedSecrets`] + mid-turn refreshed tokens and forwarded to
//!      [`AttemptScope::progress`] via [`WireObservationKind::as_static_str`]
//!      (zero `Box::leak`).
//!    - When [`CancelToken`] fires, the host immediately closes the relay gate
//!      (aborting in-flight model requests and refusing new ones) and forwards
//!      `WorkerToHarness::Cancel`.
//!    - On `HarnessToWorker::TurnFinished`, every text/evidence field is
//!      scrubbed on the host, and if the host relay ever issued a model request
//!      while the harness claims `Refused` (or an unconfirmed `Cancelled`), the
//!      host overrides the outcome fail-closed to [`TurnOutcome::Ambiguous`].
//!    - Unexpected `ToolhostFrame::HarnessExited` or toolhost EOF mid-turn is
//!      classified strictly off the host watermark: pre-issuance -> `Refused`,
//!      post-issuance -> `Ambiguous`.
//! 4. **Bounded teardown (`session.close`):**
//!    - Sends `WorkerFrame::Shutdown`, awaits `ToolhostFrame::Bye` bounded by
//!      `CLOSE_GRACE`, waits on `process.wait()`, and escalates to `Signal::Kill`
//!      if needed before `InteractiveTeardown::teardown` sweeps the cgroup / VM.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use kata_agent::adapter::scope::{ObservationClass, SessionObservation};
use kata_agent::adapter::session::CancelToken;
use kata_agent::adapter::{
    AgentAdapter, AgentSession, AttemptScope, CleanupReport, FailedTurnCharge, InteractiveProcess,
    IssuanceWatermark, MayHaveIssued, OpenRefusal, SessionId, Signal, TurnOutcome,
};
use kata_agent::resource_bounds::{AmbiguousTeardown, TeardownOutcome, TeardownProbe};
use kata_harness_protocol::{
    HarnessFrameDecoder, HarnessToWorker, WireFailedTurnCharge, WireMayHaveIssued,
    WireObservationClass, WireObservationKind, WireProviderProfile, WireTurnOutcome,
    WorkerToHarness, encode_harness_frame_chunks,
};
use kata_login_store::WorkerAuth;
use kata_toolhost_protocol::{
    FRAME_HEADER_BYTES, RequestId, ToolhostFrame, WorkerFrame, body_len, decode_frame, encode_frame,
};
use kata_types::agent::{
    AdapterKind, AgentProviderConfig, Prompt, SessionEvidence, SessionEvidenceEvent,
};
use kata_types::redaction::{LiftedSecrets, RollingScrub};
use parking_lot::{Mutex, RwLock};
use smol_str::SmolStr;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;

use crate::harness_relay::{Endpoint, HarnessModelRelay, derive_transport_mode};

#[cfg(feature = "test-support")]
pub use crate::harness_relay::TestEndpoint;

/// The guest workspace mapping every agent capsule must carry.
const WORKSPACE: &str = "/work";

/// How long to wait for the toolhost's unsolicited `Hello`.
const HELLO_DEADLINE: Duration = Duration::from_secs(10);

/// How long to wait for `ToolhostFrame::HarnessStarted` after `StartHarness`.
const START_HARNESS_DEADLINE: Duration = Duration::from_secs(10);

/// How long to wait for `kata-harness`'s unsolicited `HarnessToWorker::Hello`.
const HARNESS_HELLO_DEADLINE: Duration = Duration::from_secs(10);

/// How often the turn drive loop polls the [`CancelToken`].
const CANCEL_POLL: Duration = Duration::from_millis(100);

/// How long `kata-harness` has to confirm a cancel before the stop settles.
const TURN_CANCEL_GRACE: Duration = Duration::from_secs(5);

/// How long each bounded turn-end step inside `kata-harness` may take.
const TURN_END_GRACE: Duration = Duration::from_secs(5);

/// How long `close` waits for `Bye`, `process.wait()`, and post-`SIGKILL` wait.
const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// Scheduling margin added to [`CapsuleHarnessSession::stop_grace`].
const STOP_GRACE_MARGIN: Duration = Duration::from_secs(1);

/// Maximum time to wait for the outbound writer task to drain and return stdin.
const WRITER_JOIN_GRACE: Duration = Duration::from_secs(2);

/// Maximum number of live steering frames buffered per active attempt before
/// the harness session attaches its outbound writer.
const MAX_PENDING_ATTEMPT_STEERS: usize = 64;

struct AttemptSteerEntry {
    tx: Option<mpsc::Sender<WorkerToHarness>>,
    queued: VecDeque<(u64, String)>,
    slot_owned: bool,
}

static ATTEMPT_STEERS: LazyLock<Mutex<HashMap<ulid::Ulid, AttemptSteerEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// RAII guard registering an admitted worker slot in the process-local live
/// steering table so `WorkerControl::Steer` frames arriving before the harness
/// completes startup are buffered and delivered in FIFO order.
pub(crate) struct AttemptSteerSlotGuard {
    attempt_id: ulid::Ulid,
}

impl Drop for AttemptSteerSlotGuard {
    fn drop(&mut self) {
        ATTEMPT_STEERS.lock().remove(&self.attempt_id);
    }
}

/// Register `attempt_id` as an active worker slot capable of receiving live
/// steering frames.
pub(crate) fn register_attempt_steer_slot(attempt_id: ulid::Ulid) -> AttemptSteerSlotGuard {
    let mut table = ATTEMPT_STEERS.lock();
    table
        .entry(attempt_id)
        .and_modify(|entry| entry.slot_owned = true)
        .or_insert_with(|| AttemptSteerEntry {
            tx: None,
            queued: VecDeque::new(),
            slot_owned: true,
        });
    AttemptSteerSlotGuard { attempt_id }
}

struct AttemptSteerSenderGuard {
    attempt_id: ulid::Ulid,
}

impl Drop for AttemptSteerSenderGuard {
    fn drop(&mut self) {
        let mut table = ATTEMPT_STEERS.lock();
        let remove = match table.get_mut(&self.attempt_id) {
            Some(entry) => {
                entry.tx = None;
                !entry.slot_owned
            }
            None => false,
        };
        if remove {
            table.remove(&self.attempt_id);
        }
    }
}

fn attach_attempt_steer_sender(
    attempt_id: ulid::Ulid,
    tx: mpsc::Sender<WorkerToHarness>,
) -> AttemptSteerSenderGuard {
    let buffered: Vec<(u64, String)> = {
        let mut table = ATTEMPT_STEERS.lock();
        let entry = table
            .entry(attempt_id)
            .or_insert_with(|| AttemptSteerEntry {
                tx: None,
                queued: VecDeque::new(),
                slot_owned: false,
            });
        entry.tx = Some(tx.clone());
        entry.queued.drain(..).collect()
    };
    for (seq, guidance) in buffered {
        let _ = tx.try_send(WorkerToHarness::SteerTurn { seq, guidance });
    }
    AttemptSteerSenderGuard { attempt_id }
}

/// Deliver one validated live steering instruction to an active in-capsule
/// harness session (`WorkerToHarness::SteerTurn`).
///
/// Returns `true` when the steer was queued onto the live harness outbound pipe
/// or buffered for an admitted slot still completing startup, and `false` when
/// no active attempt matches `attempt_id`, the guidance fails validation, or
/// the outbound queue is closed/full.
pub fn deliver_attempt_steer(attempt_id: ulid::Ulid, seq: u64, guidance: String) -> bool {
    if kata_types::steering::validate_steering_guidance(&guidance).is_err() {
        return false;
    }
    let sender = {
        let mut table = ATTEMPT_STEERS.lock();
        let Some(entry) = table.get_mut(&attempt_id) else {
            return false;
        };
        if let Some(tx) = entry.tx.clone() {
            Some(tx)
        } else {
            if entry.queued.len() >= MAX_PENDING_ATTEMPT_STEERS {
                return false;
            }
            entry.queued.push_back((seq, guidance));
            return true;
        }
    };
    let Some(tx) = sender else {
        return false;
    };
    tx.try_send(WorkerToHarness::SteerTurn { seq, guidance })
        .is_ok()
}

type ToolhostWriter = Box<dyn AsyncWrite + Send + Unpin>;

/// Cancel-safe length-prefixed reader over `kata-toolhost`'s stdout stream.
///
/// Retaining partial header/body progress across dropped futures ensures that
/// polling [`read_toolhost_frame`] inside `tokio::select!` alongside periodic
/// timers (such as `cancel_ticker.tick()`) never discards bytes mid-frame or
/// desynchronizes the 4-byte length prefix.
pub(crate) struct ToolhostReader {
    inner: Box<dyn AsyncRead + Send + Unpin>,
    header: [u8; FRAME_HEADER_BYTES],
    header_filled: usize,
    body: Vec<u8>,
    body_filled: usize,
    reading_body: bool,
}

impl ToolhostReader {
    pub(crate) fn new(inner: Box<dyn AsyncRead + Send + Unpin>) -> Self {
        Self {
            inner,
            header: [0_u8; FRAME_HEADER_BYTES],
            header_filled: 0,
            body: Vec::new(),
            body_filled: 0,
            reading_body: false,
        }
    }
}

/// Stateless [`AgentAdapter`] for all three in-capsule harness kinds
/// (`nanocode_openai`, `nanocode_anthropic`, `nanocode_antigravity`).
#[derive(Clone, Debug)]
pub struct CapsuleHarnessAdapter {
    kind: AdapterKind,
    endpoint: Endpoint,
}

impl CapsuleHarnessAdapter {
    /// Adapter for `nanocode_openai` turns.
    #[must_use]
    pub fn openai() -> Self {
        Self {
            kind: AdapterKind::NanocodeOpenai,
            endpoint: Endpoint::default(),
        }
    }

    /// Adapter for `nanocode_anthropic` turns.
    #[must_use]
    pub fn anthropic() -> Self {
        Self {
            kind: AdapterKind::NanocodeAnthropic,
            endpoint: Endpoint::default(),
        }
    }

    /// Adapter for `nanocode_antigravity` turns.
    #[must_use]
    pub fn antigravity() -> Self {
        Self {
            kind: AdapterKind::NanocodeAntigravity,
            endpoint: Endpoint::default(),
        }
    }

    /// Point every session's host-side [`HarnessModelRelay`] at a loopback mock
    /// endpoint (`test-support` only).
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: TestEndpoint) -> Self {
        self.endpoint.test = Some(endpoint);
        self
    }
}

impl AgentAdapter for CapsuleHarnessAdapter {
    fn kind(&self) -> AdapterKind {
        self.kind
    }

    /// Takes the toolhost's stdin and stdout (stderr stays with the worker for
    /// capture spooling) and verifies the scope maps `/work`. Performs no I/O
    /// and crosses no watermark; the handshake begins at `prompt`.
    fn open(
        &self,
        scope: AttemptScope,
        mut process: Box<dyn InteractiveProcess>,
    ) -> Result<Box<dyn AgentSession>, OpenRefusal> {
        if !scope.guest_paths().any(|path| path.as_str() == WORKSPACE) {
            return Err(OpenRefusal::Scope {
                reason: format!(
                    "an agent turn needs the capsule's `{WORKSPACE}` mapping, and this scope has \
                     none"
                ),
            });
        }
        let stdin = process
            .take_stdin()
            .ok_or(OpenRefusal::StreamUnavailable { stream: "stdin" })?;
        let stdout = process
            .take_stdout()
            .ok_or(OpenRefusal::StreamUnavailable { stream: "stdout" })?;
        Ok(Box::new(CapsuleHarnessSession::new(
            self.kind,
            self.endpoint.clone(),
            scope,
            process,
            stdin,
            ToolhostReader::new(stdout),
        )))
    }
}

/// Deterministic UUIDv7 session identifier derived strictly from
/// `AttemptScope::session_seed` (matching `NanocodeSession` — nanocode codex
/// validates UUID version 7).
fn session_uuid(scope: &AttemptScope) -> String {
    let digest = scope.session_seed().hash();
    let bytes = digest.as_bytes();
    let mut b = [0_u8; 16];
    b.copy_from_slice(&bytes[..16]);
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// Abort-on-drop wrapper around the outbound writer task so dropping `prompt`'s
/// future on a wall-clock timeout immediately drops the toolhost's stdin pipe.
struct AbortOnDrop<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    fn take(&mut self) -> Option<tokio::task::JoinHandle<T>> {
        self.0.take()
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TurnPhase {
    Idle,
    Running,
    Finished,
}

/// One in-capsule harness session: one attempt, one turn.
pub struct CapsuleHarnessSession {
    kind: AdapterKind,
    endpoint: Endpoint,
    scope: AttemptScope,
    session_id: SessionId,
    process: Box<dyn InteractiveProcess>,
    streams: Option<(ToolhostWriter, ToolhostReader)>,
    next_request_id: u64,
    wire_broken: bool,
    watermark: Arc<Mutex<IssuanceWatermark>>,
    extra_secrets: Arc<RwLock<Vec<String>>>,
    rolling_scope: RollingScrub,
    rolling_extra: RollingScrub,
    evidence_events: Vec<SessionEvidenceEvent>,
    evidence_dropped: u32,
    phase: TurnPhase,
    acknowledged_cancel: bool,
}

impl CapsuleHarnessSession {
    pub(crate) fn new(
        kind: AdapterKind,
        endpoint: Endpoint,
        scope: AttemptScope,
        process: Box<dyn InteractiveProcess>,
        stdin: ToolhostWriter,
        stdout: ToolhostReader,
    ) -> Self {
        let session_id = SessionId::new(session_uuid(&scope));
        Self {
            kind,
            endpoint,
            scope,
            session_id,
            process,
            streams: Some((stdin, stdout)),
            next_request_id: 0,
            wire_broken: false,
            watermark: Arc::new(Mutex::new(IssuanceWatermark::clean())),
            extra_secrets: Arc::new(RwLock::new(Vec::new())),
            rolling_scope: RollingScrub::default(),
            rolling_extra: RollingScrub::default(),
            evidence_events: Vec::new(),
            evidence_dropped: 0,
            phase: TurnPhase::Idle,
            acknowledged_cancel: false,
        }
    }

    fn alloc_request_id(&mut self) -> RequestId {
        self.next_request_id = self.next_request_id.saturating_add(1);
        RequestId(self.next_request_id)
    }

    fn extra_lifted(&self) -> LiftedSecrets {
        let guard = self.extra_secrets.read();
        if guard.is_empty() {
            LiftedSecrets::none()
        } else {
            LiftedSecrets::new(guard.clone())
        }
    }

    fn scrub_all(&self, text: &str) -> String {
        let first = self.scope.secrets().scrub(text);
        let extra = self.extra_lifted();
        if extra.is_empty() {
            first
        } else {
            extra.scrub(&first)
        }
    }

    fn drop_trailing_fragment_all(&self, text: &str) -> String {
        let trimmed = self.scope.secrets().drop_trailing_fragment(text);
        let extra = self.extra_lifted();
        if extra.is_empty() {
            trimmed.to_owned()
        } else {
            extra.drop_trailing_fragment(trimmed).to_owned()
        }
    }

    fn bound_field_all(&self, text: &str) -> SmolStr {
        let extra = self.extra_lifted();
        let scrubbed = self.scrub_all(text);
        let bounded = self.scope.secrets().bound_field(&scrubbed);
        if extra.is_empty() {
            bounded
        } else {
            extra.bound_field(bounded.as_str())
        }
    }

    fn scrub_evidence_event(&self, event: SessionEvidenceEvent) -> SessionEvidenceEvent {
        match event {
            SessionEvidenceEvent::Notice { method } => SessionEvidenceEvent::Notice {
                method: self.bound_field_all(method.as_str()),
            },
            SessionEvidenceEvent::ToolCall { id } => SessionEvidenceEvent::ToolCall {
                id: self.bound_field_all(id.as_str()),
            },
            SessionEvidenceEvent::ModelCall { model, outcome } => SessionEvidenceEvent::ModelCall {
                model: self.bound_field_all(model.as_str()),
                outcome: self.bound_field_all(outcome.as_str()),
            },
            SessionEvidenceEvent::ToolResult { id, status } => SessionEvidenceEvent::ToolResult {
                id: self.bound_field_all(id.as_str()),
                status: self.bound_field_all(status.as_str()),
            },
            SessionEvidenceEvent::CodeModeLimit { which } => SessionEvidenceEvent::CodeModeLimit {
                which: self.bound_field_all(which.as_str()),
            },
            SessionEvidenceEvent::CodeModeInterpreterEnded { signal } => {
                SessionEvidenceEvent::CodeModeInterpreterEnded {
                    signal: signal.map(|s| self.bound_field_all(s.as_str())),
                }
            }
            SessionEvidenceEvent::TurnEnd { step, outcome } => SessionEvidenceEvent::TurnEnd {
                step: self.bound_field_all(step.as_str()),
                outcome: self.bound_field_all(outcome.as_str()),
            },
            SessionEvidenceEvent::CodeModeWorkersLive { live } => {
                SessionEvidenceEvent::CodeModeWorkersLive { live }
            }
            SessionEvidenceEvent::SteeringApplied { seq, bytes } => {
                SessionEvidenceEvent::SteeringApplied { seq, bytes }
            }
        }
    }

    fn emit_observation(
        &mut self,
        kind: WireObservationKind,
        text: Option<String>,
        class: WireObservationClass,
    ) {
        let Some(sink) = self.scope.progress().cloned() else {
            return;
        };
        let obs_class = match class {
            WireObservationClass::Stream => ObservationClass::Stream,
            WireObservationClass::Milestone => ObservationClass::Milestone,
        };
        let scrubbed_text = match (kind, text) {
            (WireObservationKind::AgentMessageChunk, Some(piece)) => {
                let extra = self.extra_lifted();
                let mid = self.rolling_scope.push(self.scope.secrets(), &piece);
                let released = if extra.is_empty() {
                    mid
                } else {
                    self.rolling_extra.push(&extra, &mid)
                };
                if released.is_empty() {
                    return;
                }
                Some(released)
            }
            (_, Some(raw)) => Some(self.bound_field_all(&raw).to_string()),
            (_, None) => None,
        };
        sink.observe(SessionObservation {
            kind: kind.as_static_str(),
            text: scrubbed_text,
            class: obs_class,
        });
    }

    fn convert_wire_outcome(
        &self,
        outcome: WireTurnOutcome,
        ever_issued: bool,
        acknowledged_cancel: bool,
    ) -> TurnOutcome {
        match outcome {
            WireTurnOutcome::Completed {
                response,
                usage,
                model,
                response_exceeded,
                stop_reason,
            } => {
                let mut clean_response = self.scrub_all(&response);
                if response_exceeded {
                    clean_response = self.drop_trailing_fragment_all(&clean_response);
                }
                TurnOutcome::Completed {
                    response: clean_response,
                    usage,
                    model: model.map(|m| self.bound_field_all(m.as_str())),
                    response_exceeded,
                    stop_reason: stop_reason.map(|s| self.bound_field_all(s.as_str())),
                }
            }
            WireTurnOutcome::Cancelled { usage } => {
                // Once the host relay has issued a model request, a cancel
                // nobody confirmed (or a stop kata never requested) MUST NOT
                // settle as `Cancelled`.
                if ever_issued && !acknowledged_cancel {
                    TurnOutcome::Ambiguous {
                        issued: MayHaveIssued::ModelTokens,
                        evidence: "host_watermark_override: kata-harness reported unconfirmed \
                                   Cancelled after the host relay already issued an upstream \
                                   model request"
                            .to_owned(),
                    }
                } else {
                    TurnOutcome::Cancelled { usage }
                }
            }
            WireTurnOutcome::Refused { reason } => {
                let clean = self.scrub_all(&reason);
                // CRITICAL SECURITY INVARIANT: even a compromised kata-harness
                // can NEVER forge a pre-issuance `Refused` after sending an
                // upstream model request through the host relay.
                if ever_issued {
                    TurnOutcome::Ambiguous {
                        issued: MayHaveIssued::ModelTokens,
                        evidence: format!(
                            "host_watermark_override: kata-harness reported Refused after the \
                             host relay already issued an upstream model request: {clean}"
                        ),
                    }
                } else {
                    TurnOutcome::Refused { reason: clean }
                }
            }
            WireTurnOutcome::ProviderFailed {
                class,
                reason,
                charge,
                tool_called,
            } => TurnOutcome::ProviderFailed {
                class,
                reason: self.scrub_all(&reason),
                charge: match charge {
                    WireFailedTurnCharge::Nothing => FailedTurnCharge::Nothing,
                    WireFailedTurnCharge::Metered { usage } => FailedTurnCharge::Metered(usage),
                    WireFailedTurnCharge::Unknown => FailedTurnCharge::Unknown,
                },
                tool_called,
            },
            WireTurnOutcome::Ambiguous { issued, evidence } => TurnOutcome::Ambiguous {
                issued: match issued {
                    WireMayHaveIssued::ModelTokens => MayHaveIssued::ModelTokens,
                    WireMayHaveIssued::ToolCall => MayHaveIssued::ToolCall,
                    WireMayHaveIssued::PermissionGrant => MayHaveIssued::PermissionGrant,
                },
                evidence: self.scrub_all(&evidence),
            },
        }
    }

    async fn run(&mut self, prompt: &Prompt, cancel: &CancelToken) -> TurnOutcome {
        // 0. Pre-handshake contract validation (every refusal is pre-watermark).
        if self.phase != TurnPhase::Idle {
            return refused(
                "one_turn_per_session: one kata attempt is one agent turn, and this session has \
                 already run its turn",
            );
        }
        self.phase = TurnPhase::Running;

        if let Some(provider) = prompt.provider.as_ref()
            && let Err(reason) = provider.validate_for(self.kind, None)
        {
            return refused(&format!("provider_config_invalid: {reason}"));
        }

        let carries_schema = self.kind.carries_strict_output_schema()
            && !prompt
                .provider
                .as_ref()
                .is_some_and(AgentProviderConfig::uses_chat_completions);
        if prompt.output_schema.is_some() && !carries_schema {
            return refused(
                &kata_types::strict_output_schema::output_schema_unsupported(&format!(
                    "`{}`",
                    self.kind.as_label()
                )),
            );
        }

        let Some(auth) = prompt
            .credential
            .as_ref()
            .and_then(|cred| cred.downcast_ref::<WorkerAuth>())
            .cloned()
        else {
            return refused(&format!(
                "credential_unavailable: prompt carries no worker credential for `{}`",
                self.kind.as_label()
            ));
        };

        let transport_mode =
            match derive_transport_mode(self.kind, prompt.provider.as_ref(), &auth, &self.endpoint)
            {
                Ok(mode) => mode,
                Err(reason) => return refused(&reason),
            };

        let Some(model) = prompt
            .model_hint
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(ToOwned::to_owned)
        else {
            return refused(
                "agent_model_undeclared: the turn declared no model, and kata never invents a \
                 model default",
            );
        };

        let Some((mut stdin, mut stdout)) = self.streams.take() else {
            return refused("toolhost_absent: the toolhost's streams are gone");
        };

        // 1. Toolhost unsolicited Hello handshake (pre-watermark).
        match read_toolhost_hello(&mut stdout).await {
            Ok(()) => {}
            Err(reason) => {
                self.wire_broken = true;
                return refused(&reason);
            }
        }

        // 2. Spawn in-capsule `kata-harness` via Toolhost v3 `StartHarness` (pre-watermark).
        let start_id = self.alloc_request_id();
        if let Err(err) =
            write_toolhost_frame(&mut stdin, &WorkerFrame::StartHarness { id: start_id }).await
        {
            self.wire_broken = true;
            return refused(&format!(
                "toolhost_lost: writing StartHarness to toolhost failed: {err}"
            ));
        }
        match await_harness_started(&mut stdout, start_id).await {
            Ok(()) => {}
            Err((broken, reason)) => {
                if broken {
                    self.wire_broken = true;
                } else {
                    self.streams = Some((stdin, stdout));
                }
                return refused(&reason);
            }
        }

        // 3. Read `kata-harness`'s unsolicited `HarnessToWorker::Hello` (pre-watermark).
        let mut decoder = HarnessFrameDecoder::new();
        let mut queued: VecDeque<HarnessToWorker> = VecDeque::new();
        match await_harness_hello(&mut stdout, &mut decoder, &mut queued).await {
            Ok(()) => {}
            Err((broken, reason)) => {
                if broken {
                    self.wire_broken = true;
                } else {
                    self.streams = Some((stdin, stdout));
                }
                return refused(&reason);
            }
        }

        // 4. Send credential-free, URL-free `WorkerToHarness::RunTurn`.
        let wire_provider = prompt
            .provider
            .as_ref()
            .map(WireProviderProfile::from_agent_provider_config);
        let run_turn = WorkerToHarness::RunTurn {
            kind: self.kind,
            session_id: self.session_id.as_str().to_owned(),
            prompt: prompt.text.clone(),
            model: Some(model),
            effort: prompt.effort_hint.as_deref().map(ToOwned::to_owned),
            output_schema: prompt.output_schema.clone(),
            provider: wire_provider,
            wall_time_ms: self.scope.budgets().wall_time_ms,
            output_bytes: self.scope.budgets().output_bytes,
            transport_mode,
        };
        if let Err(err) = write_harness_frame(&mut stdin, &run_turn).await {
            self.wire_broken = true;
            return refused(&format!(
                "toolhost_lost: writing RunTurn to kata-harness failed: {err}"
            ));
        }

        // 5. Spawn outbound relay writer + attach live steering channel + start `HarnessModelRelay`.
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<WorkerToHarness>(256);
        let steer_sender_guard =
            attach_attempt_steer_sender(self.scope.attempt_id(), outbound_tx.clone());
        let mut writer_guard = AbortOnDrop::new(tokio::spawn(async move {
            let mut failed = false;
            while let Some(frame) = outbound_rx.recv().await {
                if write_harness_frame(&mut stdin, &frame).await.is_err() {
                    failed = true;
                    break;
                }
            }
            (stdin, failed)
        }));

        let mut relay = match HarnessModelRelay::new(
            self.kind,
            prompt.provider.clone(),
            auth,
            self.endpoint.clone(),
            outbound_tx.clone(),
            Arc::clone(&self.watermark),
            Arc::clone(&self.extra_secrets),
        ) {
            Ok(relay) => relay,
            Err(reason) => {
                drop(outbound_tx);
                if let Some(handle) = writer_guard.take()
                    && let Ok(Ok((stdin, false))) =
                        tokio::time::timeout(WRITER_JOIN_GRACE, handle).await
                {
                    self.streams = Some((stdin, stdout));
                } else {
                    self.wire_broken = true;
                }
                return refused(&reason);
            }
        };

        let mut cancel_sent = false;
        let mut cancel_deadline: Option<tokio::time::Instant> = None;
        let mut cancel_ticker = tokio::time::interval(CANCEL_POLL);
        cancel_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let outcome = loop {
            // Drain any frames already buffered from a multi-frame chunk first.
            if let Some(frame) = queued.pop_front() {
                match frame {
                    HarnessToWorker::Hello(_) => {
                        tracing::warn!("ignoring unexpected duplicate HarnessToWorker::Hello");
                    }
                    HarnessToWorker::Observation { kind, text, class } => {
                        self.emit_observation(kind, text, class);
                    }
                    HarnessToWorker::TurnFinished {
                        outcome,
                        acknowledged_cancel,
                        evidence_events,
                        evidence_dropped,
                    } => {
                        relay.close_gate();
                        let ack = acknowledged_cancel && cancel_sent;
                        self.acknowledged_cancel = ack;
                        self.evidence_events = evidence_events
                            .into_iter()
                            .map(|ev| self.scrub_evidence_event(ev))
                            .collect();
                        self.evidence_dropped = evidence_dropped;
                        break self.convert_wire_outcome(
                            outcome,
                            relay.ever_issued_model_request(),
                            ack,
                        );
                    }
                    other => {
                        relay.handle_frame(other).await;
                    }
                }
                continue;
            }

            let wait_cancel_expiry = async {
                match cancel_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;
                _ = cancel_ticker.tick(), if !cancel_sent => {
                    if cancel.is_cancelled() {
                        cancel_sent = true;
                        cancel_deadline = Some(
                            tokio::time::Instant::now() + TURN_CANCEL_GRACE + TURN_END_GRACE * 2
                        );
                        // Immediately close the host relay gate so zero new
                        // upstream HTTP/WS bytes leave after cancellation.
                        relay.close_gate();
                        let _ = outbound_tx.send(WorkerToHarness::Cancel).await;
                    }
                }
                () = wait_cancel_expiry, if cancel_sent => {
                    relay.close_gate();
                    // Drop the toolhost's stdin before `prompt()` returns so a
                    // stopped/wedged toolhost sees EOF the moment it resumes and
                    // sweeps the capsule on its own instead of staying open until
                    // `close()`.
                    self.wire_broken = true;
                    self.evidence_events.push(SessionEvidenceEvent::TurnEnd {
                        step: SmolStr::new_static("kill_all"),
                        outcome: SmolStr::new_static("unconfirmed"),
                    });
                    break if relay.ever_issued_model_request() {
                        TurnOutcome::Ambiguous {
                            issued: self.watermark.lock().crossed().unwrap_or(MayHaveIssued::ModelTokens),
                            evidence: "cancel grace elapsed without kata-harness answering \
                                       TurnFinished after model issuance"
                                .to_owned(),
                        }
                    } else {
                        // Pre-issuance unconfirmed stop: `acknowledged_cancel` stays false.
                        TurnOutcome::Cancelled { usage: None }
                    };
                }
                frame_res = read_toolhost_frame(&mut stdout) => match frame_res {
                    Ok(Some(ToolhostFrame::Harness { data_b64 })) => {
                        match decoder.push_chunk::<HarnessToWorker>(&data_b64) {
                            Ok(frames) => queued.extend(frames),
                            Err(err) => {
                                relay.close_gate();
                                self.wire_broken = true;
                                let msg = format!(
                                    "harness_protocol_error: malformed harness relay frame: {err}"
                                );
                                break if relay.ever_issued_model_request() {
                                    TurnOutcome::Ambiguous {
                                        issued: self
                                            .watermark
                                            .lock()
                                            .crossed()
                                            .unwrap_or(MayHaveIssued::ModelTokens),
                                        evidence: msg,
                                    }
                                } else {
                                    refused(&msg)
                                };
                            }
                        }
                    }
                    Ok(Some(ToolhostFrame::HarnessExited { code, signal })) => {
                        relay.close_gate();
                        let msg = format!(
                            "harness_lost: kata-harness exited before TurnFinished \
                             (code={code:?}, signal={signal:?})"
                        );
                        break if relay.ever_issued_model_request() {
                            TurnOutcome::Ambiguous {
                                issued: self
                                    .watermark
                                    .lock()
                                    .crossed()
                                    .unwrap_or(MayHaveIssued::ModelTokens),
                                evidence: msg,
                            }
                        } else {
                            refused(&msg)
                        };
                    }
                    Ok(Some(ToolhostFrame::Error { message, .. })) => {
                        relay.close_gate();
                        self.wire_broken = true;
                        let clean = self.scrub_all(&message);
                        let msg = format!("toolhost_lost: toolhost reported error: {clean}");
                        break if relay.ever_issued_model_request() {
                            TurnOutcome::Ambiguous {
                                issued: self
                                    .watermark
                                    .lock()
                                    .crossed()
                                    .unwrap_or(MayHaveIssued::ModelTokens),
                                evidence: msg,
                            }
                        } else {
                            refused(&msg)
                        };
                    }
                    Ok(Some(other)) => {
                        tracing::warn!(
                            frame = ?other,
                            "ignoring unexpected toolhost frame during harness turn"
                        );
                    }
                    Ok(None) => {
                        relay.close_gate();
                        self.wire_broken = true;
                        let msg = "toolhost_lost: toolhost stream reached EOF mid-turn".to_owned();
                        break if relay.ever_issued_model_request() {
                            TurnOutcome::Ambiguous {
                                issued: self
                                    .watermark
                                    .lock()
                                    .crossed()
                                    .unwrap_or(MayHaveIssued::ModelTokens),
                                evidence: msg,
                            }
                        } else {
                            refused(&msg)
                        };
                    }
                    Err(err) => {
                        relay.close_gate();
                        self.wire_broken = true;
                        let msg = format!("toolhost_lost: reading toolhost stream failed: {err}");
                        break if relay.ever_issued_model_request() {
                            TurnOutcome::Ambiguous {
                                issued: self
                                    .watermark
                                    .lock()
                                    .crossed()
                                    .unwrap_or(MayHaveIssued::ModelTokens),
                                evidence: msg,
                            }
                        } else {
                            refused(&msg)
                        };
                    }
                }
            }
        };

        // Tear down relay + detach steering sender + recover `stdin` cleanly so `close()` can send `Shutdown`.
        drop(steer_sender_guard);
        relay.close_gate();
        drop(relay);
        drop(outbound_tx);
        if let Some(handle) = writer_guard.take() {
            match tokio::time::timeout(WRITER_JOIN_GRACE, handle).await {
                Ok(Ok((stdin, false))) if !self.wire_broken => {
                    self.streams = Some((stdin, stdout));
                }
                _ => {
                    self.wire_broken = true;
                }
            }
        }

        self.phase = TurnPhase::Finished;
        outcome
    }

    async fn stop_toolhost(&mut self, started: Instant) -> TeardownOutcome {
        if let Some((mut stdin, mut stdout)) = self.streams.take() {
            if !self.wire_broken {
                let shutdown_id = self.alloc_request_id();
                let shutdown_ok = tokio::time::timeout(CLOSE_GRACE, async {
                    write_toolhost_frame(&mut stdin, &WorkerFrame::Shutdown { id: shutdown_id })
                        .await?;
                    loop {
                        match read_toolhost_frame(&mut stdout).await? {
                            Some(ToolhostFrame::Bye { id, .. }) if id == shutdown_id => {
                                return Ok::<(), String>(());
                            }
                            Some(ToolhostFrame::Error { message, .. }) => {
                                return Err(format!("toolhost Shutdown error: {message}"));
                            }
                            Some(_) => {}
                            None => return Err("toolhost EOF before Bye".to_owned()),
                        }
                    }
                })
                .await;
                if !matches!(shutdown_ok, Ok(Ok(()))) {
                    tracing::debug!("toolhost Shutdown did not cleanly receive Bye");
                }
            }
            drop(stdin);
            drop(stdout);
        }

        let elapsed =
            |since: Instant| u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX);

        match tokio::time::timeout(CLOSE_GRACE, self.process.wait()).await {
            Ok(Ok(_)) => {
                return TeardownOutcome::Confirmed {
                    probe: TeardownProbe::SignalProbe,
                    elapsed_ms: elapsed(started),
                };
            }
            Ok(Err(error)) => {
                return TeardownOutcome::Ambiguous {
                    reason: AmbiguousTeardown::Unobservable(format!(
                        "waiting on the toolhost failed: {error}"
                    )),
                    elapsed_ms: elapsed(started),
                };
            }
            Err(_) => {}
        }

        let why = match tokio::time::timeout(CLOSE_GRACE, self.process.signal(Signal::Kill)).await {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(format!(
                "delivering {} to the toolhost failed: {error}",
                Signal::Kill.as_label()
            )),
            Err(_) => Some(format!(
                "delivering {} to the toolhost did not return within {} ms",
                Signal::Kill.as_label(),
                CLOSE_GRACE.as_millis(),
            )),
        };
        if let Some(why) = why {
            return TeardownOutcome::Ambiguous {
                reason: AmbiguousTeardown::Unobservable(why),
                elapsed_ms: elapsed(started),
            };
        }

        match tokio::time::timeout(CLOSE_GRACE, self.process.wait()).await {
            Ok(Ok(_)) => TeardownOutcome::Confirmed {
                probe: TeardownProbe::SignalProbe,
                elapsed_ms: elapsed(started),
            },
            Ok(Err(error)) => TeardownOutcome::Ambiguous {
                reason: AmbiguousTeardown::Unobservable(format!(
                    "waiting after {} failed: {error}",
                    Signal::Kill.as_label()
                )),
                elapsed_ms: elapsed(started),
            },
            Err(_) => TeardownOutcome::Ambiguous {
                reason: AmbiguousTeardown::Unobservable(format!(
                    "the toolhost did not exit within {} ms of {}",
                    CLOSE_GRACE.as_millis(),
                    Signal::Kill.as_label()
                )),
                elapsed_ms: elapsed(started),
            },
        }
    }
}

#[async_trait]
impl AgentSession for CapsuleHarnessSession {
    fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    async fn prompt(&mut self, prompt: &Prompt, cancel: &CancelToken) -> TurnOutcome {
        let outcome = self.run(prompt, cancel).await;
        self.phase = TurnPhase::Finished;
        outcome
    }

    fn issuance(&self) -> Option<MayHaveIssued> {
        self.watermark.lock().crossed()
    }

    fn stop_grace(&self) -> Option<Duration> {
        Some(CANCEL_POLL + TURN_CANCEL_GRACE + TURN_END_GRACE * 2 + STOP_GRACE_MARGIN)
    }

    fn take_evidence(&mut self) -> SessionEvidence {
        SessionEvidence {
            events: std::mem::take(&mut self.evidence_events),
            events_dropped: std::mem::replace(&mut self.evidence_dropped, 0),
            scratch_commits: Vec::new(),
        }
    }

    async fn close(mut self: Box<Self>) -> CleanupReport {
        let started = Instant::now();
        let acknowledged = self.acknowledged_cancel;
        let abandoned_mid_turn = self.phase == TurnPhase::Running;
        let teardown = self.stop_toolhost(started).await;
        let report = CleanupReport::new(teardown, acknowledged);
        if abandoned_mid_turn {
            report.with_turn_end(vec![SessionEvidenceEvent::TurnEnd {
                step: SmolStr::new_static("kill_all"),
                outcome: SmolStr::new_static("unconfirmed"),
            }])
        } else {
            report
        }
    }
}

fn refused(reason: &str) -> TurnOutcome {
    TurnOutcome::Refused {
        reason: reason.to_owned(),
    }
}

async fn write_toolhost_frame(
    stdin: &mut ToolhostWriter,
    frame: &WorkerFrame,
) -> Result<(), String> {
    let bytes = encode_frame(frame).map_err(|err| format!("encode toolhost frame: {err}"))?;
    stdin
        .write_all(&bytes)
        .await
        .map_err(|err| format!("write toolhost frame: {err}"))?;
    stdin
        .flush()
        .await
        .map_err(|err| format!("flush toolhost frame: {err}"))
}

async fn write_harness_frame(
    stdin: &mut ToolhostWriter,
    frame: &WorkerToHarness,
) -> Result<(), String> {
    let chunks = encode_harness_frame_chunks(frame)
        .map_err(|err| format!("encode harness frame chunks: {err}"))?;
    for chunk in chunks {
        let bytes = encode_frame(&WorkerFrame::Harness { data_b64: chunk })
            .map_err(|err| format!("encode toolhost harness envelope: {err}"))?;
        stdin
            .write_all(&bytes)
            .await
            .map_err(|err| format!("write harness envelope: {err}"))?;
    }
    stdin
        .flush()
        .await
        .map_err(|err| format!("flush harness envelope: {err}"))
}

async fn read_toolhost_frame(stdout: &mut ToolhostReader) -> Result<Option<ToolhostFrame>, String> {
    if !stdout.reading_body {
        while stdout.header_filled < FRAME_HEADER_BYTES {
            let n = stdout
                .inner
                .read(&mut stdout.header[stdout.header_filled..])
                .await
                .map_err(|err| format!("read frame header: {err}"))?;
            if n == 0 {
                if stdout.header_filled == 0 {
                    return Ok(None);
                }
                let filled = stdout.header_filled;
                return Err(format!(
                    "toolhost EOF mid-header ({filled}/{FRAME_HEADER_BYTES} bytes)"
                ));
            }
            stdout.header_filled += n;
        }
        let len = body_len(stdout.header)
            .map_err(|err| format!("invalid toolhost frame length: {err}"))?;
        stdout.body = vec![0_u8; len];
        stdout.body_filled = 0;
        stdout.reading_body = true;
    }
    while stdout.body_filled < stdout.body.len() {
        let n = stdout
            .inner
            .read(&mut stdout.body[stdout.body_filled..])
            .await
            .map_err(|err| {
                format!(
                    "read toolhost frame body ({} bytes): {err}",
                    stdout.body.len()
                )
            })?;
        if n == 0 {
            let filled = stdout.body_filled;
            let total = stdout.body.len();
            return Err(format!(
                "read toolhost frame body ({total} bytes): unexpected EOF at {filled}/{total} bytes"
            ));
        }
        stdout.body_filled += n;
    }
    let body = std::mem::take(&mut stdout.body);
    stdout.header_filled = 0;
    stdout.body_filled = 0;
    stdout.reading_body = false;
    decode_frame::<ToolhostFrame>(&body)
        .map(Some)
        .map_err(|err| format!("decode toolhost frame: {err}"))
}

async fn read_toolhost_hello(stdout: &mut ToolhostReader) -> Result<(), String> {
    let frame = tokio::time::timeout(HELLO_DEADLINE, read_toolhost_frame(stdout))
        .await
        .map_err(|_| {
            format!(
                "toolhost_absent: timed out after {} ms waiting for toolhost Hello",
                HELLO_DEADLINE.as_millis()
            )
        })?
        .map_err(|err| format!("toolhost_absent: {err}"))?;
    let Some(frame) = frame else {
        return Err("toolhost_absent: toolhost stdout closed before Hello".to_owned());
    };
    let ToolhostFrame::Hello(hello) = frame else {
        return Err(format!(
            "toolhost_absent: expected ToolhostFrame::Hello first, got {frame:?}"
        ));
    };
    hello.check().map_err(|mismatch| mismatch.to_string())
}

async fn await_harness_started(
    stdout: &mut ToolhostReader,
    expected_id: RequestId,
) -> Result<(), (bool, String)> {
    tokio::time::timeout(START_HARNESS_DEADLINE, async {
        let frame = read_toolhost_frame(stdout)
            .await
            .map_err(|err| (true, format!("toolhost_lost: {err}")))?;
        let Some(frame) = frame else {
            return Err((
                true,
                "toolhost_lost: toolhost closed stdout while starting kata-harness".to_owned(),
            ));
        };
        match frame {
            ToolhostFrame::HarnessStarted { id, .. } if id == expected_id => Ok(()),
            ToolhostFrame::HarnessSpawnFailed { id, errno, message } if id == expected_id => Err((
                false,
                format!("harness_spawn_failed: errno={errno}: {message}"),
            )),
            ToolhostFrame::Error { message, .. } => Err((
                true,
                format!(
                    "harness_spawn_failed: toolhost reported error while starting \
                     kata-harness: {message}"
                ),
            )),
            other => Err((
                true,
                format!(
                    "harness_spawn_failed: unexpected toolhost frame awaiting \
                     HarnessStarted: {other:?}"
                ),
            )),
        }
    })
    .await
    .map_err(|_| {
        (
            true,
            format!(
                "harness_spawn_failed: timed out after {} ms waiting for HarnessStarted",
                START_HARNESS_DEADLINE.as_millis()
            ),
        )
    })?
}

async fn await_harness_hello(
    stdout: &mut ToolhostReader,
    decoder: &mut HarnessFrameDecoder,
    queued: &mut VecDeque<HarnessToWorker>,
) -> Result<(), (bool, String)> {
    tokio::time::timeout(HARNESS_HELLO_DEADLINE, async {
        loop {
            let frame = read_toolhost_frame(stdout)
                .await
                .map_err(|err| (true, format!("toolhost_lost: {err}")))?;
            let Some(frame) = frame else {
                return Err((
                    true,
                    "toolhost_lost: toolhost closed stdout before kata-harness Hello".to_owned(),
                ));
            };
            match frame {
                ToolhostFrame::Harness { data_b64 } => {
                    let frames =
                        decoder
                            .push_chunk::<HarnessToWorker>(&data_b64)
                            .map_err(|err| {
                                (
                                    true,
                                    format!("harness_absent: malformed harness Hello frame: {err}"),
                                )
                            })?;
                    if frames.is_empty() {
                        continue;
                    }
                    let mut iter = frames.into_iter();
                    let first = iter.next().expect("non-empty decoded vec");
                    queued.extend(iter);
                    return match first {
                        HarnessToWorker::Hello(hello) => hello
                            .check()
                            .map_err(|mismatch| (false, mismatch.to_string())),
                        other => Err((
                            true,
                            format!(
                                "harness_absent: expected HarnessToWorker::Hello first, got \
                                 {other:?}"
                            ),
                        )),
                    };
                }
                ToolhostFrame::HarnessExited { code, signal } => {
                    return Err((
                        false,
                        format!(
                            "harness_absent: kata-harness exited before Hello \
                             (code={code:?}, signal={signal:?})"
                        ),
                    ));
                }
                ToolhostFrame::Error { message, .. } => {
                    return Err((
                        true,
                        format!(
                            "toolhost_lost: toolhost error awaiting kata-harness Hello: {message}"
                        ),
                    ));
                }
                other => {
                    return Err((
                        true,
                        format!(
                            "harness_absent: unexpected toolhost frame awaiting kata-harness \
                             Hello: {other:?}"
                        ),
                    ));
                }
            }
        }
    })
    .await
    .map_err(|_| {
        (
            true,
            format!(
                "harness_absent: timed out after {} ms waiting for kata-harness Hello",
                HARNESS_HELLO_DEADLINE.as_millis()
            ),
        )
    })?
}

#[cfg(test)]
mod tests {
    use super::*;
    use kata_agent::adapter::scope::SessionSeed;
    use kata_types::execution_contract::{CapsuleBudgets, CapsuleId};
    use kata_types::primitives::ContentHash;

    #[test]
    fn session_uuid_sets_version_7_and_rfc4122_variant_across_all_nibble_patterns() {
        let mut seen_high_version_bits = false;
        let mut seen_high_variant_bits = false;
        for nibble in 0_u8..16 {
            let byte = (nibble << 4) | nibble;
            let seed = SessionSeed::new(ContentHash::new([byte; 32]));
            let digest = seed.hash();
            if digest.as_bytes()[6] & 0xf0 != 0 {
                seen_high_version_bits = true;
            }
            if digest.as_bytes()[8] & 0xc0 != 0 {
                seen_high_variant_bits = true;
            }
            let scope = AttemptScope::new(
                ulid::Ulid::new(),
                seed,
                Vec::new(),
                CapsuleBudgets {
                    wall_time_ms: 30_000,
                    output_bytes: 1 << 20,
                    memory_bytes: 512 * 1024 * 1024,
                    process_count: 64,
                    result_bytes: 4 * 1024 * 1024,
                    result_entries: 128,
                    work_delta_bytes: kata_types::execution_contract::CAPSULE_WORK_DELTA_BYTES,
                    work_delta_entries: kata_types::execution_contract::CAPSULE_WORK_DELTA_ENTRIES,
                },
                CapsuleId(ContentHash::new([0; 32])),
                LiftedSecrets::none(),
            );
            let id = session_uuid(&scope);
            assert_eq!(id.len(), 36, "{id}");
            assert_eq!(id.as_bytes()[14] as char, '7', "seed {byte}: {id}");
            assert!(
                matches!(id.as_bytes()[19] as char, '8' | '9' | 'a' | 'b'),
                "seed {byte}: {id}"
            );
            // Low nibbles of byte 6 and byte 8 must come from the seed digest, never clobbered.
            let b6 = u8::from_str_radix(&id[14..16], 16).unwrap();
            let b8 = u8::from_str_radix(&id[19..21], 16).unwrap();
            assert_eq!(b6, (digest.as_bytes()[6] & 0x0f) | 0x70);
            assert_eq!(b8, (digest.as_bytes()[8] & 0x3f) | 0x80);
        }
        assert!(seen_high_version_bits && seen_high_variant_bits);
    }

    #[tokio::test]
    async fn read_toolhost_frame_distinguishes_clean_eof_from_mid_header_eof() {
        let (tx, rx) = tokio::io::duplex(64);
        drop(tx);
        let mut reader = ToolhostReader::new(Box::new(rx));
        assert!(read_toolhost_frame(&mut reader).await.unwrap().is_none());

        let (mut tx2, rx2) = tokio::io::duplex(64);
        tx2.write_all(&[0x00, 0x01]).await.unwrap();
        drop(tx2);
        let mut reader2 = ToolhostReader::new(Box::new(rx2));
        let err = read_toolhost_frame(&mut reader2)
            .await
            .expect_err("truncated 2-byte header must error");
        assert!(err.contains("EOF mid-header"), "got: {err}");
    }

    #[tokio::test]
    async fn select_cancel_ticker_does_not_corrupt_multi_chunk_toolhost_frame() {
        // Stream a 48 KiB ToolhostFrame::Harness slowly across a small duplex pipe
        // while a biased periodic ticker repeatedly cancels the select! branch mid-header
        // and mid-body. Before cancel-safe framing, dropping read_toolhost_frame mid-body
        // lost bytes and parsed base64 payload bytes as the next 4-byte frame length.
        let expected = ToolhostFrame::Harness {
            data_b64: kata_toolhost_protocol::Chunk::new(vec![b'A'; 48 * 1024]).unwrap(),
        };
        let encoded = encode_frame(&expected).expect("encode toolhost frame");
        let (mut tx, rx) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            // Write 2 header bytes first (force mid-header cancellation), then rest in small chunks.
            tx.write_all(&encoded[..2]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            for chunk in encoded[2..].chunks(1024) {
                tx.write_all(chunk).await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            drop(tx);
        });

        let mut reader = ToolhostReader::new(Box::new(rx));
        let mut ticker = tokio::time::interval(Duration::from_millis(2));
        let mut ticks = 0_usize;
        let received = loop {
            tokio::select! {
                biased;
                _ = ticker.tick() => {
                    ticks += 1;
                }
                res = read_toolhost_frame(&mut reader) => {
                    break res.expect("multi-chunk frame must survive select! cancellation");
                }
            }
        };
        writer.await.unwrap();
        assert!(
            ticks > 0,
            "test must actually trigger select! ticks mid-frame"
        );
        assert_eq!(received, Some(expected));
    }
}
