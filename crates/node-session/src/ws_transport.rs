//! Outbound WebSocket Remote Node Session server and client (ADR 0003 S2,
//! ADR 0005 Layer 3).
//!
//! * `kata-node` dials OUTBOUND (`RemoteNodeClient::connect`) — requiring zero
//!   inbound firewall ports on execution hosts.
//! * Both sides perform mutual Ed25519 authentication (`NodeHello` verified
//!   against [`NodeRegistry`], `ControlWelcome` verified against the node's
//!   pinned `control_public_key`).
//! * After handshake, the node runs an automatic `CLOCK_BOOTTIME` lease-renewal
//!   loop (`T_renew = 5 s`, `L = 20 s`) publishing every newly granted
//!   `D = t_send + L` on a `watch::Receiver<u64>` so the worker supervisor can
//!   push `SupervisorFrame::LeaseUntil` straight to `kata-provider-youki`.
//! * `RemoteNodeTransport` implements [`kata_transport::WorkerTransport`] and
//!   `RemoteNodeClient` implements [`kata_transport::WorkerSideTransport`]
//!   (with cancel-safe `mpsc::Receiver`-backed `recv_control`).

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use futures::{SinkExt as _, StreamExt as _};
use kata_crypto::{SigningKey, VerifyingKey};
use kata_transport::transport::{WorkerSideTransport, WorkerTransport};
use kata_transport::types::{CheckedDispatchFrame, DispatchFrame, WorkerControl, WorkerMessage};
use kata_types::error::{KataError, KataResult};
use parking_lot::Mutex;
use rand::RngCore as _;
use rustls::pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::HeaderValue;

use crate::clock::{
    ControlLeaseTracker, LEASE_RENEW_INTERVAL_MS, LEASE_TTL_MS, NodeLeaseWindow, boottime_ns,
};
use crate::enrollment::{AdmittedNode, NodeRegistry, SessionError};
use crate::intake::{
    AttemptEffectClass, INTAKE_JOURNAL_SCHEMA_VERSION, IntakeEntry, settle_open_attempt,
};
use crate::protocol::{
    CompileBundleRequest, CompileBundleResult, ControlHandshakeResponse, ControlJoinAccepted,
    ControlJoinAcceptedPayload, ControlJoinResponse, ControlRefusalCode, ControlToNodeFrame,
    ControlWelcome, ControlWelcomePayload, GatewaySliceGrant, HelloMode, NODE_JOIN_FRAME_TAG,
    NODE_SESSION_PROTOCOL_VERSION, NodeAvailability, NodeHello, NodeHelloPayload,
    NodeIsolationClass, NodeJoinPayload, NodeJoinRequest, NodeToControlFrame, SettledAttempt,
    SliceRefillOutcome, validate_node_availability,
};

/// Optional control-plane hook that mints a per-attempt credential-free
/// [`GatewaySliceGrant`] before a [`DispatchFrame`] is transmitted to a remote
/// `kata-node` over WebSocket.
#[async_trait]
pub trait GatewaySliceMinter: Send + Sync {
    /// Inspect `frame` (e.g. load the `Capsule` from CAS) and, if it is an
    /// `Agent` stage, mint a spend slice against `kata-gateway` /
    /// `cloudflare/gateway/` bound to `node`. Return `Ok(None)` for non-agent
    /// (`Command`) stages.
    async fn mint_for_dispatch(
        &self,
        node: &AdmittedNode,
        frame: &DispatchFrame,
    ) -> Result<Option<GatewaySliceGrant>, String>;
}

/// Optional control-plane hook that handles live `SliceRefillRequest` frames
/// from an authenticated remote `kata-node` (ADR 0003 §5).
#[async_trait]
pub trait GatewaySliceRefiller: Send + Sync {
    /// Escrow additional headroom for `slice_id` / `attempt_id` from durable
    /// scopes and push `POST /control/v1/slices/{id}/refill` to the gateway.
    async fn refill_slice(
        &self,
        node: &AdmittedNode,
        slice_id: &str,
        attempt_id: &str,
        requested_tokens: Option<u64>,
        requested_cost_micros: Option<u64>,
    ) -> SliceRefillOutcome;
}

/// Control-plane authority hook bridging [`RemoteNodeSessionServer`] directly
/// to durable `operational.db` state during `Hello`/`Resume` (ADR 0003 §4,
/// `LeaseOrder.tla`, `Restore.tla`).
///
/// Every method executes **before** [`ControlWelcome`] is signed and sent on
/// the wire so a node never receives a `Welcome` whose prior-incarnation
/// settlements or lapse markers are not yet durable.
#[async_trait]
pub trait SessionAuthorityHook: Send + Sync {
    /// Return `true` if `(node_id, node_generation, node_incarnation)` has
    /// already been durably marked lapsed/settled (`LeaseOrder.tla::cLapsed`).
    fn is_incarnation_lapsed(
        &self,
        node_id: &str,
        node_generation: u64,
        node_incarnation: u64,
    ) -> Result<bool, String>;

    /// Query all still-open dispatched attempts attributed to this node from
    /// prior incarnations so `Hello` computes authoritative intake verdicts.
    fn open_attempts_for_node(
        &self,
        node_id: &str,
        node_name: &str,
        prev_generation: u64,
        prev_incarnation: u64,
    ) -> Result<Vec<PriorOpenAttempt>, String>;

    /// Atomically close any gateway slices, commit `Hello`'s settlement verdicts,
    /// and durably lapse `(prev_generation, prev_incarnation)` BEFORE
    /// `ControlWelcome` is sent.
    async fn commit_hello_settlement(
        &self,
        node_id: &str,
        node_name: &str,
        prev_generation: u64,
        prev_incarnation: u64,
        settled: &[SettledAttempt],
    ) -> Result<(), String>;

    /// Return the per-node async mutex serializing `Hello`/`Resume` against
    /// lease-expiry settlement sweeps (`LeaseOrder.tla::NoCapsuleAfterSettlement`).
    fn node_lifecycle_lock(&self, _node_id: &str, _node_name: &str) -> Arc<tokio::sync::Mutex<()>> {
        Arc::new(tokio::sync::Mutex::new(()))
    }
}

const CHANNEL_CAPACITY: usize = 256;
const MAX_UNCONFIRMED_DURABLE_MESSAGES: usize = 256;

fn is_durable_worker_message(msg: &WorkerMessage) -> bool {
    !matches!(
        msg,
        WorkerMessage::Heartbeat(_) | WorkerMessage::CapsuleProgress { .. }
    )
}

/// Concurrent-assignment capacity a connected node is registered with.
///
/// The enrolled grant (`kata node token create --slots N`) is the ceiling; a node may
/// advertise fewer slots in its signed `NodeHello` but never more. An advertised or
/// granted `0` is treated as `1`, so the result is always `>= 1`.
#[must_use]
pub fn effective_session_slots(advertised_slots: u32, granted_slots: u32) -> u32 {
    advertised_slots.max(1).min(granted_slots.max(1))
}

/// Policy and identity configuration for `kata-control`'s session server.
#[derive(Clone)]
pub struct ControlSessionConfig {
    /// Control plane's Ed25519 signing key.
    pub control_signing_key: SigningKey,
    /// Control plane's current incarnation (bumped on process restart).
    pub control_incarnation: u64,
    /// Control plane's current durable generation (bumped on restore).
    pub control_generation: u64,
    /// Required kata release string.
    pub expected_release: String,
    /// Optional required executor term digest (hex); `None` accepts any non-empty term.
    pub expected_executor_term_hex: Option<String>,
    /// Granted lease TTL (`L`, default 20_000 ms).
    pub lease_ttl_ms: u64,
    /// Renewal interval (`T_renew`, default 5_000 ms).
    pub renew_interval_ms: u64,
    /// Measured provider/node kill bound `K` (ms) for settlement calculation.
    pub kill_bound_ms: u64,
    /// Safety slack (ms) added above `L*(1+ρ) + K`.
    pub settlement_slack_ms: u64,
}

impl std::fmt::Debug for ControlSessionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlSessionConfig")
            .field("control_incarnation", &self.control_incarnation)
            .field("control_generation", &self.control_generation)
            .field("expected_release", &self.expected_release)
            .field("lease_ttl_ms", &self.lease_ttl_ms)
            .field("renew_interval_ms", &self.renew_interval_ms)
            .finish_non_exhaustive()
    }
}

/// An open attempt from a prior incarnation awaiting settlement on `Hello`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriorOpenAttempt {
    /// Attempt identifier.
    pub attempt_id: String,
    /// Whether this attempt uses gateway marks (embedded harness from Layer 4).
    pub uses_gateway_marks: bool,
    /// Whether this attempt may produce external effects (`NetPolicy::Egress`,
    /// `Agent` stage, gateway slices, or forge intents). `false` ONLY for proven
    /// `NetPolicy::Offline` non-agent shell capsules with zero gateway slices
    /// and zero forge intents (ADR 0008).
    pub has_external_effects: bool,
    /// Whether `kata-control` already wrote the dispatch frame to the wire.
    pub frame_written: bool,
}

/// Outcome of accepting one WebSocket connection on `--node-session-listen`:
/// either an authenticated live worker session (`Hello`/`Resume`), or a one-shot
/// node enrollment (`kata-worker join <token>`) that durably admitted the node's key.
pub enum IncomingNodeStream {
    /// Authenticated remote worker session ready for dispatch.
    Session(ConnectedNodeSession),
    /// One-shot enrollment completed; the node's Ed25519 key is now admitted.
    Enrolled(AdmittedNode),
}

/// Outcome returned when `RemoteNodeSessionServer` accepts an authenticated node.
pub struct ConnectedNodeSession {
    /// Admitted node record after committing `(generation, incarnation)`.
    pub node: AdmittedNode,
    /// Executor term digest attested in the node's signed `NodeHello`.
    pub executor_term_hex: String,
    /// Isolation class attested in the node's signed `NodeHello` (`oci` or `microvm`).
    pub isolation_class: NodeIsolationClass,
    /// Whether this node attested a configured build-cache store (`--build-cache-dir`
    /// or `--build-cache-r2`) in its signed `NodeHello` (ADR 0007).
    pub build_cache_available: bool,
    /// Availability class attested in the node's signed `NodeHello`
    /// (`always_on` or `intermittent`, ADR 0008).
    pub availability: NodeAvailability,
    /// Bounded `CLOCK_BOOTTIME` suspend window in milliseconds attested in the
    /// node's signed `NodeHello` (`0` for `always_on`; `1..=MAX_SUSPEND_WINDOW_MS`
    /// for `intermittent`, ADR 0008).
    pub suspend_window_ms: u64,
    /// Concurrent-assignment slots the node is registered with: its advertised
    /// `NodeHello` slots clamped to the enrolled grant (see [`effective_session_slots`]).
    pub slots: u32,
    /// Settled verdicts for any open attempts from the node's prior incarnation.
    pub settled_attempts: Vec<SettledAttempt>,
    /// `true` when this connection arrived via `HelloMode::Resume` (live
    /// capsules kept running across a transient drop or control restart).
    pub is_resume: bool,
    /// Attempt IDs the node attested it is still actively holding in `Resume`.
    pub held_attempts: Vec<String>,
    /// Durable intake journal snapshot reported by the node in `Hello`/`Resume`.
    pub prior_intake: Vec<IntakeEntry>,
    /// Main-side transport implementing [`WorkerTransport`].
    pub transport: Arc<RemoteNodeTransport>,
    /// Per-node lifecycle mutex guard held across handshake -> lease registration
    /// so `sweep_expired_remote_leases_once` cannot race a live `Hello`/`Resume`.
    pub lifecycle_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

/// Main-side WebSocket transport for one authenticated remote `kata-node`.
pub struct RemoteNodeTransport {
    admitted_node: AdmittedNode,
    outbound_tx: mpsc::Sender<ControlToNodeFrame>,
    inbound_rx: tokio::sync::Mutex<mpsc::Receiver<WorkerMessage>>,
    alive: Arc<AtomicBool>,
    lease_tracker: Arc<Mutex<ControlLeaseTracker>>,
    effective_slots_rx: watch::Receiver<u32>,
    slice_minter: Mutex<Option<Arc<dyn GatewaySliceMinter>>>,
    slice_refiller: Arc<Mutex<Option<Arc<dyn GatewaySliceRefiller>>>>,
    pending_compiles: Arc<Mutex<HashMap<String, oneshot::Sender<CompileBundleResult>>>>,
    io_task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for RemoteNodeTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteNodeTransport")
            .field("node_id", &self.admitted_node.node_id)
            .field("node_name", &self.admitted_node.node_name)
            .field("incarnation", &self.admitted_node.current_incarnation)
            .field("alive", &self.alive.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl RemoteNodeTransport {
    /// Stable node ULID.
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.admitted_node.node_id
    }

    /// Operator-chosen node name.
    #[must_use]
    pub fn node_name(&self) -> &str {
        &self.admitted_node.node_name
    }

    /// Committed node incarnation bound to this session.
    #[must_use]
    pub const fn incarnation(&self) -> u64 {
        self.admitted_node.current_incarnation
    }

    /// Attach a [`GatewaySliceMinter`] so every dispatched `Agent` capsule
    /// receives a fresh credential-free [`GatewaySliceGrant`] ahead of its
    /// `Dispatch` frame on the ordered WebSocket stream.
    pub fn set_slice_minter(&self, minter: Arc<dyn GatewaySliceMinter>) {
        *self.slice_minter.lock() = Some(minter);
    }

    /// Attach a [`GatewaySliceRefiller`] answering live `SliceRefillRequest`
    /// frames over this node's WebSocket session (ADR 0003 §5).
    pub fn set_slice_refiller(&self, refiller: Arc<dyn GatewaySliceRefiller>) {
        *self.slice_refiller.lock() = Some(refiller);
    }

    /// Snapshot of this session's `CLOCK_BOOTTIME` settlement tracker.
    #[must_use]
    pub fn lease_tracker(&self) -> ControlLeaseTracker {
        *self.lease_tracker.lock()
    }

    /// Shared live handle on this session's `CLOCK_BOOTTIME` settlement tracker
    /// (updated on every `LeaseRenew` grant and read by the lease settlement sweep).
    #[must_use]
    pub fn lease_tracker_handle(&self) -> Arc<Mutex<ControlLeaseTracker>> {
        Arc::clone(&self.lease_tracker)
    }

    /// Current effective concurrent slot ceiling (`min(advertised, granted)`),
    /// updated live on each lease renewal when an operator adjusts the node's
    /// granted slots in `NodeRegistry`.
    #[must_use]
    pub fn effective_slots(&self) -> u32 {
        *self.effective_slots_rx.borrow()
    }

    /// Subscribe to live effective-slot updates for this connected session.
    #[must_use]
    pub fn subscribe_effective_slots(&self) -> watch::Receiver<u32> {
        self.effective_slots_rx.clone()
    }

    /// Offload a digest-verified Starlark `CompileBundle` request to this connected
    /// remote node and await its `BundleCompiled` reply (ADR 0009).
    pub async fn compile_bundle(
        &self,
        req: CompileBundleRequest,
    ) -> Result<CompileBundleResult, SessionError> {
        if !self.alive.load(Ordering::Acquire) {
            return Err(SessionError::Transport(
                "remote node session is closed".to_owned(),
            ));
        }
        let request_id = req.request_id.clone();
        let (tx, rx) = oneshot::channel();
        self.pending_compiles.lock().insert(request_id.clone(), tx);
        if self
            .outbound_tx
            .send(ControlToNodeFrame::CompileBundle {
                request_id: req.request_id,
                bundle_digest_hex: req.bundle_digest_hex,
                source_files: req.source_files,
                entry_file: req.entry_file,
                inputs_json: req.inputs_json,
                subworkflows: req.subworkflows,
                expected_program_hash: req.expected_program_hash,
                deployment_facts_json: req.deployment_facts_json,
            })
            .await
            .is_err()
        {
            self.pending_compiles.lock().remove(&request_id);
            return Err(SessionError::Transport(
                "remote node outbound channel closed during CompileBundle".to_owned(),
            ));
        }
        rx.await.map_err(|_| {
            SessionError::Transport(
                "remote node session closed before BundleCompiled arrived".to_owned(),
            )
        })
    }

    /// Immediately terminate this live session upon node revocation, giving the
    /// WebSocket I/O task a bounded window to flush the `Revoked` frame on the
    /// wire before aborting it.
    pub async fn terminate_revoked(&self, reason: impl Into<String>) {
        let _ = self
            .outbound_tx
            .send(ControlToNodeFrame::Revoked {
                reason: reason.into(),
            })
            .await;
        self.alive.store(false, Ordering::Release);
        let handle = self.io_task.lock().take();
        if let Some(mut handle) = handle
            && tokio::time::timeout(Duration::from_millis(500), &mut handle)
                .await
                .is_err()
        {
            handle.abort();
        }
    }
}

#[async_trait]
impl WorkerTransport for RemoteNodeTransport {
    async fn dispatch(&self, frame: CheckedDispatchFrame) -> KataResult<()> {
        if !self.is_alive() {
            return Err(KataError::Network("remote node session is closed".into()));
        }
        let inner = frame.into_inner();
        let minter = self.slice_minter.lock().clone();
        if let Some(minter) = minter {
            let grant = minter
                .mint_for_dispatch(&self.admitted_node, &inner)
                .await
                .map_err(|err| {
                    KataError::Network(format!(
                        "mint Model Gateway slice for remote dispatch: {err}"
                    ))
                })?;
            if let Some(grant) = grant {
                self.outbound_tx
                    .send(ControlToNodeFrame::GatewaySlice(grant))
                    .await
                    .map_err(|_| {
                        KataError::Network("remote node outbound channel closed".into())
                    })?;
            }
        }
        self.outbound_tx
            .send(ControlToNodeFrame::Dispatch(inner))
            .await
            .map_err(|_| KataError::Network("remote node outbound channel closed".into()))
    }

    async fn send_control(&self, control: WorkerControl) -> KataResult<()> {
        if !self.is_alive() {
            return Err(KataError::Network("remote node session is closed".into()));
        }
        self.outbound_tx
            .send(ControlToNodeFrame::Control(control))
            .await
            .map_err(|_| KataError::Network("remote node outbound channel closed".into()))
    }

    async fn recv(&self) -> KataResult<WorkerMessage> {
        let mut rx = self.inbound_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| KataError::Network("remote node session closed".into()))
    }

    async fn shutdown(&self) -> KataResult<()> {
        self.alive.store(false, Ordering::Release);
        if let Some(handle) = self.io_task.lock().take() {
            handle.abort();
        }
        Ok(())
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn peer_pid(&self) -> Option<u32> {
        // Remote host: no local SO_PEERCRED PID.
        None
    }

    fn kind(&self) -> &'static str {
        "remote_ws"
    }
}

type PinnedAvailabilityMap = HashMap<(String, u64, u64), (NodeAvailability, u64)>;

/// Control-plane WebSocket listener accepting outbound-dialing `kata-node` hosts.
pub struct RemoteNodeSessionServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    registry: Arc<NodeRegistry>,
    config: ControlSessionConfig,
    /// Open attempts from prior incarnations keyed by node_id (supplied by caller/scheduler
    /// in unit tests when no `authority_hook` is installed).
    prior_open_attempts: Arc<Mutex<HashMap<String, Vec<PriorOpenAttempt>>>>,
    /// Optional durable control-plane authority hook (`operational.db` lapse fence +
    /// atomic pre-Welcome settlement).
    authority_hook: Option<Arc<dyn SessionAuthorityHook>>,
    /// Per-incarnation `(availability, suspend_window_ms)` pinned at `Hello` so
    /// a node cannot mutate its availability class or stretch its suspend window
    /// mid-incarnation across `HelloMode::Resume` (ADR 0008).
    pinned_availability: Arc<Mutex<PinnedAvailabilityMap>>,
}

impl RemoteNodeSessionServer {
    /// Bind a new Remote Node Session WebSocket server on `bind_addr`.
    pub async fn bind(
        bind_addr: &str,
        registry: Arc<NodeRegistry>,
        config: ControlSessionConfig,
    ) -> Result<Self, SessionError> {
        let listener = TcpListener::bind(bind_addr).await.map_err(|err| {
            SessionError::Transport(format!("bind node session listener {bind_addr}: {err}"))
        })?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| SessionError::Transport(format!("read local_addr: {err}")))?;
        Ok(Self {
            listener,
            local_addr,
            registry,
            config,
            prior_open_attempts: Arc::new(Mutex::new(HashMap::new())),
            authority_hook: None,
            pinned_availability: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Install the control-plane [`SessionAuthorityHook`] backing durable
    /// lapsed-incarnation checks and atomic pre-`Welcome` `Hello` settlement.
    #[must_use]
    pub fn with_authority_hook(mut self, hook: Arc<dyn SessionAuthorityHook>) -> Self {
        self.authority_hook = Some(hook);
        self
    }

    /// Concrete bound socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// WebSocket URL (`ws://<addr>`) for connecting nodes.
    #[must_use]
    pub fn ws_url(&self) -> String {
        format!("ws://{}", self.local_addr)
    }

    /// Register prior open attempts for `node_id` so the next `Hello` settles
    /// them atomically according to ADR 0003 §4's intake verdict table.
    pub fn set_prior_open_attempts(&self, node_id: impl Into<String>, open: Vec<PriorOpenAttempt>) {
        self.prior_open_attempts.lock().insert(node_id.into(), open);
    }

    /// Accept the next raw incoming TCP connection so callers can spawn
    /// [`Self::handshake_stream`] concurrently without blocking the accept loop.
    pub async fn accept_tcp(&self) -> Result<TcpStream, SessionError> {
        let (stream, _peer) = self
            .listener
            .accept()
            .await
            .map_err(|err| SessionError::Transport(format!("accept tcp: {err}")))?;
        Ok(stream)
    }

    /// Accept the next incoming TCP connection, upgrade to WebSocket, run the
    /// mutual Ed25519 `Hello`/`Resume` handshake, and return the live session.
    pub async fn accept_one(&self) -> Result<ConnectedNodeSession, SessionError> {
        let stream = self.accept_tcp().await?;
        self.handshake_stream(stream).await
    }

    /// Upgrade an accepted TCP stream to WebSocket and run either a one-shot
    /// `NodeJoinRequest` enrollment (`kata-worker join <token>`) or a mutual
    /// Ed25519 `NodeHello`/`Resume` session handshake.
    pub async fn accept_or_enroll_stream(
        &self,
        stream: TcpStream,
    ) -> Result<IncomingNodeStream, SessionError> {
        let mut ws = tokio_tungstenite::accept_async(stream)
            .await
            .map_err(|err| SessionError::Transport(format!("ws server upgrade: {err}")))?;

        let first_msg = ws
            .next()
            .await
            .ok_or_else(|| SessionError::Transport("peer closed before first frame".to_owned()))?
            .map_err(|err| SessionError::Transport(format!("read first frame: {err}")))?;

        let first_text = match first_msg {
            Message::Text(text) => text.to_string(),
            Message::Binary(bytes) => String::from_utf8(bytes.to_vec()).map_err(|err| {
                SessionError::Transport(format!("invalid UTF-8 handshake frame: {err}"))
            })?,
            other => {
                return Err(SessionError::Transport(format!(
                    "expected text/binary handshake frame, got {other:?}"
                )));
            }
        };

        let is_join_frame = serde_json::from_str::<serde_json::Value>(&first_text)
            .ok()
            .and_then(|v| v.get("frame").and_then(|f| f.as_str()).map(str::to_owned))
            .is_some_and(|tag| tag == NODE_JOIN_FRAME_TAG);

        if is_join_frame {
            let admitted = self.handle_node_join(ws, &first_text).await?;
            return Ok(IncomingNodeStream::Enrolled(admitted));
        }

        let connected = self.complete_hello_handshake(ws, &first_text).await?;
        Ok(IncomingNodeStream::Session(connected))
    }

    async fn send_join_refuse(
        ws: &mut tokio_tungstenite::WebSocketStream<TcpStream>,
        code: String,
        reason: String,
    ) -> Result<AdmittedNode, SessionError> {
        let resp = ControlJoinResponse::Refused {
            code: code.clone(),
            reason: reason.clone(),
        };
        if let Ok(encoded) = serde_json::to_string(&resp) {
            let _ = ws.send(Message::Text(encoded.into())).await;
        }
        let _ = ws.close(None).await;
        Err(SessionError::HandshakeRefused { code, reason })
    }

    async fn handle_node_join(
        &self,
        mut ws: tokio_tungstenite::WebSocketStream<TcpStream>,
        raw_text: &str,
    ) -> Result<AdmittedNode, SessionError> {
        let req: NodeJoinRequest = match serde_json::from_str(raw_text) {
            Ok(req) => req,
            Err(err) => {
                return Self::send_join_refuse(
                    &mut ws,
                    "malformed_join_request".to_owned(),
                    format!("decode NodeJoinRequest: {err}"),
                )
                .await;
            }
        };

        if req.payload.protocol_version != NODE_SESSION_PROTOCOL_VERSION {
            return Self::send_join_refuse(
                &mut ws,
                ControlRefusalCode::UnsupportedProtocol.as_str().to_owned(),
                format!(
                    "unsupported protocol version {}, expected {NODE_SESSION_PROTOCOL_VERSION}",
                    req.payload.protocol_version
                ),
            )
            .await;
        }

        let node_key = match req.verify_signature() {
            Ok(key) => key,
            Err(err) => {
                return Self::send_join_refuse(
                    &mut ws,
                    ControlRefusalCode::InvalidSignature.as_str().to_owned(),
                    err.to_string(),
                )
                .await;
            }
        };

        let now_unix = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
        let admitted = match self.registry.admit_node(
            &req.payload.token_id,
            &req.payload.secret_hex,
            &node_key,
            now_unix,
        ) {
            Ok(admitted) => admitted,
            Err(SessionError::InvalidJoinToken(reason)) => {
                return Self::send_join_refuse(&mut ws, "invalid_join_token".to_owned(), reason)
                    .await;
            }
            Err(SessionError::RestoreMirrorAdoptionPending) => {
                return Self::send_join_refuse(
                    &mut ws,
                    ControlRefusalCode::RestoreAdoptionPending
                        .as_str()
                        .to_owned(),
                    SessionError::RestoreMirrorAdoptionPending.to_string(),
                )
                .await;
            }
            Err(err) => {
                return Self::send_join_refuse(
                    &mut ws,
                    "enrollment_failed".to_owned(),
                    err.to_string(),
                )
                .await;
            }
        };

        let accepted_payload = ControlJoinAcceptedPayload {
            protocol_version: NODE_SESSION_PROTOCOL_VERSION,
            node_id: admitted.node_id.clone(),
            node_name: admitted.node_name.clone(),
            slots: admitted.slots,
            control_public_key_hex: hex::encode(
                self.config.control_signing_key.verifying_key().to_bytes(),
            ),
            node_public_key_hex: admitted.public_key_hex.clone(),
            node_nonce_hex: req.payload.node_nonce_hex,
        };
        let accepted =
            ControlJoinAccepted::sign(accepted_payload, &self.config.control_signing_key)?;
        let encoded = serde_json::to_string(&ControlJoinResponse::Accepted(accepted))
            .map_err(|err| SessionError::Storage(format!("encode ControlJoinResponse: {err}")))?;
        tokio::time::timeout(
            Duration::from_secs(5),
            ws.send(Message::Text(encoded.into())),
        )
        .await
        .map_err(|_| SessionError::Transport("timed out sending ControlJoinAccepted".to_owned()))?
        .map_err(|err| SessionError::Transport(format!("send ControlJoinAccepted: {err}")))?;
        let _ = ws.close(None).await;
        Ok(admitted)
    }

    /// Upgrade an accepted TCP stream to WebSocket and run the mutual Ed25519
    /// `Hello`/`Resume` handshake.
    pub async fn handshake_stream(
        &self,
        stream: TcpStream,
    ) -> Result<ConnectedNodeSession, SessionError> {
        let mut ws = tokio_tungstenite::accept_async(stream)
            .await
            .map_err(|err| SessionError::Transport(format!("ws server upgrade: {err}")))?;

        let first_msg = ws
            .next()
            .await
            .ok_or_else(|| SessionError::Transport("peer closed before NodeHello".to_owned()))?
            .map_err(|err| SessionError::Transport(format!("read NodeHello: {err}")))?;

        let hello_text = match first_msg {
            Message::Text(text) => text.to_string(),
            Message::Binary(bytes) => String::from_utf8(bytes.to_vec()).map_err(|err| {
                SessionError::Transport(format!("invalid UTF-8 NodeHello: {err}"))
            })?,
            other => {
                return Err(SessionError::Transport(format!(
                    "expected text/binary NodeHello frame, got {other:?}"
                )));
            }
        };

        self.complete_hello_handshake(ws, &hello_text).await
    }

    #[allow(clippy::too_many_lines)]
    async fn complete_hello_handshake(
        &self,
        mut ws: tokio_tungstenite::WebSocketStream<TcpStream>,
        hello_text: &str,
    ) -> Result<ConnectedNodeSession, SessionError> {
        let hello: NodeHello = serde_json::from_str(hello_text)
            .map_err(|err| SessionError::Transport(format!("decode NodeHello: {err}")))?;

        match self.validate_and_commit_hello(&hello).await {
            Ok((node, settled_attempts, welcome, lifecycle_guard)) => {
                let (is_resume, held_attempts) = match &hello.payload.mode {
                    HelloMode::Hello => (false, Vec::new()),
                    HelloMode::Resume { held_attempts, .. } => (true, held_attempts.clone()),
                };
                let advertised_slots = hello.payload.slots;
                let slots = effective_session_slots(advertised_slots, node.slots);
                if advertised_slots == 0 || advertised_slots > node.slots {
                    tracing::warn!(
                        node_id = %node.node_id,
                        node_name = %node.node_name,
                        advertised_slots,
                        granted_slots = node.slots,
                        effective_slots = slots,
                        "node advertised slots outside its enrolled grant; clamping"
                    );
                }
                let encoded = serde_json::to_string(&ControlHandshakeResponse::Welcome(welcome))
                    .map_err(|err| SessionError::Storage(format!("encode Welcome: {err}")))?;
                tokio::time::timeout(
                    Duration::from_secs(5),
                    ws.send(Message::Text(encoded.into())),
                )
                .await
                .map_err(|_| SessionError::Transport("timed out sending Welcome".to_owned()))?
                .map_err(|err| SessionError::Transport(format!("send Welcome: {err}")))?;

                let t_recv_ns = boottime_ns();
                let effective_lease_ttl_ms = match hello.payload.availability {
                    NodeAvailability::AlwaysOn => self.config.lease_ttl_ms,
                    NodeAvailability::Intermittent => self
                        .config
                        .lease_ttl_ms
                        .saturating_add(hello.payload.suspend_window_ms),
                };
                let lease_tracker = Arc::new(Mutex::new(ControlLeaseTracker::new(
                    t_recv_ns,
                    effective_lease_ttl_ms,
                    self.config.kill_bound_ms,
                    self.config.settlement_slack_ms,
                )));
                let alive = Arc::new(AtomicBool::new(true));
                let (effective_slots_tx, effective_slots_rx) = watch::channel(slots);
                let (outbound_tx, mut outbound_rx) =
                    mpsc::channel::<ControlToNodeFrame>(CHANNEL_CAPACITY);
                let (inbound_tx, inbound_rx) = mpsc::channel::<WorkerMessage>(CHANNEL_CAPACITY);
                let slice_refiller: Arc<Mutex<Option<Arc<dyn GatewaySliceRefiller>>>> =
                    Arc::new(Mutex::new(None));
                let pending_compiles: Arc<
                    Mutex<HashMap<String, oneshot::Sender<CompileBundleResult>>>,
                > = Arc::new(Mutex::new(HashMap::new()));

                let task_alive = Arc::clone(&alive);
                let task_lease = Arc::clone(&lease_tracker);
                let task_refiller = Arc::clone(&slice_refiller);
                let task_compiles = Arc::clone(&pending_compiles);
                let task_node = node.clone();
                let lease_ttl_ms = self.config.lease_ttl_ms;
                let outbound_tx_for_renew = outbound_tx.clone();
                let registry = Arc::clone(&self.registry);
                let node_key = crate::protocol::decode_verifying_key(&node.public_key_hex)?;

                let io_task = tokio::spawn(async move {
                    let (mut ws_sink, mut ws_stream) = ws.split();
                    loop {
                        tokio::select! {
                            maybe_out = outbound_rx.recv() => {
                                let Some(frame) = maybe_out else {
                                    break;
                                };
                                let is_revoked = matches!(frame, ControlToNodeFrame::Revoked { .. });
                                let Ok(text) = serde_json::to_string(&frame) else {
                                    break;
                                };
                                if ws_sink.send(Message::Text(text.into())).await.is_err() {
                                    break;
                                }
                                if is_revoked {
                                    let _ = ws_sink.close().await;
                                    break;
                                }
                            }
                            maybe_in = ws_stream.next() => {
                                let Some(Ok(msg)) = maybe_in else {
                                    break;
                                };
                                match msg {
                                    Message::Text(text) => {
                                        let Ok(frame) = serde_json::from_str::<NodeToControlFrame>(&text) else {
                                            break;
                                        };
                                        match frame {
                                            NodeToControlFrame::LeaseRenew { seq, .. } => {
                                                // Refuse lease renewal immediately if the node was revoked live,
                                                // flushing `Revoked` directly on `ws_sink` before closing so the
                                                // node observes revocation instead of dropping into `Resume`.
                                                let Ok(admitted) = registry.verify_admitted_key(&node_key) else {
                                                    if let Ok(revoked_text) = serde_json::to_string(
                                                        &ControlToNodeFrame::Revoked {
                                                            reason: "node_revoked during lease renewal".to_owned(),
                                                        },
                                                    ) {
                                                        let _ = ws_sink
                                                            .send(Message::Text(revoked_text.into()))
                                                            .await;
                                                        let _ = ws_sink.close().await;
                                                    }
                                                    break;
                                                };
                                                let updated_slots = effective_session_slots(
                                                    advertised_slots,
                                                    admitted.slots,
                                                );
                                                effective_slots_tx.send_if_modified(|current| {
                                                    if *current == updated_slots {
                                                        false
                                                    } else {
                                                        *current = updated_slots;
                                                        true
                                                    }
                                                });
                                                let now_ns = boottime_ns();
                                                if !task_lease.lock().record_grant(now_ns) {
                                                    // Lease sweep already latched this session lapsed;
                                                    // NEVER send `LeaseGranted` after settlement begins.
                                                    let _ = ws_sink.close().await;
                                                    break;
                                                }
                                                let _ = outbound_tx_for_renew.try_send(ControlToNodeFrame::LeaseGranted {
                                                    seq,
                                                    lease_ttl_ms,
                                                    control_boottime_ns: now_ns,
                                                });
                                            }
                                            NodeToControlFrame::WorkerMessage(wmsg) => {
                                                if inbound_tx.send(*wmsg).await.is_err() {
                                                    break;
                                                }
                                            }
                                            NodeToControlFrame::SliceRefillRequest {
                                                request_id,
                                                slice_id,
                                                attempt_id,
                                                requested_tokens,
                                                requested_cost_micros,
                                            } => {
                                                let refiller = task_refiller.lock().clone();
                                                let tx = outbound_tx_for_renew.clone();
                                                let node_for_refill = task_node.clone();
                                                // Spawn so sibling-close wait never stalls lease renewals or
                                                // WorkerMessage pumping on this WebSocket connection.
                                                tokio::spawn(async move {
                                                    let outcome = match refiller {
                                                        Some(r) => {
                                                            r.refill_slice(
                                                                &node_for_refill,
                                                                &slice_id,
                                                                &attempt_id,
                                                                requested_tokens,
                                                                requested_cost_micros,
                                                            )
                                                            .await
                                                        }
                                                        None => SliceRefillOutcome::Denied {
                                                            code: "refill_unconfigured".to_owned(),
                                                            reason: "gateway slice refiller is not configured on control plane".to_owned(),
                                                        },
                                                    };
                                                    let _ = tx
                                                        .send(ControlToNodeFrame::SliceRefillResult {
                                                            request_id,
                                                            slice_id,
                                                            outcome,
                                                        })
                                                        .await;
                                                });
                                            }
                                            NodeToControlFrame::BundleCompiled {
                                                request_id,
                                                bundle_digest_hex,
                                                program_digest_hex,
                                                program_json,
                                                error,
                                                signature_hex,
                                            } => {
                                                if let Some(tx) =
                                                    task_compiles.lock().remove(&request_id)
                                                {
                                                    let _ = tx.send(CompileBundleResult {
                                                        request_id,
                                                        bundle_digest_hex,
                                                        program_digest_hex,
                                                        program_json,
                                                        error,
                                                        signature_hex,
                                                    });
                                                }
                                            }
                                        }
                                    }
                                    Message::Ping(payload) => {
                                        let _ = ws_sink.send(Message::Pong(payload)).await;
                                    }
                                    Message::Close(_) => break,
                                    _ => {}
                                }
                            }
                        }
                    }
                    task_alive.store(false, Ordering::Release);
                    task_compiles.lock().clear();
                });

                let transport = Arc::new(RemoteNodeTransport {
                    admitted_node: node.clone(),
                    outbound_tx,
                    inbound_rx: tokio::sync::Mutex::new(inbound_rx),
                    alive,
                    lease_tracker,
                    effective_slots_rx,
                    slice_minter: Mutex::new(None),
                    slice_refiller,
                    pending_compiles,
                    io_task: Mutex::new(Some(io_task)),
                });

                Ok(ConnectedNodeSession {
                    node,
                    executor_term_hex: hello.payload.executor_term_hex,
                    isolation_class: hello.payload.isolation_class,
                    build_cache_available: hello.payload.build_cache_available,
                    availability: hello.payload.availability,
                    suspend_window_ms: hello.payload.suspend_window_ms,
                    slots,
                    settled_attempts,
                    is_resume,
                    held_attempts,
                    prior_intake: hello.payload.prior_intake,
                    transport,
                    lifecycle_guard,
                })
            }
            Err((code, reason)) => {
                let refuse = ControlHandshakeResponse::Refuse {
                    code,
                    reason: reason.clone(),
                };
                if let Ok(encoded) = serde_json::to_string(&refuse) {
                    let _ = ws.send(Message::Text(encoded.into())).await;
                }
                let _ = ws.close(None).await;
                Err(SessionError::HandshakeRefused {
                    code: code.as_str().to_owned(),
                    reason,
                })
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn validate_and_commit_hello(
        &self,
        hello: &NodeHello,
    ) -> Result<
        (
            AdmittedNode,
            Vec<SettledAttempt>,
            ControlWelcome,
            Option<tokio::sync::OwnedMutexGuard<()>>,
        ),
        (ControlRefusalCode, String),
    > {
        if hello.payload.protocol_version != NODE_SESSION_PROTOCOL_VERSION {
            return Err((
                ControlRefusalCode::UnsupportedProtocol,
                format!(
                    "unsupported protocol version {}, expected {NODE_SESSION_PROTOCOL_VERSION}",
                    hello.payload.protocol_version
                ),
            ));
        }

        if hello.payload.intake_schema_version != INTAKE_JOURNAL_SCHEMA_VERSION {
            return Err((
                ControlRefusalCode::UnsupportedProtocol,
                format!(
                    "unsupported intake journal schema version {}, expected {INTAKE_JOURNAL_SCHEMA_VERSION}",
                    hello.payload.intake_schema_version
                ),
            ));
        }

        let node_key = hello.verify_signature().map_err(|err| {
            (
                ControlRefusalCode::InvalidSignature,
                format!("NodeHello signature check failed: {err}"),
            )
        })?;

        let existing = match self.registry.verify_admitted_key(&node_key) {
            Ok(node) => node,
            Err(SessionError::NodeRevoked { node_id, node_name }) => {
                return Err((
                    ControlRefusalCode::NodeRevoked,
                    format!("node {node_name:?} ({node_id}) is revoked"),
                ));
            }
            Err(SessionError::RestoreMirrorAdoptionPending) => {
                return Err((
                    ControlRefusalCode::RestoreAdoptionPending,
                    "control plane is awaiting gateway revocation mirror adoption after restore"
                        .to_owned(),
                ));
            }
            Err(err) => return Err((ControlRefusalCode::UnknownNode, err.to_string())),
        };

        if hello.payload.release != self.config.expected_release {
            return Err((
                ControlRefusalCode::ReleaseMismatch,
                crate::protocol::describe_release_mismatch(
                    &hello.payload.release,
                    &self.config.expected_release,
                ),
            ));
        }

        if let Some(expected_term) = &self.config.expected_executor_term_hex
            && &hello.payload.executor_term_hex != expected_term
        {
            return Err((
                ControlRefusalCode::ExecutorTermMismatch,
                format!(
                    "node executor_term {} != required {expected_term}",
                    hello.payload.executor_term_hex
                ),
            ));
        }

        // ADR 0003 §4: a containment SKIP is a FAILURE.
        if !hello.payload.containment_certified {
            return Err((
                ControlRefusalCode::ContainmentUncertified,
                "node containment is not certified (a SKIP is a FAILURE)".to_owned(),
            ));
        }

        // ADR 0008: validate availability class & bounded suspend window fail-closed.
        if let Err(reason) =
            validate_node_availability(hello.payload.availability, hello.payload.suspend_window_ms)
        {
            return Err((ControlRefusalCode::InvalidAvailability, reason));
        }

        // Serialize this node's handshake against `sweep_expired_remote_leases_once`
        // BEFORE reading lapse state or committing settlements (`LeaseOrder.tla`).
        let lifecycle_guard = match &self.authority_hook {
            Some(hook) => Some(
                hook.node_lifecycle_lock(&existing.node_id, &existing.node_name)
                    .lock_owned()
                    .await,
            ),
            None => None,
        };

        let is_resume = match &hello.payload.mode {
            HelloMode::Hello => {
                if !hello.payload.subtree_clean {
                    return Err((
                        ControlRefusalCode::SubtreeNotClean,
                        "node must confirm its kata cgroup subtree empty before Hello".to_owned(),
                    ));
                }
                false
            }
            HelloMode::Resume {
                expected_control_generation,
                expected_control_incarnation,
                ..
            } => {
                // ADR 0003 §4 / `Restore.tla`:
                // - Resume across a restore (different control_generation) MUST be refused `lease_lapsed`.
                // - Resume across a normal `kata-control` restart (same control_generation,
                //   `expected_control_incarnation <= self.config.control_incarnation`) SUCCEEDS
                //   unless this node incarnation was already durably settled/lapsed!
                if *expected_control_generation != self.config.control_generation
                    || *expected_control_incarnation > self.config.control_incarnation
                {
                    return Err((
                        ControlRefusalCode::LeaseLapsed,
                        format!(
                            "Resume targeted control (gen={expected_control_generation}, inc={expected_control_incarnation}) \
                             but current control is (gen={}, inc={}): kill, sweep, Hello",
                            self.config.control_generation, self.config.control_incarnation
                        ),
                    ));
                }
                if let Some(hook) = &self.authority_hook {
                    match hook.is_incarnation_lapsed(
                        &existing.node_id,
                        hello.payload.generation,
                        hello.payload.incarnation,
                    ) {
                        Ok(true) => {
                            return Err((
                                ControlRefusalCode::LeaseLapsed,
                                format!(
                                    "node {} incarnation ({}, {}) was already lapsed and settled: \
                                     kill, sweep, Hello",
                                    existing.node_id,
                                    hello.payload.generation,
                                    hello.payload.incarnation
                                ),
                            ));
                        }
                        Ok(false) => {}
                        Err(err) => {
                            return Err((
                                ControlRefusalCode::LeaseLapsed,
                                format!("verify node incarnation lapse state: {err}"),
                            ));
                        }
                    }
                }
                if let Some(&(pinned_avail, pinned_window)) =
                    self.pinned_availability.lock().get(&(
                        existing.node_id.clone(),
                        hello.payload.generation,
                        hello.payload.incarnation,
                    ))
                {
                    if (pinned_avail, pinned_window)
                        != (hello.payload.availability, hello.payload.suspend_window_ms)
                    {
                        return Err((
                            ControlRefusalCode::InvalidAvailability,
                            format!(
                                "Resume cannot change availability or suspend_window_ms \
                                 mid-incarnation: Hello pinned ({}, {}ms), Resume sent ({}, {}ms)",
                                pinned_avail.as_str(),
                                pinned_window,
                                hello.payload.availability.as_str(),
                                hello.payload.suspend_window_ms,
                            ),
                        ));
                    }
                } else if hello.payload.availability == NodeAvailability::Intermittent
                    && let Some(hook) = &self.authority_hook
                {
                    // After a control-plane restart, refuse an unpinned Resume claiming
                    // Intermittent if the incarnation holds any external-effect or
                    // gateway-marked attempt (cannot stretch AlwaysOn work into a 24h window).
                    match hook.open_attempts_for_node(
                        &existing.node_id,
                        &existing.node_name,
                        hello.payload.generation,
                        hello.payload.incarnation,
                    ) {
                        Ok(open)
                            if open
                                .iter()
                                .any(|a| a.uses_gateway_marks || a.has_external_effects) =>
                        {
                            return Err((
                                ControlRefusalCode::InvalidAvailability,
                                "Resume cannot advertise Intermittent availability while holding \
                                 external-effect or gateway-marked attempts"
                                    .to_owned(),
                            ));
                        }
                        Ok(_) => {}
                        Err(err) => {
                            return Err((
                                ControlRefusalCode::LeaseLapsed,
                                format!("verify open attempts on Intermittent Resume: {err}"),
                            ));
                        }
                    }
                }
                true
            }
        };

        let map_registry_err = |err: SessionError| match err {
            SessionError::NodeRevoked { .. } => (ControlRefusalCode::NodeRevoked, err.to_string()),
            SessionError::RestoreMirrorAdoptionPending => (
                ControlRefusalCode::RestoreAdoptionPending,
                "control plane is awaiting gateway revocation mirror adoption after restore"
                    .to_owned(),
            ),
            SessionError::HandshakeRefused { code, reason } if code == "lease_lapsed" => {
                (ControlRefusalCode::LeaseLapsed, reason)
            }
            SessionError::HandshakeRefused { reason, .. } => {
                (ControlRefusalCode::StaleIncarnation, reason)
            }
            other => (ControlRefusalCode::UnknownNode, other.to_string()),
        };

        // Pre-validate `(generation, incarnation)` read-only BEFORE running
        // `commit_hello_settlement` so a failed settlement never advances
        // `admission.db` past the node's incarnation.
        let (prev_gen, prev_inc, _) = self
            .registry
            .validate_session_incarnation(
                &node_key,
                hello.payload.generation,
                hello.payload.incarnation,
                is_resume,
            )
            .map_err(map_registry_err)?;

        // Settle prior-incarnation open attempts on `Hello` (not `Resume`) and
        // commit every non-mark verdict + lapse marker BEFORE committing the
        // new incarnation and signing/sending `ControlWelcome` (ADR 0003 §4).
        let mut settled_attempts = Vec::new();
        if !is_resume {
            let open_attempts = if let Some(hook) = &self.authority_hook {
                hook.open_attempts_for_node(
                    &existing.node_id,
                    &existing.node_name,
                    prev_gen,
                    prev_inc,
                )
                .map_err(|err| {
                    (
                        ControlRefusalCode::LeaseLapsed,
                        format!("query open attempts on Hello: {err}"),
                    )
                })?
            } else {
                self.prior_open_attempts
                    .lock()
                    .remove(&existing.node_id)
                    .unwrap_or_default()
            };
            let generation_changed = prev_gen != 0 && hello.payload.generation > prev_gen;
            let intake_map: HashMap<&str, &IntakeEntry> = hello
                .payload
                .prior_intake
                .iter()
                .map(|entry| (entry.attempt_id.as_str(), entry))
                .collect();
            for open in open_attempts {
                let verdict = settle_open_attempt(
                    intake_map.get(open.attempt_id.as_str()).copied(),
                    open.uses_gateway_marks,
                    AttemptEffectClass::from_has_external_effects(open.has_external_effects),
                    generation_changed,
                    open.frame_written,
                );
                settled_attempts.push(SettledAttempt {
                    attempt_id: open.attempt_id,
                    verdict,
                });
            }
            if let Some(hook) = &self.authority_hook {
                hook.commit_hello_settlement(
                    &existing.node_id,
                    &existing.node_name,
                    prev_gen,
                    prev_inc,
                    &settled_attempts,
                )
                .await
                .map_err(|err| {
                    (
                        ControlRefusalCode::LeaseLapsed,
                        format!("commit Hello settlement before Welcome: {err}"),
                    )
                })?;
            }
        }

        let (_prev_gen, _prev_inc, updated_node) = self
            .registry
            .commit_session_incarnation(
                &node_key,
                hello.payload.generation,
                hello.payload.incarnation,
                is_resume,
            )
            .map_err(map_registry_err)?;

        {
            let mut pinned = self.pinned_availability.lock();
            pinned.retain(|(id, _, _), _| id != &updated_node.node_id);
            pinned.insert(
                (
                    updated_node.node_id.clone(),
                    updated_node.generation,
                    updated_node.current_incarnation,
                ),
                (hello.payload.availability, hello.payload.suspend_window_ms),
            );
        }

        let mut control_nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut control_nonce);

        let welcome_payload = ControlWelcomePayload {
            protocol_version: NODE_SESSION_PROTOCOL_VERSION,
            node_id: updated_node.node_id.clone(),
            node_name: updated_node.node_name.clone(),
            incarnation: updated_node.current_incarnation,
            generation: updated_node.generation,
            control_incarnation: self.config.control_incarnation,
            control_generation: self.config.control_generation,
            lease_ttl_ms: self.config.lease_ttl_ms,
            renew_interval_ms: self.config.renew_interval_ms,
            node_nonce_hex: hello.payload.node_nonce_hex.clone(),
            control_nonce_hex: hex::encode(control_nonce),
            settled_attempts: settled_attempts.clone(),
        };
        let welcome = ControlWelcome::sign(welcome_payload, &self.config.control_signing_key)
            .map_err(|err| {
                (
                    ControlRefusalCode::InvalidSignature,
                    format!("sign ControlWelcome: {err}"),
                )
            })?;

        Ok((updated_node, settled_attempts, welcome, lifecycle_guard))
    }
}

/// Configuration for an outbound-dialing `kata-node` session client.
#[derive(Clone)]
pub struct NodeSessionClientConfig {
    /// Control plane WebSocket URL (`ws://...` or `wss://...`).
    pub control_ws_url: String,
    /// Node's Ed25519 signing key (owner-only, minted on `kata-node join`).
    pub node_signing_key: SigningKey,
    /// Pinned Ed25519 verifying key of `kata-control`.
    pub pinned_control_key: VerifyingKey,
    /// Node storage generation.
    pub generation: u64,
    /// Node incarnation number.
    pub incarnation: u64,
    /// Kata release string.
    pub release: String,
    /// Node's executor term digest (hex).
    pub executor_term_hex: String,
    /// Isolation class provided by this node (`oci` or `microvm`).
    pub isolation_class: NodeIsolationClass,
    /// Availability class advertised by this node (`always_on` or `intermittent`, ADR 0008).
    pub availability: NodeAvailability,
    /// Bounded `CLOCK_BOOTTIME` suspend window in milliseconds (`0` for `always_on`;
    /// `1..=MAX_SUSPEND_WINDOW_MS` for `intermittent`, ADR 0008).
    pub suspend_window_ms: u64,
    /// Whether host containment self-check passed with zero skips.
    pub containment_certified: bool,
    /// Whether the node confirmed its kata cgroup subtree empty before dialing.
    pub subtree_clean: bool,
    /// Execution slots advertised by this node.
    pub slots: u32,
    /// Durable intake journal entries from this node's disk.
    pub prior_intake: Vec<IntakeEntry>,
    /// `Hello` vs `Resume`.
    pub mode: HelloMode,
}

impl std::fmt::Debug for NodeSessionClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeSessionClientConfig")
            .field("control_ws_url", &self.control_ws_url)
            .field("generation", &self.generation)
            .field("incarnation", &self.incarnation)
            .field("release", &self.release)
            .field("containment_certified", &self.containment_certified)
            .field("subtree_clean", &self.subtree_clean)
            .finish_non_exhaustive()
    }
}

/// Outbound-dialing `kata-node` WebSocket session implementing [`WorkerSideTransport`].
pub struct RemoteNodeClient {
    welcome: ControlWelcome,
    outbound_tx: mpsc::Sender<NodeToControlFrame>,
    dispatch_rx: tokio::sync::Mutex<mpsc::Receiver<DispatchFrame>>,
    control_rx: tokio::sync::Mutex<mpsc::Receiver<WorkerControl>>,
    compile_rx: tokio::sync::Mutex<mpsc::Receiver<CompileBundleRequest>>,
    gateway_slices: Arc<Mutex<HashMap<String, GatewaySliceGrant>>>,
    pending_refills: Arc<Mutex<HashMap<String, oneshot::Sender<SliceRefillOutcome>>>>,
    unconfirmed_durable: Arc<Mutex<VecDeque<(u64, WorkerMessage)>>>,
    unflushed_messages: Arc<Mutex<VecDeque<WorkerMessage>>>,
    lease_deadline_rx: watch::Receiver<u64>,
    alive: Arc<AtomicBool>,
    revoked: Arc<AtomicBool>,
    closed_notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    io_task: Mutex<Option<JoinHandle<()>>>,
    renew_task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for RemoteNodeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteNodeClient")
            .field("node_id", &self.welcome.payload.node_id)
            .field("incarnation", &self.welcome.payload.incarnation)
            .field("alive", &self.alive.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl RemoteNodeClient {
    /// Dial `kata-control --node-session-listen` outbound to perform a single-use
    /// Ed25519 node enrollment (`kata-worker join <token>`).
    ///
    /// Proves possession of `node_signing_key`, consumes `(token_id, secret_hex)`
    /// atomically on `kata-control`, and verifies the server's signed
    /// [`ControlJoinAccepted`] frame against `pinned_control_key` and our fresh
    /// random nonce before returning.
    pub async fn enroll(
        control_ws_url: &str,
        pinned_control_key: &VerifyingKey,
        node_signing_key: &SigningKey,
        token_id: &str,
        secret_hex: &str,
        release: &str,
    ) -> Result<ControlJoinAccepted, SessionError> {
        let mut ws = dial_control_ws(control_ws_url, None).await?;

        let mut node_nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut node_nonce);
        let node_nonce_hex = hex::encode(node_nonce);
        let node_pubkey_hex = hex::encode(node_signing_key.verifying_key().to_bytes());

        let req = NodeJoinRequest::sign(
            NodeJoinPayload {
                protocol_version: NODE_SESSION_PROTOCOL_VERSION,
                token_id: token_id.to_owned(),
                secret_hex: secret_hex.to_owned(),
                node_public_key_hex: node_pubkey_hex.clone(),
                node_nonce_hex: node_nonce_hex.clone(),
                release: release.to_owned(),
            },
            node_signing_key,
        )?;
        let encoded = serde_json::to_string(&req)
            .map_err(|err| SessionError::Storage(format!("encode NodeJoinRequest: {err}")))?;

        ws.send(Message::Text(encoded.into()))
            .await
            .map_err(|err| SessionError::Transport(format!("send NodeJoinRequest: {err}")))?;

        let resp_msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .map_err(|_| SessionError::Transport("timed out waiting for join response".to_owned()))?
            .ok_or_else(|| {
                SessionError::Transport("control closed before join response".to_owned())
            })?
            .map_err(|err| SessionError::Transport(format!("read join response: {err}")))?;
        let resp_text = match resp_msg {
            Message::Text(t) => t.to_string(),
            Message::Binary(b) => String::from_utf8(b.to_vec()).map_err(|err| {
                SessionError::Transport(format!("invalid UTF-8 join response: {err}"))
            })?,
            other => {
                return Err(SessionError::Transport(format!(
                    "expected text/binary join response frame, got {other:?}"
                )));
            }
        };
        let _ = ws.close(None).await;

        let resp: ControlJoinResponse = serde_json::from_str(&resp_text)
            .map_err(|err| SessionError::Transport(format!("decode join response: {err}")))?;
        match resp {
            ControlJoinResponse::Accepted(accepted) => {
                accepted.verify_against_pinned_control(
                    pinned_control_key,
                    &node_nonce_hex,
                    &node_pubkey_hex,
                )?;
                Ok(accepted)
            }
            ControlJoinResponse::Refused { code, reason } => {
                Err(SessionError::HandshakeRefused { code, reason })
            }
        }
    }

    /// Dial `kata-control` outbound, complete mutual Ed25519 `Hello`/`Resume`
    /// authentication, and start the `CLOCK_BOOTTIME` lease-renewal loop.
    pub async fn connect(config: NodeSessionClientConfig) -> Result<Self, SessionError> {
        let gateway_slices = Arc::new(Mutex::new(HashMap::new()));
        Self::connect_with_shared_slices(config, gateway_slices, false).await
    }

    /// Dial `kata-control` outbound while populating a caller-owned
    /// `gateway_slices` map (shared across `Resume` reconnects by
    /// `ResumableNodeTransport`) and attesting `build_cache_available`.
    pub async fn connect_with_shared_slices(
        config: NodeSessionClientConfig,
        gateway_slices: Arc<Mutex<HashMap<String, GatewaySliceGrant>>>,
        build_cache_available: bool,
    ) -> Result<Self, SessionError> {
        Self::connect_with_shared_slices_and_cf_access(
            config,
            gateway_slices,
            build_cache_available,
            None,
        )
        .await
    }

    /// Dial `kata-control` or Cloudflare Edge `ControlDO` outbound (`ws://` or
    /// TLS `wss://`) with optional Cloudflare Access Service Auth headers
    /// `(CF-Access-Client-Id, CF-Access-Client-Secret)`.
    pub async fn connect_with_shared_slices_and_cf_access(
        config: NodeSessionClientConfig,
        gateway_slices: Arc<Mutex<HashMap<String, GatewaySliceGrant>>>,
        build_cache_available: bool,
        cf_access: Option<&(String, String)>,
    ) -> Result<Self, SessionError> {
        /// Per-attempt timeout bounding TCP/TLS dial, WebSocket upgrade, `NodeHello`
        /// send, and `ControlWelcome` receive so a half-open socket across S3
        /// sleep cannot wedge the reconnect loop (ADR 0008).
        const CONNECT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

        let mut node_nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut node_nonce);
        let node_nonce_hex = hex::encode(node_nonce);

        let hello_payload = NodeHelloPayload {
            protocol_version: NODE_SESSION_PROTOCOL_VERSION,
            node_public_key_hex: hex::encode(config.node_signing_key.verifying_key().to_bytes()),
            node_nonce_hex: node_nonce_hex.clone(),
            generation: config.generation,
            incarnation: config.incarnation,
            release: config.release,
            executor_term_hex: config.executor_term_hex,
            isolation_class: config.isolation_class,
            build_cache_available,
            availability: config.availability,
            suspend_window_ms: config.suspend_window_ms,
            containment_certified: config.containment_certified,
            subtree_clean: config.subtree_clean,
            slots: config.slots,
            intake_schema_version: INTAKE_JOURNAL_SCHEMA_VERSION,
            prior_intake: config.prior_intake,
            mode: config.mode,
        };
        let hello = NodeHello::sign(hello_payload, &config.node_signing_key)?;
        let hello_json = serde_json::to_string(&hello)
            .map_err(|err| SessionError::Storage(format!("encode NodeHello: {err}")))?;

        let (ws, t_send_hello_ns, resp_msg) =
            tokio::time::timeout(CONNECT_HANDSHAKE_TIMEOUT, async {
                let mut ws = dial_control_ws(&config.control_ws_url, cf_access).await?;

                let t_send_hello_ns = boottime_ns();
                ws.send(Message::Text(hello_json.into()))
                    .await
                    .map_err(|err| SessionError::Transport(format!("send NodeHello: {err}")))?;

                let resp_msg = ws
                    .next()
                    .await
                    .ok_or_else(|| {
                        SessionError::Transport("control closed before Welcome".to_owned())
                    })?
                    .map_err(|err| SessionError::Transport(format!("read Welcome: {err}")))?;
                Ok::<_, SessionError>((ws, t_send_hello_ns, resp_msg))
            })
            .await
            .map_err(|_| {
                SessionError::Transport(format!(
                    "connect/handshake to control {} timed out after {}s",
                    config.control_ws_url,
                    CONNECT_HANDSHAKE_TIMEOUT.as_secs()
                ))
            })??;
        let resp_text = match resp_msg {
            Message::Text(t) => t.to_string(),
            Message::Binary(b) => String::from_utf8(b.to_vec())
                .map_err(|err| SessionError::Transport(format!("invalid UTF-8 Welcome: {err}")))?,
            other => {
                return Err(SessionError::Transport(format!(
                    "expected text/binary Welcome frame, got {other:?}"
                )));
            }
        };
        let handshake: ControlHandshakeResponse = serde_json::from_str(&resp_text)
            .map_err(|err| SessionError::Transport(format!("decode Welcome: {err}")))?;

        let welcome = match handshake {
            ControlHandshakeResponse::Welcome(w) => {
                w.verify_against_pinned_control(&config.pinned_control_key, &node_nonce_hex)?;
                w
            }
            ControlHandshakeResponse::Refuse { code, reason } => {
                return Err(SessionError::HandshakeRefused {
                    code: code.as_str().to_owned(),
                    reason,
                });
            }
        };

        let lease_ttl_ms = if welcome.payload.lease_ttl_ms == 0 {
            LEASE_TTL_MS
        } else {
            welcome.payload.lease_ttl_ms
        };
        let renew_interval_ms = if welcome.payload.renew_interval_ms == 0 {
            LEASE_RENEW_INTERVAL_MS
        } else {
            welcome.payload.renew_interval_ms
        };

        let lease_window = Arc::new(Mutex::new(NodeLeaseWindow::new(
            t_send_hello_ns,
            lease_ttl_ms,
        )));
        let initial_deadline = lease_window.lock().deadline_ns();
        let (lease_tx, lease_deadline_rx) = watch::channel(initial_deadline);
        let pending_renewals: Arc<Mutex<HashMap<u64, (u64, u64)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let durable_send_seq = Arc::new(AtomicU64::new(0));

        let alive = Arc::new(AtomicBool::new(true));
        let revoked = Arc::new(AtomicBool::new(false));
        let closed_notify = Arc::new(Notify::new());
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<NodeToControlFrame>(CHANNEL_CAPACITY);
        let (dispatch_tx, dispatch_rx) = mpsc::channel::<DispatchFrame>(CHANNEL_CAPACITY);
        let (control_tx, control_rx) = mpsc::channel::<WorkerControl>(CHANNEL_CAPACITY);
        let (compile_tx, compile_rx) = mpsc::channel::<CompileBundleRequest>(32);
        let pending_refills: Arc<Mutex<HashMap<String, oneshot::Sender<SliceRefillOutcome>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let unconfirmed_durable: Arc<Mutex<VecDeque<(u64, WorkerMessage)>>> =
            Arc::new(Mutex::new(VecDeque::new()));
        let unflushed_messages: Arc<Mutex<VecDeque<WorkerMessage>>> =
            Arc::new(Mutex::new(VecDeque::new()));

        // Background IO loop: pumps outbound frames and routes inbound Dispatch,
        // GatewaySlice, Control, LeaseGranted, SliceRefillResult, and Revoked frames.
        let io_alive = Arc::clone(&alive);
        let io_revoked = Arc::clone(&revoked);
        let io_closed = Arc::clone(&closed_notify);
        let io_lease = Arc::clone(&lease_window);
        let io_pending = Arc::clone(&pending_renewals);
        let io_slices = Arc::clone(&gateway_slices);
        let io_refills = Arc::clone(&pending_refills);
        let io_durable_seq = Arc::clone(&durable_send_seq);
        let io_unconfirmed = Arc::clone(&unconfirmed_durable);
        let io_unflushed = Arc::clone(&unflushed_messages);
        let io_task = tokio::spawn(async move {
            let (mut ws_sink, mut ws_stream) = ws.split();
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_out = outbound_rx.recv() => {
                        let Some(frame) = maybe_out else {
                            break;
                        };
                        let Ok(text) = serde_json::to_string(&frame) else {
                            break;
                        };
                        if ws_sink.send(Message::Text(text.into())).await.is_err() {
                            if let NodeToControlFrame::WorkerMessage(msg) = frame {
                                io_unflushed.lock().push_back(*msg);
                            }
                            break;
                        }
                        if let NodeToControlFrame::WorkerMessage(msg) = frame
                            && is_durable_worker_message(&msg)
                        {
                            let seq = io_durable_seq.fetch_add(1, Ordering::AcqRel) + 1;
                            let mut buf = io_unconfirmed.lock();
                            buf.push_back((seq, *msg));
                            while buf.len() > MAX_UNCONFIRMED_DURABLE_MESSAGES {
                                buf.pop_front();
                            }
                        }
                    }
                    maybe_in = ws_stream.next() => {
                        let Some(Ok(msg)) = maybe_in else {
                            break;
                        };
                        match msg {
                            Message::Text(text) => {
                                let Ok(frame) = serde_json::from_str::<ControlToNodeFrame>(&text) else {
                                    break;
                                };
                                match frame {
                                    ControlToNodeFrame::LeaseGranted { seq, lease_ttl_ms, .. } => {
                                        if let Some((t_send_ns, watermark)) =
                                            io_pending.lock().remove(&seq)
                                        {
                                            let new_deadline = io_lease
                                                .lock()
                                                .advance_from_grant(t_send_ns, lease_ttl_ms);
                                            let _ = lease_tx.send(new_deadline);
                                            let mut buf = io_unconfirmed.lock();
                                            while buf.front().is_some_and(|(s, _)| *s <= watermark) {
                                                buf.pop_front();
                                            }
                                        }
                                    }
                                    ControlToNodeFrame::GatewaySlice(grant) => {
                                        io_slices
                                            .lock()
                                            .insert(grant.attempt_id.clone(), grant);
                                    }
                                    ControlToNodeFrame::Dispatch(dispatch) => {
                                        if dispatch_tx.send(dispatch).await.is_err() {
                                            break;
                                        }
                                    }
                                    ControlToNodeFrame::Control(ctrl) => {
                                        if control_tx.send(ctrl).await.is_err() {
                                            break;
                                        }
                                    }
                                    ControlToNodeFrame::SliceRefillResult {
                                        request_id,
                                        outcome,
                                        ..
                                    } => {
                                        if let Some(tx) = io_refills.lock().remove(&request_id) {
                                            let _ = tx.send(outcome);
                                        }
                                    }
                                    ControlToNodeFrame::CompileBundle {
                                        request_id,
                                        bundle_digest_hex,
                                        source_files,
                                        entry_file,
                                        inputs_json,
                                        subworkflows,
                                        expected_program_hash,
                                        deployment_facts_json,
                                    } => {
                                        let req = CompileBundleRequest {
                                            request_id,
                                            bundle_digest_hex,
                                            source_files,
                                            entry_file,
                                            inputs_json,
                                            subworkflows,
                                            expected_program_hash,
                                            deployment_facts_json,
                                        };
                                        if compile_tx.send(req).await.is_err() {
                                            break;
                                        }
                                    }
                                    ControlToNodeFrame::Revoked { .. } => {
                                        io_revoked.store(true, Ordering::Release);
                                        break;
                                    }
                                }
                            }
                            Message::Ping(payload) => {
                                let _ = ws_sink.send(Message::Pong(payload)).await;
                            }
                            Message::Close(_) => break,
                            _ => {}
                        }
                    }
                }
            }
            io_alive.store(false, Ordering::Release);
            outbound_rx.close();
            {
                let mut buf = io_unflushed.lock();
                while let Ok(frame) = outbound_rx.try_recv() {
                    if let NodeToControlFrame::WorkerMessage(msg) = frame {
                        buf.push_back(*msg);
                    }
                }
            }
            io_refills.lock().clear();
            io_closed.notify_waiters();
        });

        // Background lease-renewal loop ticking every `renew_interval_ms`.
        let renew_alive = Arc::clone(&alive);
        let renew_tx = outbound_tx.clone();
        let renew_pending = Arc::clone(&pending_renewals);
        let renew_durable_seq = Arc::clone(&durable_send_seq);
        let renew_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(renew_interval_ms));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // First tick fires immediately after `renew_interval_ms`.
            interval.tick().await;
            let mut seq = 0u64;
            loop {
                interval.tick().await;
                if !renew_alive.load(Ordering::Acquire) {
                    break;
                }
                seq = seq.saturating_add(1);
                let t_send = boottime_ns();
                let watermark = renew_durable_seq.load(Ordering::Acquire);
                renew_pending.lock().insert(seq, (t_send, watermark));
                if renew_tx
                    .send(NodeToControlFrame::LeaseRenew {
                        seq,
                        node_boottime_ns: t_send,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        Ok(Self {
            welcome,
            outbound_tx,
            dispatch_rx: tokio::sync::Mutex::new(dispatch_rx),
            control_rx: tokio::sync::Mutex::new(control_rx),
            compile_rx: tokio::sync::Mutex::new(compile_rx),
            gateway_slices,
            pending_refills,
            unconfirmed_durable,
            unflushed_messages,
            lease_deadline_rx,
            alive,
            revoked,
            closed_notify,
            shutdown_tx,
            io_task: Mutex::new(Some(io_task)),
            renew_task: Mutex::new(Some(renew_task)),
        })
    }

    /// Whether `kata-control` explicitly terminated this session with `Revoked`.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    /// Notification triggered as soon as the underlying WebSocket I/O task exits.
    #[must_use]
    pub fn closed_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.closed_notify)
    }

    /// Drain any [`WorkerMessage`]s that were written without a subsequent
    /// `LeaseGranted` acknowledgement or were still queued/mid-write when the
    /// WebSocket disconnected so `ResumableNodeTransport` can replay them FIFO
    /// upon a successful `Resume`.
    #[must_use]
    pub fn take_unflushed_messages(&self) -> Vec<WorkerMessage> {
        let mut out: Vec<WorkerMessage> = self
            .unconfirmed_durable
            .lock()
            .drain(..)
            .map(|(_, msg)| msg)
            .collect();
        out.extend(self.unflushed_messages.lock().drain(..));
        out
    }

    /// Request an incremental spend refill for `slice_id` / `attempt_id` over
    /// this live WebSocket session (ADR 0003 §5).
    pub async fn request_slice_refill(
        &self,
        slice_id: String,
        attempt_id: String,
        requested_tokens: Option<u64>,
        requested_cost_micros: Option<u64>,
    ) -> Result<SliceRefillOutcome, SessionError> {
        self.slice_refill_handle()
            .request_slice_refill(
                slice_id,
                attempt_id,
                requested_tokens,
                requested_cost_micros,
            )
            .await
    }

    /// Cheap clonable handle for issuing `SliceRefillRequest` frames on this
    /// live WebSocket session without moving or borrowing [`RemoteNodeClient`].
    #[must_use]
    pub fn slice_refill_handle(&self) -> RemoteSliceRefillHandle {
        RemoteSliceRefillHandle {
            alive: Arc::clone(&self.alive),
            outbound_tx: self.outbound_tx.clone(),
            pending_refills: Arc::clone(&self.pending_refills),
        }
    }

    /// Verified [`ControlWelcome`] received during the handshake.
    #[must_use]
    pub const fn welcome(&self) -> &ControlWelcome {
        &self.welcome
    }

    /// Shared map of per-attempt credential-free Model Gateway slice grants
    /// delivered by `kata-control` ahead of `Dispatch` frames.
    #[must_use]
    pub fn gateway_slices(&self) -> Arc<Mutex<HashMap<String, GatewaySliceGrant>>> {
        Arc::clone(&self.gateway_slices)
    }

    /// Current `CLOCK_BOOTTIME` lease deadline `D` (ns).
    #[must_use]
    pub fn current_lease_deadline_ns(&self) -> u64 {
        *self.lease_deadline_rx.borrow()
    }

    /// Subscribe to live lease deadline updates (`CLOCK_BOOTTIME` ns).
    #[must_use]
    pub fn subscribe_lease_deadlines(&self) -> watch::Receiver<u64> {
        self.lease_deadline_rx.clone()
    }

    /// Receive the next digest-verified Starlark [`CompileBundleRequest`] from control plane.
    pub async fn recv_compile_request(&self) -> Result<CompileBundleRequest, SessionError> {
        let mut rx = self.compile_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| SessionError::Transport("remote node compile channel closed".to_owned()))
    }

    /// Send a [`CompileBundleResult`] (`BundleCompiled`) back to control plane.
    pub async fn send_bundle_compiled(
        &self,
        result: CompileBundleResult,
    ) -> Result<(), SessionError> {
        if !self.alive.load(Ordering::Acquire) {
            return Err(SessionError::Transport(
                "remote node session is closed".to_owned(),
            ));
        }
        self.outbound_tx
            .send(NodeToControlFrame::BundleCompiled {
                request_id: result.request_id,
                bundle_digest_hex: result.bundle_digest_hex,
                program_digest_hex: result.program_digest_hex,
                program_json: result.program_json,
                error: result.error,
                signature_hex: result.signature_hex,
            })
            .await
            .map_err(|_| SessionError::Transport("remote node outbound channel closed".to_owned()))
    }

    /// Cheap clonable sender for returning `BundleCompiled` frames from background compile tasks.
    #[must_use]
    pub fn bundle_compiled_sender(&self) -> mpsc::Sender<NodeToControlFrame> {
        self.outbound_tx.clone()
    }
}

/// Cheap clonable handle allowing a worker's Model Gateway HTTP layer to send
/// `SliceRefillRequest` frames over a live [`RemoteNodeClient`] session
/// (ADR 0003 §5).
#[derive(Clone)]
pub struct RemoteSliceRefillHandle {
    alive: Arc<AtomicBool>,
    outbound_tx: mpsc::Sender<NodeToControlFrame>,
    pending_refills: Arc<Mutex<HashMap<String, oneshot::Sender<SliceRefillOutcome>>>>,
}

impl RemoteSliceRefillHandle {
    /// Send a `SliceRefillRequest` to `kata-control` and await `SliceRefillResult`.
    pub async fn request_slice_refill(
        &self,
        slice_id: String,
        attempt_id: String,
        requested_tokens: Option<u64>,
        requested_cost_micros: Option<u64>,
    ) -> Result<SliceRefillOutcome, SessionError> {
        if !self.alive.load(Ordering::Acquire) {
            return Err(SessionError::Transport(
                "remote node session is closed".to_owned(),
            ));
        }
        let mut req_nonce = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut req_nonce);
        let request_id = hex::encode(req_nonce);
        let (tx, rx) = oneshot::channel();
        self.pending_refills.lock().insert(request_id.clone(), tx);
        if !self.alive.load(Ordering::Acquire) {
            self.pending_refills.lock().remove(&request_id);
            return Err(SessionError::Transport(
                "remote node session is closed".to_owned(),
            ));
        }
        if self
            .outbound_tx
            .send(NodeToControlFrame::SliceRefillRequest {
                request_id: request_id.clone(),
                slice_id,
                attempt_id,
                requested_tokens,
                requested_cost_micros,
            })
            .await
            .is_err()
        {
            self.pending_refills.lock().remove(&request_id);
            return Err(SessionError::Transport(
                "remote node outbound channel closed".to_owned(),
            ));
        }
        rx.await.map_err(|_| {
            SessionError::Transport(
                "remote node session closed before SliceRefillResult arrived".to_owned(),
            )
        })
    }
}

#[async_trait]
impl WorkerSideTransport for RemoteNodeClient {
    async fn recv_frame(&self) -> KataResult<DispatchFrame> {
        let mut rx = self.dispatch_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| KataError::Network("remote node session closed".into()))
    }

    async fn recv_control(&self) -> KataResult<WorkerControl> {
        // Cancel-safe: backed solely by `mpsc::Receiver::recv`.
        let mut rx = self.control_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| KataError::Network("remote node control channel closed".into()))
    }

    async fn send_result(&self, msg: WorkerMessage) -> KataResult<()> {
        if !self.is_alive() {
            return Err(KataError::Network("remote node session is closed".into()));
        }
        self.outbound_tx
            .send(NodeToControlFrame::WorkerMessage(Box::new(msg)))
            .await
            .map_err(|_| KataError::Network("remote node outbound channel closed".into()))
    }

    async fn shutdown(&self) -> KataResult<()> {
        self.alive.store(false, Ordering::Release);
        if let Some(handle) = self.renew_task.lock().take() {
            handle.abort();
        }
        // Signal `io_task` gracefully so it drains remaining `outbound_rx` into
        // `unflushed_messages` before exiting, and clear `pending_refills` so
        // any in-flight `request_slice_refill` wakes immediately instead of
        // deadlocking on an aborted task.
        let _ = self.shutdown_tx.send(true);
        self.pending_refills.lock().clear();
        let io_handle = self.io_task.lock().take();
        if let Some(mut handle) = io_handle
            && tokio::time::timeout(Duration::from_millis(250), &mut handle)
                .await
                .is_err()
        {
            handle.abort();
        }
        self.pending_refills.lock().clear();
        self.closed_notify.notify_waiters();
        Ok(())
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }
}

enum NodeDialStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for NodeDialStream {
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

impl AsyncWrite for NodeDialStream {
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

async fn dial_control_ws(
    ws_url: &str,
    cf_access: Option<&(String, String)>,
) -> Result<WebSocketStream<NodeDialStream>, SessionError> {
    let is_tls = if ws_url.starts_with("wss://") {
        true
    } else if ws_url.starts_with("ws://") {
        false
    } else {
        return Err(SessionError::Transport(format!(
            "control URL must start with ws:// or wss://: {ws_url:?}"
        )));
    };
    let addr = parse_ws_authority(ws_url)?;
    let tcp = TcpStream::connect(&addr)
        .await
        .map_err(|err| SessionError::Transport(format!("connect to control {addr}: {err}")))?;

    let stream = if is_tls {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tls_cfg = rustls::ClientConfig::builder()
            .with_platform_verifier()
            .map_err(|err| {
                SessionError::Transport(format!("init rustls platform verifier: {err}"))
            })?
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let host_for_sni = parse_ws_sni_host(&addr);
        let server_name = ServerName::try_from(host_for_sni).map_err(|err| {
            SessionError::Transport(format!("invalid TLS SNI host in {ws_url:?}: {err}"))
        })?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|err| SessionError::Transport(format!("TLS handshake to {addr}: {err}")))?;
        NodeDialStream::Tls(Box::new(tls))
    } else {
        NodeDialStream::Plain(tcp)
    };

    let mut req = ws_url
        .into_client_request()
        .map_err(|err| SessionError::Transport(format!("build WS client request: {err}")))?;
    if let Some((client_id, client_secret)) = cf_access {
        let id_val = HeaderValue::from_str(client_id).map_err(|err| {
            SessionError::Transport(format!("invalid CF-Access-Client-Id header: {err}"))
        })?;
        let secret_val = HeaderValue::from_str(client_secret).map_err(|err| {
            SessionError::Transport(format!("invalid CF-Access-Client-Secret header: {err}"))
        })?;
        req.headers_mut().insert("cf-access-client-id", id_val);
        req.headers_mut()
            .insert("cf-access-client-secret", secret_val);
    }

    let (ws, _resp) = tokio_tungstenite::client_async(req, stream)
        .await
        .map_err(|err| SessionError::Transport(format!("ws client handshake: {err}")))?;
    Ok(ws)
}

fn parse_ws_sni_host(authority: &str) -> String {
    if let Some(rest) = authority.strip_prefix('[')
        && let Some((host, _)) = rest.split_once(']')
    {
        return host.to_owned();
    }
    authority
        .rsplit_once(':')
        .map_or(authority, |(h, _)| h)
        .to_owned()
}

fn parse_ws_authority(ws_url: &str) -> Result<String, SessionError> {
    let rest = ws_url
        .strip_prefix("ws://")
        .or_else(|| ws_url.strip_prefix("wss://"))
        .ok_or_else(|| {
            SessionError::Transport(format!(
                "control URL must start with ws:// or wss://: {ws_url:?}"
            ))
        })?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(SessionError::Transport(format!(
            "control URL missing host authority: {ws_url:?}"
        )));
    }
    if authority.contains(':') {
        Ok(authority.to_owned())
    } else if ws_url.starts_with("wss://") {
        Ok(format!("{authority}:443"))
    } else {
        Ok(format!("{authority}:80"))
    }
}

#[cfg(test)]
mod tests {
    use super::effective_session_slots;

    #[test]
    fn effective_session_slots_takes_advertised_below_grant() {
        assert_eq!(effective_session_slots(2, 4), 2);
    }

    #[test]
    fn effective_session_slots_takes_advertised_equal_to_grant() {
        assert_eq!(effective_session_slots(4, 4), 4);
    }

    #[test]
    fn effective_session_slots_clamps_advertised_above_grant() {
        assert_eq!(effective_session_slots(8, 4), 4);
    }

    #[test]
    fn effective_session_slots_normalizes_zero_advertised_to_one() {
        assert_eq!(effective_session_slots(0, 4), 1);
    }

    #[test]
    fn effective_session_slots_normalizes_zero_grant_to_one() {
        assert_eq!(effective_session_slots(4, 0), 1);
        assert_eq!(effective_session_slots(0, 0), 1);
    }

    #[tokio::test]
    async fn live_ws_enroll_admits_node_refuses_replay_and_completes_hello_handshake() {
        use super::{
            ControlSessionConfig, IncomingNodeStream, NodeSessionClientConfig, RemoteNodeClient,
            RemoteNodeSessionServer,
        };
        use crate::enrollment::NodeRegistry;
        use crate::join_token::{SignedJoinToken, SignedJoinTokenParams};
        use crate::protocol::{HelloMode, NodeIsolationClass};
        use kata_crypto::SigningKey;
        use std::sync::Arc;

        let registry = Arc::new(NodeRegistry::open_in_memory().expect("registry"));
        let control_sk = SigningKey::from_seed([77u8; 32]);
        let node_sk = SigningKey::from_seed([88u8; 32]);
        let second_node_sk = SigningKey::from_seed([99u8; 32]);

        let server = Arc::new(
            RemoteNodeSessionServer::bind(
                "127.0.0.1:0",
                Arc::clone(&registry),
                ControlSessionConfig {
                    control_signing_key: control_sk.clone(),
                    control_incarnation: 1,
                    control_generation: 1,
                    expected_release: "0.0.2-test".to_owned(),
                    expected_executor_term_hex: None,
                    lease_ttl_ms: 20_000,
                    renew_interval_ms: 5_000,
                    kill_bound_ms: 500,
                    settlement_slack_ms: 500,
                },
            )
            .await
            .expect("bind server"),
        );
        let ws_url = format!("ws://{}", server.local_addr());

        let now = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
        let signed_token = SignedJoinToken::mint_and_sign(
            &registry,
            &control_sk,
            SignedJoinTokenParams {
                node_name: "join-test-node".to_owned(),
                node_id: None,
                slots: 3,
                control_url: ws_url.clone(),
                content_plane_url: None,
                gateway_url: None,
                gateway_key: None,
                r2_endpoint: None,
                r2_bucket: None,
                ttl_secs: 300,
            },
            now,
        )
        .expect("mint token");
        let encoded = signed_token.encode().expect("encode");
        let (verified, pinned_control_vk) =
            SignedJoinToken::decode_and_verify(&encoded, now).expect("verify");

        // Spawn server loop accepting 3 connections: enroll (ok), replay (refused), Hello (ok).
        let srv = Arc::clone(&server);
        let server_task = tokio::spawn(async move {
            let s1 = srv.accept_tcp().await.unwrap();
            let o1 = srv.accept_or_enroll_stream(s1).await.expect("enroll ok");
            assert!(matches!(o1, IncomingNodeStream::Enrolled(_)));

            let s2 = srv.accept_tcp().await.unwrap();
            let o2 = srv.accept_or_enroll_stream(s2).await;
            assert!(o2.is_err(), "replayed join token must be refused");

            let s3 = srv.accept_tcp().await.unwrap();
            let o3 = srv.accept_or_enroll_stream(s3).await.expect("hello ok");
            match o3 {
                IncomingNodeStream::Session(sess) => sess,
                IncomingNodeStream::Enrolled(_) => panic!("expected live session"),
            }
        });

        // 1. Live enroll succeeds and verifies signed ControlJoinAccepted against pinned control key.
        let accepted = RemoteNodeClient::enroll(
            &verified.payload.control_url,
            &pinned_control_vk,
            &node_sk,
            &verified.payload.token_id,
            &verified.payload.secret_hex,
            "0.0.2-test",
        )
        .await
        .expect("live enroll succeeds");
        assert_eq!(accepted.payload.node_name, "join-test-node");
        assert_eq!(accepted.payload.slots, 3);

        // 2. Replaying the same single-use token is refused by control plane.
        let replay_err = RemoteNodeClient::enroll(
            &verified.payload.control_url,
            &pinned_control_vk,
            &second_node_sk,
            &verified.payload.token_id,
            &verified.payload.secret_hex,
            "0.0.2-test",
        )
        .await
        .expect_err("replaying consumed token must fail");
        assert!(
            replay_err.to_string().contains("already consumed"),
            "unexpected replay err: {replay_err}"
        );

        // 3. Immediately after join, the admitted node completes a real mutual-Ed25519 Hello/Welcome handshake.
        let client = RemoteNodeClient::connect(NodeSessionClientConfig {
            control_ws_url: ws_url,
            pinned_control_key: pinned_control_vk,
            node_signing_key: node_sk,
            generation: 1,
            incarnation: 1,
            release: "0.0.2-test".to_owned(),
            executor_term_hex: "aa".repeat(32),
            isolation_class: NodeIsolationClass::Oci,
            availability: crate::protocol::NodeAvailability::AlwaysOn,
            suspend_window_ms: 0,
            containment_certified: true,
            subtree_clean: true,
            slots: 3,
            prior_intake: Vec::new(),
            mode: HelloMode::Hello,
        })
        .await
        .expect("newly joined node handshakes cleanly");
        assert_eq!(client.welcome().payload.node_id, accepted.payload.node_id);
        let session = server_task.await.expect("server task");
        assert_eq!(session.node.node_id, accepted.payload.node_id);
        assert_eq!(session.slots, 3);
    }
}
