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

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use futures::{SinkExt as _, StreamExt as _};
use kata_crypto::{SigningKey, VerifyingKey};
use kata_transport::transport::{WorkerSideTransport, WorkerTransport};
use kata_transport::types::{CheckedDispatchFrame, DispatchFrame, WorkerControl, WorkerMessage};
use kata_types::error::{KataError, KataResult};
use parking_lot::Mutex;
use rand::RngCore as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

use crate::clock::{
    ControlLeaseTracker, LEASE_RENEW_INTERVAL_MS, LEASE_TTL_MS, NodeLeaseWindow, boottime_ns,
};
use crate::enrollment::{AdmittedNode, NodeRegistry, SessionError};
use crate::intake::{IntakeEntry, settle_open_attempt};
use crate::protocol::{
    ControlHandshakeResponse, ControlRefusalCode, ControlToNodeFrame, ControlWelcome,
    ControlWelcomePayload, GatewaySliceGrant, HelloMode, NODE_SESSION_PROTOCOL_VERSION, NodeHello,
    NodeHelloPayload, NodeIsolationClass, NodeToControlFrame, SettledAttempt,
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

const CHANNEL_CAPACITY: usize = 256;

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
    /// Whether `kata-control` already wrote the dispatch frame to the wire.
    pub frame_written: bool,
}

/// Outcome returned when `RemoteNodeSessionServer` accepts an authenticated node.
pub struct ConnectedNodeSession {
    /// Admitted node record after committing `(generation, incarnation)`.
    pub node: AdmittedNode,
    /// Executor term digest attested in the node's signed `NodeHello`.
    pub executor_term_hex: String,
    /// Isolation class attested in the node's signed `NodeHello` (`oci` or `microvm`).
    pub isolation_class: NodeIsolationClass,
    /// Concurrent-assignment slots the node is registered with: its advertised
    /// `NodeHello` slots clamped to the enrolled grant (see [`effective_session_slots`]).
    pub slots: u32,
    /// Settled verdicts for any open attempts from the node's prior incarnation.
    pub settled_attempts: Vec<SettledAttempt>,
    /// Main-side transport implementing [`WorkerTransport`].
    pub transport: Arc<RemoteNodeTransport>,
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

    /// Snapshot of this session's `CLOCK_BOOTTIME` settlement tracker.
    #[must_use]
    pub fn lease_tracker(&self) -> ControlLeaseTracker {
        *self.lease_tracker.lock()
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

    /// Immediately terminate this live session upon node revocation.
    pub async fn terminate_revoked(&self, reason: impl Into<String>) {
        let _ = self
            .outbound_tx
            .send(ControlToNodeFrame::Revoked {
                reason: reason.into(),
            })
            .await;
        self.alive.store(false, Ordering::Release);
        if let Some(handle) = self.io_task.lock().take() {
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

/// Control-plane WebSocket listener accepting outbound-dialing `kata-node` hosts.
pub struct RemoteNodeSessionServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    registry: Arc<NodeRegistry>,
    config: ControlSessionConfig,
    /// Open attempts from prior incarnations keyed by node_id (supplied by caller/scheduler).
    prior_open_attempts: Arc<Mutex<HashMap<String, Vec<PriorOpenAttempt>>>>,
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
        })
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

    /// Accept the next incoming TCP connection, upgrade to WebSocket, run the
    /// mutual Ed25519 `Hello`/`Resume` handshake, and return the live session.
    pub async fn accept_one(&self) -> Result<ConnectedNodeSession, SessionError> {
        let (stream, _peer) = self
            .listener
            .accept()
            .await
            .map_err(|err| SessionError::Transport(format!("accept tcp: {err}")))?;
        self.handshake_stream(stream).await
    }

    async fn handshake_stream(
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

        let hello: NodeHello = serde_json::from_str(&hello_text)
            .map_err(|err| SessionError::Transport(format!("decode NodeHello: {err}")))?;

        match self.validate_and_commit_hello(&hello) {
            Ok((node, settled_attempts, welcome)) => {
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
                ws.send(Message::Text(encoded.into()))
                    .await
                    .map_err(|err| SessionError::Transport(format!("send Welcome: {err}")))?;

                let t_recv_ns = boottime_ns();
                let lease_tracker = Arc::new(Mutex::new(ControlLeaseTracker::new(
                    t_recv_ns,
                    self.config.lease_ttl_ms,
                    self.config.kill_bound_ms,
                    self.config.settlement_slack_ms,
                )));
                let alive = Arc::new(AtomicBool::new(true));
                let (effective_slots_tx, effective_slots_rx) = watch::channel(slots);
                let (outbound_tx, mut outbound_rx) =
                    mpsc::channel::<ControlToNodeFrame>(CHANNEL_CAPACITY);
                let (inbound_tx, inbound_rx) = mpsc::channel::<WorkerMessage>(CHANNEL_CAPACITY);

                let task_alive = Arc::clone(&alive);
                let task_lease = Arc::clone(&lease_tracker);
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
                                                // and propagate any updated slot ceiling from NodeRegistry.
                                                let Ok(admitted) = registry.verify_admitted_key(&node_key) else {
                                                    let _ = outbound_tx_for_renew.try_send(ControlToNodeFrame::Revoked {
                                                        reason: "node_revoked during lease renewal".to_owned(),
                                                    });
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
                                                task_lease.lock().record_grant(now_ns);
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
                });

                let transport = Arc::new(RemoteNodeTransport {
                    admitted_node: node.clone(),
                    outbound_tx,
                    inbound_rx: tokio::sync::Mutex::new(inbound_rx),
                    alive,
                    lease_tracker,
                    effective_slots_rx,
                    slice_minter: Mutex::new(None),
                    io_task: Mutex::new(Some(io_task)),
                });

                Ok(ConnectedNodeSession {
                    node,
                    executor_term_hex: hello.payload.executor_term_hex,
                    isolation_class: hello.payload.isolation_class,
                    slots,
                    settled_attempts,
                    transport,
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

    fn validate_and_commit_hello(
        &self,
        hello: &NodeHello,
    ) -> Result<(AdmittedNode, Vec<SettledAttempt>, ControlWelcome), (ControlRefusalCode, String)>
    {
        if hello.payload.protocol_version != NODE_SESSION_PROTOCOL_VERSION {
            return Err((
                ControlRefusalCode::UnsupportedProtocol,
                format!(
                    "unsupported protocol version {}, expected {NODE_SESSION_PROTOCOL_VERSION}",
                    hello.payload.protocol_version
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
                // ADR 0003 §4: Resume across a restore (older control generation)
                // or wrong control incarnation MUST be refused with `lease_lapsed`.
                if *expected_control_generation != self.config.control_generation
                    || *expected_control_incarnation != self.config.control_incarnation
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
                true
            }
        };

        let (prev_gen, _prev_inc, updated_node) = self
            .registry
            .commit_session_incarnation(
                &node_key,
                hello.payload.generation,
                hello.payload.incarnation,
                is_resume,
            )
            .map_err(|err| match err {
                SessionError::NodeRevoked { .. } => {
                    (ControlRefusalCode::NodeRevoked, err.to_string())
                }
                SessionError::HandshakeRefused { code, reason } if code == "lease_lapsed" => {
                    (ControlRefusalCode::LeaseLapsed, reason)
                }
                SessionError::HandshakeRefused { reason, .. } => {
                    (ControlRefusalCode::StaleIncarnation, reason)
                }
                other => (ControlRefusalCode::UnknownNode, other.to_string()),
            })?;

        // Settle prior-incarnation open attempts on `Hello` (not `Resume`).
        let mut settled_attempts = Vec::new();
        if !is_resume {
            let open_attempts = self
                .prior_open_attempts
                .lock()
                .remove(&existing.node_id)
                .unwrap_or_default();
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
                    generation_changed,
                    open.frame_written,
                );
                settled_attempts.push(SettledAttempt {
                    attempt_id: open.attempt_id,
                    verdict,
                });
            }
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

        Ok((updated_node, settled_attempts, welcome))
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
    gateway_slices: Arc<Mutex<HashMap<String, GatewaySliceGrant>>>,
    lease_deadline_rx: watch::Receiver<u64>,
    alive: Arc<AtomicBool>,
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
    /// Dial `kata-control` outbound, complete mutual Ed25519 `Hello`/`Resume`
    /// authentication, and start the `CLOCK_BOOTTIME` lease-renewal loop.
    pub async fn connect(config: NodeSessionClientConfig) -> Result<Self, SessionError> {
        let addr = parse_ws_authority(&config.control_ws_url)?;
        let tcp = TcpStream::connect(&addr)
            .await
            .map_err(|err| SessionError::Transport(format!("connect to control {addr}: {err}")))?;
        let (mut ws, _resp) = tokio_tungstenite::client_async(&config.control_ws_url, tcp)
            .await
            .map_err(|err| SessionError::Transport(format!("ws client handshake: {err}")))?;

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
            containment_certified: config.containment_certified,
            subtree_clean: config.subtree_clean,
            slots: config.slots,
            prior_intake: config.prior_intake,
            mode: config.mode,
        };
        let hello = NodeHello::sign(hello_payload, &config.node_signing_key)?;
        let hello_json = serde_json::to_string(&hello)
            .map_err(|err| SessionError::Storage(format!("encode NodeHello: {err}")))?;

        let t_send_hello_ns = boottime_ns();
        ws.send(Message::Text(hello_json.into()))
            .await
            .map_err(|err| SessionError::Transport(format!("send NodeHello: {err}")))?;

        let resp_msg = ws
            .next()
            .await
            .ok_or_else(|| SessionError::Transport("control closed before Welcome".to_owned()))?
            .map_err(|err| SessionError::Transport(format!("read Welcome: {err}")))?;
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
        let pending_renewals: Arc<Mutex<HashMap<u64, u64>>> = Arc::new(Mutex::new(HashMap::new()));

        let alive = Arc::new(AtomicBool::new(true));
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<NodeToControlFrame>(CHANNEL_CAPACITY);
        let (dispatch_tx, dispatch_rx) = mpsc::channel::<DispatchFrame>(CHANNEL_CAPACITY);
        let (control_tx, control_rx) = mpsc::channel::<WorkerControl>(CHANNEL_CAPACITY);
        let gateway_slices: Arc<Mutex<HashMap<String, GatewaySliceGrant>>> =
            Arc::new(Mutex::new(HashMap::new()));

        // Background IO loop: pumps outbound frames and routes inbound Dispatch,
        // GatewaySlice, Control, LeaseGranted, and Revoked frames.
        let io_alive = Arc::clone(&alive);
        let io_lease = Arc::clone(&lease_window);
        let io_pending = Arc::clone(&pending_renewals);
        let io_slices = Arc::clone(&gateway_slices);
        let io_task = tokio::spawn(async move {
            let (mut ws_sink, mut ws_stream) = ws.split();
            loop {
                tokio::select! {
                    maybe_out = outbound_rx.recv() => {
                        let Some(frame) = maybe_out else {
                            break;
                        };
                        let Ok(text) = serde_json::to_string(&frame) else {
                            break;
                        };
                        if ws_sink.send(Message::Text(text.into())).await.is_err() {
                            break;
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
                                        if let Some(t_send_ns) = io_pending.lock().remove(&seq) {
                                            let new_deadline = io_lease
                                                .lock()
                                                .advance_from_grant(t_send_ns, lease_ttl_ms);
                                            let _ = lease_tx.send(new_deadline);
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
                                    ControlToNodeFrame::Revoked { .. } => {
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
        });

        // Background lease-renewal loop ticking every `renew_interval_ms`.
        let renew_alive = Arc::clone(&alive);
        let renew_tx = outbound_tx.clone();
        let renew_pending = Arc::clone(&pending_renewals);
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
                renew_pending.lock().insert(seq, t_send);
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
            gateway_slices,
            lease_deadline_rx,
            alive,
            io_task: Mutex::new(Some(io_task)),
            renew_task: Mutex::new(Some(renew_task)),
        })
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

    /// Watch receiver yielding every newly granted `CLOCK_BOOTTIME` deadline `D`
    /// so the node can push `SupervisorFrame::LeaseUntil` to `kata-provider-youki`.
    #[must_use]
    pub fn subscribe_lease_deadlines(&self) -> watch::Receiver<u64> {
        self.lease_deadline_rx.clone()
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
        if let Some(handle) = self.io_task.lock().take() {
            handle.abort();
        }
        Ok(())
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }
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
}
