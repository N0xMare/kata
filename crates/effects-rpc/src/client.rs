//! Synchronous Ed25519-authenticated client implementing both
//! [`ExecutionWorkspaceProvider`] and [`Forge`] over a Unix domain socket or TCP.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use kata_crypto::SigningKey;
use kata_effects_contract::{
    AppliedCandidate, CommittedEffect, ExecutionLiveness, ExecutionWorkspaceBackend,
    ExecutionWorkspaceHandle, ExecutionWorkspaceKey, ExecutionWorkspaceProvider,
    ExecutionWorkspaceStatus, Forge, ForgePullRequest, MarkedPullRequest, PARKED_REF_PREFIX,
    ParkedWorkspace, PromotedWorkspace, PullRequestReceipt, PullRequestSpec, RecordedPathChange,
    RecordedTextDiff, RecordedWorkspaceStatus, RevsetQueryResult, TargetPinClaim, TargetPinSweep,
    TerminalWorkspaceReapPolicy, WorkApplyState, WorkspaceEffectClass,
};
use kata_types::error::{KataError, KataResult};
use kata_types::execution::CandidateTreePin;
use kata_types::primitives::ObjectId;
use kata_types::target::{ExecutionTarget, TARGET_FORGE_UNAVAILABLE, TargetRefusal, TargetSpec};
use kata_types::tree_artifact::{CommittedBaseGitView, CommittedBaseTree, WorkTreeInputBounds};
use kata_types::tree_delta::TreeDelta;
use kata_types::workflow::WorkspaceEffectOp;
use ulid::Ulid;

use crate::protocol::{
    CallbackRequest, CallbackResponse, ClientFrame, EffectsRpcRequest, EffectsRpcResponse,
    ServerFrame, SignedRequestEnvelope, WireKataError, WireRpcError, duration_to_ms,
    read_frame_sync, unix_now_ms, write_frame_sync,
};
use crate::ws_tunnel::EffectsTunnelHandle;

/// Default per-RPC socket read/write timeout, in seconds: one RPC — the
/// durability barrier's `syncfs` included — must answer within it.
pub const DEFAULT_EFFECTS_IO_TIMEOUT_SECS: u64 = 330;

/// [`DEFAULT_EFFECTS_IO_TIMEOUT_SECS`] as a [`Duration`].
pub const DEFAULT_EFFECTS_IO_TIMEOUT: Duration =
    Duration::from_secs(DEFAULT_EFFECTS_IO_TIMEOUT_SECS);

/// Where [`RemoteEffectsClient`] dials `kata-effects`.
#[derive(Clone, Debug)]
pub enum EffectsEndpoint {
    /// Local Unix domain socket (production default on Linux, `0660` / socket-activated).
    Unix(PathBuf),
    /// TCP socket address (loopback or mTLS tunnel).
    Tcp(SocketAddr),
    /// Live outbound Ed25519 WSS reverse tunnel accepted on `/internal/effects-ws` (ADR 0009).
    Tunnel(Arc<EffectsTunnelHandle>),
}

impl PartialEq for EffectsEndpoint {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Unix(a), Self::Unix(b)) => a == b,
            (Self::Tcp(a), Self::Tcp(b)) => a == b,
            (Self::Tunnel(a), Self::Tunnel(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for EffectsEndpoint {}

impl std::fmt::Display for EffectsEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
            Self::Tcp(addr) => write!(f, "tcp:{addr}"),
            Self::Tunnel(handle) => match handle.connected_peer_id() {
                Some(peer) => write!(f, "tunnel:{peer}"),
                None => write!(f, "tunnel:disconnected"),
            },
        }
    }
}

enum SyncStream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Read for SyncStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for SyncStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

/// Control-plane client speaking `kata-effects-rpc` to an isolated `kata-effects`
/// worker. Implements both [`ExecutionWorkspaceProvider`] and [`Forge`] without
/// linking `kata-vcs`, `jj-lib`, or `gix`.
#[derive(Clone)]
pub struct RemoteEffectsClient {
    endpoint: EffectsEndpoint,
    signing_key: SigningKey,
    repo: Option<String>,
    io_timeout: Duration,
}

impl std::fmt::Debug for RemoteEffectsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteEffectsClient")
            .field("endpoint", &self.endpoint)
            .field("repo", &self.repo)
            .field(
                "control_pubkey_hex",
                &hex::encode(self.signing_key.verifying_key().to_bytes()),
            )
            .field("io_timeout", &self.io_timeout)
            .finish()
    }
}

impl RemoteEffectsClient {
    /// Create a new client bound to `endpoint`, signing requests with `signing_key`.
    #[must_use]
    pub fn new(endpoint: EffectsEndpoint, signing_key: SigningKey) -> Self {
        Self {
            endpoint,
            signing_key,
            repo: None,
            io_timeout: DEFAULT_EFFECTS_IO_TIMEOUT,
        }
    }

    /// Bind this client to a specific named repository mounted on a multi-repo
    /// `kata-effects` daemon. The repository name is bound into every Ed25519
    /// request signature.
    #[must_use]
    pub fn with_repo(mut self, repo: impl Into<String>) -> Self {
        let name = repo.into();
        self.repo = (!name.trim().is_empty()).then_some(name);
        self
    }

    /// Return the named repository this client routes to, if explicit.
    #[must_use]
    pub fn repo(&self) -> Option<&str> {
        self.repo.as_deref()
    }

    /// Override the per-RPC socket read/write timeout. A zero timeout is
    /// refused at the next call with `KataError::Config`.
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// The per-RPC socket read/write timeout.
    #[must_use]
    pub const fn io_timeout(&self) -> Duration {
        self.io_timeout
    }

    /// List all repository names mounted on the connected `kata-effects` daemon.
    pub fn list_repos(&self) -> KataResult<Vec<String>> {
        match self.call_simple(&EffectsRpcRequest::ListRepos)? {
            EffectsRpcResponse::Repos { repos } => Ok(repos),
            other => Err(unexpected_response("ListRepos", &other)),
        }
    }

    /// Verify connectivity and Ed25519 authentication against `kata-effects`.
    pub fn ping(&self) -> KataResult<u32> {
        match self.call_kata(&EffectsRpcRequest::Ping, |_| CallbackResponse::Err {
            error: WireKataError {
                kind: "protocol".to_owned(),
                message: "unexpected callback during ping".to_owned(),
            },
        })? {
            EffectsRpcResponse::Pong { protocol_version } => Ok(protocol_version),
            other => Err(unexpected_response("Ping", &other)),
        }
    }

    fn connect(&self) -> KataResult<SyncStream> {
        // `set_read_timeout(Some(ZERO))` is an `InvalidInput` error, and
        // `None` would block forever: neither is a timeout.
        if self.io_timeout.is_zero() {
            return Err(KataError::Config(
                "kata-effects rpc io_timeout must be non-zero".to_owned(),
            ));
        }
        let endpoint = &self.endpoint;
        let socket_option = |what: &str, err: std::io::Error| {
            KataError::Network(format!(
                "kata-effects rpc ({endpoint}): set {what} timeout {}: {err}",
                format_timeout(self.io_timeout)
            ))
        };
        match endpoint {
            EffectsEndpoint::Unix(path) => {
                let stream = UnixStream::connect(path).map_err(|err| {
                    KataError::Network(format!(
                        "connect kata-effects unix socket {}: {err}",
                        path.display()
                    ))
                })?;
                stream
                    .set_read_timeout(Some(self.io_timeout))
                    .map_err(|err| socket_option("read", err))?;
                stream
                    .set_write_timeout(Some(self.io_timeout))
                    .map_err(|err| socket_option("write", err))?;
                Ok(SyncStream::Unix(stream))
            }
            EffectsEndpoint::Tcp(addr) => {
                let stream = TcpStream::connect_timeout(addr, TCP_CONNECT_TIMEOUT).map_err(
                    |err| match err.kind() {
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                            KataError::Timeout(format!(
                                "connect kata-effects tcp {addr} timed out after {}: {err}",
                                format_timeout(TCP_CONNECT_TIMEOUT)
                            ))
                        }
                        _ => KataError::Network(format!("connect kata-effects tcp {addr}: {err}")),
                    },
                )?;
                stream
                    .set_read_timeout(Some(self.io_timeout))
                    .map_err(|err| socket_option("read", err))?;
                stream
                    .set_write_timeout(Some(self.io_timeout))
                    .map_err(|err| socket_option("write", err))?;
                Ok(SyncStream::Tcp(stream))
            }
            EffectsEndpoint::Tunnel(_) => Err(KataError::Internal(
                "tunnel effects endpoint dispatches directly without sync socket connect"
                    .to_owned(),
            )),
        }
    }

    /// Classify a transport failure of `method` during `phase`. A socket
    /// timeout (`SO_RCVTIMEO`/`SO_SNDTIMEO` surface as `WouldBlock` on Linux)
    /// becomes `KataError::Timeout`; any other I/O failure becomes
    /// `KataError::Network`; every non-I/O error passes through unchanged.
    fn map_transport_error(&self, method: &str, phase: RpcPhase, err: KataError) -> KataError {
        let KataError::Io(ref io_err) = err else {
            return err;
        };
        let repo = self
            .repo
            .as_deref()
            .map_or_else(String::new, |r| format!(" repo={r}"));
        let endpoint = &self.endpoint;
        let phase_str = phase.as_str();
        match io_err.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                let ambiguity = if phase.is_outcome_ambiguous() {
                    "; the operation on kata-effects may still be running or have completed"
                } else {
                    ""
                };
                KataError::Timeout(format!(
                    "kata-effects rpc {method}{repo} ({endpoint}) timed out {phase_str} after {}{ambiguity} ({io_err})",
                    format_timeout(self.io_timeout)
                ))
            }
            _ => KataError::Network(format!(
                "kata-effects rpc {method}{repo} ({endpoint}) {phase_str} failed: {io_err}"
            )),
        }
    }

    /// One RPC exchange, attempted exactly once. A timeout or disconnect is
    /// never retried here: the request may have taken effect on kata-effects,
    /// and ADR 0002 leaves its reconciliation to the workflow/API layer.
    fn call_raw<F>(
        &self,
        request: &EffectsRpcRequest,
        mut on_callback: F,
    ) -> Result<EffectsRpcResponse, WireRpcError>
    where
        F: FnMut(CallbackRequest) -> CallbackResponse,
    {
        if let EffectsEndpoint::Tunnel(handle) = &self.endpoint {
            let envelope = SignedRequestEnvelope::sign_for_repo(
                request,
                self.repo.as_deref(),
                &self.signing_key,
                unix_now_ms(),
            )
            .map_err(|e| WireRpcError::Kata(WireKataError::from(&e)))?;
            return handle
                .call_envelope_blocking(envelope, self.io_timeout, on_callback)
                .map_err(|e| WireRpcError::Kata(WireKataError::from(&e)))?;
        }
        let method = request.method_name();
        let mut stream = self
            .connect()
            .map_err(|e| WireRpcError::Kata(WireKataError::from(&e)))?;
        let envelope = SignedRequestEnvelope::sign_for_repo(
            request,
            self.repo.as_deref(),
            &self.signing_key,
            unix_now_ms(),
        )
        .map_err(|e| WireRpcError::Kata(WireKataError::from(&e)))?;
        write_frame_sync(&mut stream, &envelope)
            .map_err(|e| self.map_transport_error(method, RpcPhase::Sending, e))
            .map_err(|e| WireRpcError::Kata(WireKataError::from(&e)))?;

        loop {
            let frame: ServerFrame = read_frame_sync(&mut stream)
                .map_err(|e| self.map_transport_error(method, RpcPhase::Waiting, e))
                .map_err(|e| WireRpcError::Kata(WireKataError::from(&e)))?;
            match frame {
                ServerFrame::Callback(cb_req) => {
                    let reply = on_callback(cb_req);
                    write_frame_sync(&mut stream, &ClientFrame::CallbackReply(reply))
                        .map_err(|e| self.map_transport_error(method, RpcPhase::CallbackReply, e))
                        .map_err(|e| WireRpcError::Kata(WireKataError::from(&e)))?;
                }
                ServerFrame::FinalOk(resp) => return Ok(*resp),
                ServerFrame::FinalErr(err) => return Err(err),
            }
        }
    }

    fn call_kata<F>(
        &self,
        request: &EffectsRpcRequest,
        on_callback: F,
    ) -> KataResult<EffectsRpcResponse>
    where
        F: FnMut(CallbackRequest) -> CallbackResponse,
    {
        self.call_raw(request, on_callback)
            .map_err(|err| match err {
                WireRpcError::Kata(k) => KataError::from(k),
                WireRpcError::TargetRefusal(r) => KataError::Validation(r.message),
            })
    }

    fn call_simple(&self, request: &EffectsRpcRequest) -> KataResult<EffectsRpcResponse> {
        self.call_kata(request, |cb| CallbackResponse::Err {
            error: WireKataError {
                kind: "protocol".to_owned(),
                message: format!("unexpected callback {cb:?}"),
            },
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RpcPhase {
    Sending,
    Waiting,
    CallbackReply,
}

impl RpcPhase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Sending => "sending request",
            Self::Waiting => "waiting for response",
            Self::CallbackReply => "sending callback reply",
        }
    }

    const fn is_outcome_ambiguous(self) -> bool {
        matches!(self, Self::Waiting | Self::CallbackReply)
    }
}

/// Bound on establishing a TCP connection (independent of the per-RPC I/O timeout).
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// `330s` for whole seconds, `80ms` for whole milliseconds, else `Debug`.
fn format_timeout(timeout: Duration) -> String {
    if timeout.subsec_nanos() == 0 {
        format!("{}s", timeout.as_secs())
    } else if timeout.subsec_nanos().is_multiple_of(1_000_000) {
        format!("{}ms", timeout.as_millis())
    } else {
        format!("{timeout:?}")
    }
}

fn unexpected_response(op: &str, response: &EffectsRpcResponse) -> KataError {
    KataError::Protocol(format!(
        "unexpected effects rpc response for {op}: {response:?}"
    ))
}

#[derive(Default)]
struct InlinePutChunkAssembler {
    expected_total: Option<usize>,
    buf: Vec<u8>,
}

fn protocol_cb_err(msg: impl Into<String>) -> CallbackResponse {
    CallbackResponse::Err {
        error: WireKataError {
            kind: "protocol".to_owned(),
            message: msg.into(),
        },
    }
}

fn handle_put_member_callback(
    cb: CallbackRequest,
    assembler: &mut InlinePutChunkAssembler,
    put_member: &mut dyn FnMut(&[u8]) -> KataResult<ObjectId>,
    op: &str,
) -> CallbackResponse {
    match cb {
        CallbackRequest::PutMember { bytes_b64 } => {
            if assembler.expected_total.is_some() {
                return protocol_cb_err(format!(
                    "received single-frame PutMember while chunked upload in progress during {op}"
                ));
            }
            match BASE64.decode(bytes_b64) {
                Ok(bytes) => match put_member(&bytes) {
                    Ok(object_id) => CallbackResponse::PutMemberOk { object_id },
                    Err(err) => CallbackResponse::Err {
                        error: WireKataError::from(&err),
                    },
                },
                Err(err) => protocol_cb_err(format!("decode PutMember b64: {err}")),
            }
        }
        CallbackRequest::PutMemberChunk {
            total_bytes,
            offset,
            bytes_b64,
            is_final,
        } => {
            if total_bytes > kata_types::tree_artifact::MAX_MEMBER_BYTES {
                *assembler = InlinePutChunkAssembler::default();
                return protocol_cb_err(format!(
                    "chunked PutMember total_bytes {total_bytes} exceeds MAX_MEMBER_BYTES ({})",
                    kata_types::tree_artifact::MAX_MEMBER_BYTES
                ));
            }
            let Ok(total_usize) = usize::try_from(total_bytes) else {
                *assembler = InlinePutChunkAssembler::default();
                return protocol_cb_err("chunked PutMember total_bytes overflows usize");
            };
            match assembler.expected_total {
                None => {
                    if offset != 0 {
                        return protocol_cb_err(format!(
                            "chunked PutMember started at non-zero offset {offset}"
                        ));
                    }
                    assembler.expected_total = Some(total_usize);
                    assembler.buf.clear();
                    assembler.buf.reserve(total_usize);
                }
                Some(prev_total) => {
                    if prev_total != total_usize || offset != assembler.buf.len() as u64 {
                        *assembler = InlinePutChunkAssembler::default();
                        return protocol_cb_err(format!(
                            "chunked PutMember out-of-order offset {offset} or mismatched total {total_bytes}"
                        ));
                    }
                }
            }
            let chunk = match BASE64.decode(bytes_b64) {
                Ok(bytes) => bytes,
                Err(err) => {
                    *assembler = InlinePutChunkAssembler::default();
                    return protocol_cb_err(format!("decode PutMemberChunk b64: {err}"));
                }
            };
            if assembler.buf.len().saturating_add(chunk.len()) > total_usize {
                *assembler = InlinePutChunkAssembler::default();
                return protocol_cb_err("chunked PutMember exceeded declared total_bytes");
            }
            assembler.buf.extend_from_slice(&chunk);
            if !is_final {
                return CallbackResponse::PutMemberChunkOk;
            }
            let full = std::mem::take(&mut assembler.buf);
            assembler.expected_total = None;
            if full.len() != total_usize {
                return protocol_cb_err(format!(
                    "chunked PutMember final length {} != declared {total_usize}",
                    full.len()
                ));
            }
            match put_member(&full) {
                Ok(object_id) => CallbackResponse::PutMemberOk { object_id },
                Err(err) => CallbackResponse::Err {
                    error: WireKataError::from(&err),
                },
            }
        }
        other => protocol_cb_err(format!("unexpected callback during {op}: {other:?}")),
    }
}

fn handle_load_member_chunk_callback(
    object_id: ObjectId,
    size_bytes: u64,
    offset: u64,
    max_bytes: u32,
    cache: &mut Option<(ObjectId, Vec<u8>)>,
    members: &dyn Fn(ObjectId, u64) -> KataResult<Vec<u8>>,
) -> CallbackResponse {
    if max_bytes == 0 || max_bytes as usize > 32 * 1024 * 1024 {
        return protocol_cb_err(format!("invalid LoadMemberChunk max_bytes {max_bytes}"));
    }
    let need_load = match cache {
        Some((cached_id, _)) => *cached_id != object_id,
        None => true,
    };
    if need_load {
        match members(object_id, size_bytes) {
            Ok(bytes) => *cache = Some((object_id, bytes)),
            Err(err) => {
                return CallbackResponse::Err {
                    error: WireKataError::from(&err),
                };
            }
        }
    }
    let Some((_, bytes)) = cache.as_ref() else {
        return protocol_cb_err("missing cached member bytes");
    };
    let Ok(start) = usize::try_from(offset) else {
        return protocol_cb_err("LoadMemberChunk offset overflows usize");
    };
    if start > bytes.len() {
        return protocol_cb_err(format!(
            "LoadMemberChunk offset {offset} exceeds member size {}",
            bytes.len()
        ));
    }
    let end = start.saturating_add(max_bytes as usize).min(bytes.len());
    let is_final = end == bytes.len();
    let encoded = BASE64.encode(&bytes[start..end]);
    if is_final {
        *cache = None;
    }
    CallbackResponse::LoadMemberChunkOk {
        bytes_b64: encoded,
        is_final,
    }
}

impl ExecutionWorkspaceProvider for RemoteEffectsClient {
    fn backend(&self) -> ExecutionWorkspaceBackend {
        match self.call_simple(&EffectsRpcRequest::Backend) {
            Ok(EffectsRpcResponse::Backend { backend }) => backend,
            _ => ExecutionWorkspaceBackend::Jj,
        }
    }

    fn promotion_snapshots_dirty(&self) -> bool {
        matches!(
            self.call_simple(&EffectsRpcRequest::PromotionSnapshotsDirty),
            Ok(EffectsRpcResponse::Bool { value: true })
        )
    }

    fn resolve_target(
        &self,
        execution_id: Ulid,
        spec: &TargetSpec,
        forge: Option<&dyn Forge>,
    ) -> KataResult<ExecutionTarget> {
        let resp = self.call_simple(&EffectsRpcRequest::ResolveTarget {
            execution_id,
            spec: spec.clone(),
            use_server_forge: forge.is_some(),
        })?;
        match resp {
            EffectsRpcResponse::ExecutionTarget { target } => Ok(target),
            other => Err(unexpected_response("ResolveTarget", &other)),
        }
    }

    fn release_target_pins(&self, execution_id: Ulid) -> KataResult<()> {
        match self.call_simple(&EffectsRpcRequest::ReleaseTargetPins { execution_id })? {
            EffectsRpcResponse::Unit => Ok(()),
            other => Err(unexpected_response("ReleaseTargetPins", &other)),
        }
    }

    fn sweep_target_pins(
        &self,
        claim: &dyn Fn(Ulid) -> TargetPinClaim,
    ) -> KataResult<TargetPinSweep> {
        let resp = self.call_kata(&EffectsRpcRequest::SweepTargetPins, |cb| match cb {
            CallbackRequest::ClassifyTargetPin { execution_id } => CallbackResponse::TargetPin {
                claim: claim(execution_id),
            },
            other => CallbackResponse::Err {
                error: WireKataError {
                    kind: "protocol".to_owned(),
                    message: format!("unexpected callback during sweep_target_pins: {other:?}"),
                },
            },
        })?;
        match resp {
            EffectsRpcResponse::TargetPinSweep { sweep } => Ok(sweep),
            other => Err(unexpected_response("SweepTargetPins", &other)),
        }
    }

    fn create_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        target: &ExecutionTarget,
    ) -> KataResult<ExecutionWorkspaceHandle> {
        let resp = self.call_simple(&EffectsRpcRequest::CreateWorkspace {
            key: key.clone(),
            target: target.clone(),
        })?;
        match resp {
            EffectsRpcResponse::WorkspaceHandle { handle } => Ok(handle),
            other => Err(unexpected_response("CreateWorkspace", &other)),
        }
    }

    fn refuse_unsupported_repository_features(
        &self,
        handle: &ExecutionWorkspaceHandle,
    ) -> KataResult<()> {
        match self.call_simple(&EffectsRpcRequest::RefuseUnsupportedRepositoryFeatures {
            handle: handle.clone(),
        })? {
            EffectsRpcResponse::Unit => Ok(()),
            other => Err(unexpected_response(
                "RefuseUnsupportedRepositoryFeatures",
                &other,
            )),
        }
    }

    fn committed_base_tree(
        &self,
        handle: &ExecutionWorkspaceHandle,
        bounds: WorkTreeInputBounds,
        put_member: &mut dyn FnMut(&[u8]) -> KataResult<ObjectId>,
    ) -> KataResult<CommittedBaseTree> {
        let mut assembler = InlinePutChunkAssembler::default();
        let resp = self.call_kata(
            &EffectsRpcRequest::CommittedBaseTree {
                handle: handle.clone(),
                bounds,
            },
            |cb| handle_put_member_callback(cb, &mut assembler, put_member, "committed_base_tree"),
        )?;
        match resp {
            EffectsRpcResponse::CommittedBaseTree { tree } => Ok(tree),
            other => Err(unexpected_response("CommittedBaseTree", &other)),
        }
    }

    fn committed_base_git_history(
        &self,
        handle: &ExecutionWorkspaceHandle,
        target: &ExecutionTarget,
        history_depth: Option<u32>,
        history_bytes_ceiling: u64,
        put_member: &mut dyn FnMut(&[u8]) -> KataResult<ObjectId>,
    ) -> KataResult<CommittedBaseGitView> {
        let mut assembler = InlinePutChunkAssembler::default();
        let resp = self.call_kata(
            &EffectsRpcRequest::CommittedBaseGitHistory {
                handle: handle.clone(),
                target: target.clone(),
                history_depth,
                history_bytes_ceiling,
            },
            |cb| {
                handle_put_member_callback(
                    cb,
                    &mut assembler,
                    put_member,
                    "committed_base_git_history",
                )
            },
        )?;
        match resp {
            EffectsRpcResponse::CommittedBaseGitView { view } => Ok(view),
            other => Err(unexpected_response("CommittedBaseGitHistory", &other)),
        }
    }

    fn lookup_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<ExecutionWorkspaceHandle>> {
        match self.call_simple(&EffectsRpcRequest::LookupWorkspace { key: key.clone() })? {
            EffectsRpcResponse::OptionalWorkspaceHandle { handle } => Ok(handle),
            other => Err(unexpected_response("LookupWorkspace", &other)),
        }
    }

    fn workspace_status(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<ExecutionWorkspaceStatus>> {
        match self.call_simple(&EffectsRpcRequest::WorkspaceStatus { key: key.clone() })? {
            EffectsRpcResponse::OptionalWorkspaceStatus { status } => Ok(status),
            other => Err(unexpected_response("WorkspaceStatus", &other)),
        }
    }

    fn remove_workspace(&self, key: &ExecutionWorkspaceKey) -> KataResult<()> {
        match self.call_simple(&EffectsRpcRequest::RemoveWorkspace { key: key.clone() })? {
            EffectsRpcResponse::Unit => Ok(()),
            other => Err(unexpected_response("RemoveWorkspace", &other)),
        }
    }

    fn reap_terminal_workspaces(
        &self,
        policy: TerminalWorkspaceReapPolicy,
        classify: &dyn Fn(Ulid) -> ExecutionLiveness,
    ) -> KataResult<usize> {
        let resp = self.call_kata(
            &EffectsRpcRequest::ReapTerminalWorkspaces { policy },
            |cb| match cb {
                CallbackRequest::ClassifyLiveness { execution_id } => CallbackResponse::Liveness {
                    liveness: classify(execution_id),
                },
                other => CallbackResponse::Err {
                    error: WireKataError {
                        kind: "protocol".to_owned(),
                        message: format!(
                            "unexpected callback during reap_terminal_workspaces: {other:?}"
                        ),
                    },
                },
            },
        )?;
        match resp {
            EffectsRpcResponse::Usize { value } => Ok(value),
            other => Err(unexpected_response("ReapTerminalWorkspaces", &other)),
        }
    }

    fn promote_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        pin: &CandidateTreePin,
        landing_branch: Option<&str>,
    ) -> KataResult<PromotedWorkspace> {
        let resp = self.call_simple(&EffectsRpcRequest::PromoteWorkspace {
            key: key.clone(),
            pin: pin.clone(),
            landing_branch: landing_branch.map(ToOwned::to_owned),
        })?;
        match resp {
            EffectsRpcResponse::PromotedWorkspace { promoted } => Ok(promoted),
            other => Err(unexpected_response("PromoteWorkspace", &other)),
        }
    }

    fn park_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        label: Option<&str>,
    ) -> KataResult<ParkedWorkspace> {
        let resp = self.call_simple(&EffectsRpcRequest::ParkWorkspace {
            key: key.clone(),
            label: label.map(ToOwned::to_owned),
        })?;
        match resp {
            EffectsRpcResponse::ParkedWorkspace { parked } => Ok(parked),
            other => Err(unexpected_response("ParkWorkspace", &other)),
        }
    }

    fn parked_ref_name(&self, key: &ExecutionWorkspaceKey, label: Option<&str>) -> String {
        match self.call_simple(&EffectsRpcRequest::ParkedRefName {
            key: key.clone(),
            label: label.map(ToOwned::to_owned),
        }) {
            Ok(EffectsRpcResponse::String { value }) => value,
            _ => format!(
                "{PARKED_REF_PREFIX}{}",
                label
                    .filter(|s| !s.trim().is_empty())
                    .map_or_else(|| key.execution_id.to_string(), ToOwned::to_owned)
            ),
        }
    }

    fn lookup_parked_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        ref_name: &str,
    ) -> KataResult<Option<ParkedWorkspace>> {
        match self.call_simple(&EffectsRpcRequest::LookupParkedWorkspace {
            key: key.clone(),
            ref_name: ref_name.to_owned(),
        })? {
            EffectsRpcResponse::OptionalParkedWorkspace { parked } => Ok(parked),
            other => Err(unexpected_response("LookupParkedWorkspace", &other)),
        }
    }

    fn lookup_promoted_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        base_ref: &str,
        candidate_commit_sha: &str,
    ) -> KataResult<Option<PromotedWorkspace>> {
        match self.call_simple(&EffectsRpcRequest::LookupPromotedWorkspace {
            key: key.clone(),
            base_ref: base_ref.to_owned(),
            candidate_commit_sha: candidate_commit_sha.to_owned(),
        })? {
            EffectsRpcResponse::OptionalPromotedWorkspace { promoted } => Ok(promoted),
            other => Err(unexpected_response("LookupPromotedWorkspace", &other)),
        }
    }

    fn apply_work_delta(
        &self,
        handle: &ExecutionWorkspaceHandle,
        expected_wc_commit: &str,
        delta: &TreeDelta,
        members: &dyn Fn(ObjectId, u64) -> KataResult<Vec<u8>>,
        effect_tag: &str,
    ) -> KataResult<AppliedCandidate> {
        let mut load_cache: Option<(ObjectId, Vec<u8>)> = None;
        let resp = self.call_kata(
            &EffectsRpcRequest::ApplyWorkDelta {
                handle: handle.clone(),
                expected_wc_commit: expected_wc_commit.to_owned(),
                delta: delta.clone(),
                effect_tag: effect_tag.to_owned(),
            },
            |cb| match cb {
                CallbackRequest::LoadMember {
                    object_id,
                    size_bytes,
                } => match members(object_id, size_bytes) {
                    Ok(bytes) => CallbackResponse::LoadMemberOk {
                        bytes_b64: BASE64.encode(bytes),
                    },
                    Err(err) => CallbackResponse::Err {
                        error: WireKataError::from(&err),
                    },
                },
                CallbackRequest::LoadMemberChunk {
                    object_id,
                    size_bytes,
                    offset,
                    max_bytes,
                } => handle_load_member_chunk_callback(
                    object_id,
                    size_bytes,
                    offset,
                    max_bytes,
                    &mut load_cache,
                    members,
                ),
                other => CallbackResponse::Err {
                    error: WireKataError {
                        kind: "protocol".to_owned(),
                        message: format!("unexpected callback during apply_work_delta: {other:?}"),
                    },
                },
            },
        )?;
        match resp {
            EffectsRpcResponse::AppliedCandidate { applied } => Ok(applied),
            other => Err(unexpected_response("ApplyWorkDelta", &other)),
        }
    }

    fn classify_work_apply(
        &self,
        handle: &ExecutionWorkspaceHandle,
        recorded_head_commit: &str,
        effect_tag: &str,
        delta: &TreeDelta,
        since_ms: i64,
    ) -> KataResult<WorkApplyState> {
        match self.call_simple(&EffectsRpcRequest::ClassifyWorkApply {
            handle: handle.clone(),
            recorded_head_commit: recorded_head_commit.to_owned(),
            effect_tag: effect_tag.to_owned(),
            delta: delta.clone(),
            since_ms,
        })? {
            EffectsRpcResponse::WorkApplyState { state } => Ok(state),
            other => Err(unexpected_response("ClassifyWorkApply", &other)),
        }
    }

    fn repair_stale_checkout(&self, handle: &ExecutionWorkspaceHandle) -> KataResult<()> {
        match self.call_simple(&EffectsRpcRequest::RepairStaleCheckout {
            handle: handle.clone(),
        })? {
            EffectsRpcResponse::Unit => Ok(()),
            other => Err(unexpected_response("RepairStaleCheckout", &other)),
        }
    }

    fn commit_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        expected_wc_commit: &str,
        effect_tag: &str,
    ) -> KataResult<CommittedEffect> {
        match self.call_simple(&EffectsRpcRequest::CommitWorkspaceEffect {
            key: key.clone(),
            expected_wc_commit: expected_wc_commit.to_owned(),
            effect_tag: effect_tag.to_owned(),
        })? {
            EffectsRpcResponse::CommittedEffect { committed } => Ok(committed),
            other => Err(unexpected_response("CommitWorkspaceEffect", &other)),
        }
    }

    fn park_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        expected_wc_commit: &str,
        delivered_commit: &str,
        effect_tag: &str,
    ) -> KataResult<ParkedWorkspace> {
        match self.call_simple(&EffectsRpcRequest::ParkWorkspaceEffect {
            key: key.clone(),
            expected_wc_commit: expected_wc_commit.to_owned(),
            delivered_commit: delivered_commit.to_owned(),
            effect_tag: effect_tag.to_owned(),
        })? {
            EffectsRpcResponse::ParkedWorkspace { parked } => Ok(parked),
            other => Err(unexpected_response("ParkWorkspaceEffect", &other)),
        }
    }

    fn promote_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        pin: &CandidateTreePin,
        expected_wc_commit: &str,
        delivered_commit: &str,
        effect_tag: &str,
        landing_branch: Option<&str>,
    ) -> KataResult<PromotedWorkspace> {
        match self.call_simple(&EffectsRpcRequest::PromoteWorkspaceEffect {
            key: key.clone(),
            pin: pin.clone(),
            expected_wc_commit: expected_wc_commit.to_owned(),
            delivered_commit: delivered_commit.to_owned(),
            effect_tag: effect_tag.to_owned(),
            landing_branch: landing_branch.map(ToOwned::to_owned),
        })? {
            EffectsRpcResponse::PromotedWorkspace { promoted } => Ok(promoted),
            other => Err(unexpected_response("PromoteWorkspaceEffect", &other)),
        }
    }

    fn workspace_effect_delivered_commit(
        &self,
        op: WorkspaceEffectOp,
        candidate_commit: &str,
        committed_commit: &str,
    ) -> KataResult<String> {
        match self.call_simple(&EffectsRpcRequest::WorkspaceEffectDeliveredCommit {
            op,
            candidate_commit: candidate_commit.to_owned(),
            committed_commit: committed_commit.to_owned(),
        })? {
            EffectsRpcResponse::String { value } => Ok(value),
            other => Err(unexpected_response(
                "WorkspaceEffectDeliveredCommit",
                &other,
            )),
        }
    }

    fn require_clean_recorded_candidate(
        &self,
        key: &ExecutionWorkspaceKey,
        expected_wc_commit: &str,
    ) -> KataResult<ExecutionWorkspaceStatus> {
        match self.call_simple(&EffectsRpcRequest::RequireCleanRecordedCandidate {
            key: key.clone(),
            expected_wc_commit: expected_wc_commit.to_owned(),
        })? {
            EffectsRpcResponse::WorkspaceStatus { status } => Ok(status),
            other => Err(unexpected_response("RequireCleanRecordedCandidate", &other)),
        }
    }

    fn classify_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        handle: Option<&ExecutionWorkspaceHandle>,
        op: WorkspaceEffectOp,
        recorded_candidate: &str,
        delivered_commit: &str,
        landing_branch: Option<&str>,
    ) -> KataResult<WorkspaceEffectClass> {
        match self.call_simple(&EffectsRpcRequest::ClassifyWorkspaceEffect {
            key: key.clone(),
            handle: handle.cloned(),
            op,
            recorded_candidate: recorded_candidate.to_owned(),
            delivered_commit: delivered_commit.to_owned(),
            landing_branch: landing_branch.map(ToOwned::to_owned),
        })? {
            EffectsRpcResponse::WorkspaceEffectClass { class } => Ok(class),
            other => Err(unexpected_response("ClassifyWorkspaceEffect", &other)),
        }
    }

    fn ensure_workspace_ref(
        &self,
        key: &ExecutionWorkspaceKey,
        ref_name: &str,
        commit_sha: &str,
        effect_tag: &str,
    ) -> KataResult<()> {
        match self.call_simple(&EffectsRpcRequest::EnsureWorkspaceRef {
            key: key.clone(),
            ref_name: ref_name.to_owned(),
            commit_sha: commit_sha.to_owned(),
            effect_tag: effect_tag.to_owned(),
        })? {
            EffectsRpcResponse::Unit => Ok(()),
            other => Err(unexpected_response("EnsureWorkspaceRef", &other)),
        }
    }

    fn teardown_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        effect_tag: &str,
    ) -> KataResult<()> {
        match self.call_simple(&EffectsRpcRequest::TeardownWorkspaceEffect {
            key: key.clone(),
            effect_tag: effect_tag.to_owned(),
        })? {
            EffectsRpcResponse::Unit => Ok(()),
            other => Err(unexpected_response("TeardownWorkspaceEffect", &other)),
        }
    }

    fn write_workspace_effect_forge_ref(
        &self,
        key: &ExecutionWorkspaceKey,
        branch: &str,
        expected_wc_commit: &str,
        delivered_commit: &str,
        effect_tag: &str,
    ) -> KataResult<()> {
        match self.call_simple(&EffectsRpcRequest::WriteWorkspaceEffectForgeRef {
            key: key.clone(),
            branch: branch.to_owned(),
            expected_wc_commit: expected_wc_commit.to_owned(),
            delivered_commit: delivered_commit.to_owned(),
            effect_tag: effect_tag.to_owned(),
        })? {
            EffectsRpcResponse::Unit => Ok(()),
            other => Err(unexpected_response("WriteWorkspaceEffectForgeRef", &other)),
        }
    }

    fn push_workspace_effect_ref_expecting(
        &self,
        remote: &str,
        branch: &str,
        commit: &str,
        expected_remote: Option<&str>,
    ) -> KataResult<()> {
        match self.call_simple(&EffectsRpcRequest::PushWorkspaceEffectRefExpecting {
            remote: remote.to_owned(),
            branch: branch.to_owned(),
            commit: commit.to_owned(),
            expected_remote: expected_remote.map(ToOwned::to_owned),
        })? {
            EffectsRpcResponse::Unit => Ok(()),
            other => Err(unexpected_response(
                "PushWorkspaceEffectRefExpecting",
                &other,
            )),
        }
    }

    fn park_workspace_recorded(
        &self,
        key: &ExecutionWorkspaceKey,
        label: Option<&str>,
        expected_wc_commit: &str,
    ) -> KataResult<ParkedWorkspace> {
        match self.call_simple(&EffectsRpcRequest::ParkWorkspaceRecorded {
            key: key.clone(),
            label: label.map(ToOwned::to_owned),
            expected_wc_commit: expected_wc_commit.to_owned(),
        })? {
            EffectsRpcResponse::ParkedWorkspace { parked } => Ok(parked),
            other => Err(unexpected_response("ParkWorkspaceRecorded", &other)),
        }
    }

    fn recorded_workspace_status(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<RecordedWorkspaceStatus>> {
        match self.call_simple(&EffectsRpcRequest::RecordedWorkspaceStatus { key: key.clone() })? {
            EffectsRpcResponse::OptionalRecordedWorkspaceStatus { status } => Ok(status),
            other => Err(unexpected_response("RecordedWorkspaceStatus", &other)),
        }
    }

    fn recorded_commit_diff(
        &self,
        base_commit: &str,
        head_commit: &str,
    ) -> KataResult<Vec<RecordedPathChange>> {
        match self.call_simple(&EffectsRpcRequest::RecordedCommitDiff {
            base_commit: base_commit.to_owned(),
            head_commit: head_commit.to_owned(),
        })? {
            EffectsRpcResponse::RecordedPathChanges { changes } => Ok(changes),
            other => Err(unexpected_response("RecordedCommitDiff", &other)),
        }
    }

    fn recorded_commit_text_diff(
        &self,
        base_commit: &str,
        head_commit: &str,
        max_bytes: usize,
        path: Option<&str>,
    ) -> KataResult<RecordedTextDiff> {
        match self.call_simple(&EffectsRpcRequest::RecordedCommitTextDiff {
            base_commit: base_commit.to_owned(),
            head_commit: head_commit.to_owned(),
            max_bytes,
            path: path.map(str::to_owned),
        })? {
            EffectsRpcResponse::RecordedTextDiff { diff } => Ok(diff),
            other => Err(unexpected_response("RecordedCommitTextDiff", &other)),
        }
    }

    fn workspace_effect_candidate_commit(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<String>> {
        match self
            .call_simple(&EffectsRpcRequest::WorkspaceEffectCandidateCommit { key: key.clone() })?
        {
            EffectsRpcResponse::OptionalString { value } => Ok(value),
            other => Err(unexpected_response(
                "WorkspaceEffectCandidateCommit",
                &other,
            )),
        }
    }

    fn commit_tree_id(&self, commit_sha: &str) -> KataResult<String> {
        match self.call_simple(&EffectsRpcRequest::CommitTreeId {
            commit_sha: commit_sha.to_owned(),
        })? {
            EffectsRpcResponse::String { value } => Ok(value),
            other => Err(unexpected_response("CommitTreeId", &other)),
        }
    }

    fn workspace_effect_candidate_tree(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<String>> {
        match self
            .call_simple(&EffectsRpcRequest::WorkspaceEffectCandidateTree { key: key.clone() })?
        {
            EffectsRpcResponse::OptionalString { value } => Ok(value),
            other => Err(unexpected_response("WorkspaceEffectCandidateTree", &other)),
        }
    }

    fn forge_export_remote(&self, branch: &str) -> KataResult<String> {
        match self.call_simple(&EffectsRpcRequest::ForgeExportRemote {
            branch: branch.to_owned(),
        })? {
            EffectsRpcResponse::String { value } => Ok(value),
            other => Err(unexpected_response("ForgeExportRemote", &other)),
        }
    }

    fn forge_export_repository(&self, remote: &str) -> KataResult<String> {
        match self.call_simple(&EffectsRpcRequest::ForgeExportRepository {
            remote: remote.to_owned(),
        })? {
            EffectsRpcResponse::String { value } => Ok(value),
            other => Err(unexpected_response("ForgeExportRepository", &other)),
        }
    }

    fn forge_remote_head(
        &self,
        remote: &str,
        branch: &str,
        timeout: Duration,
    ) -> KataResult<Option<String>> {
        match self.call_simple(&EffectsRpcRequest::ForgeRemoteHead {
            remote: remote.to_owned(),
            branch: branch.to_owned(),
            timeout_ms: duration_to_ms(timeout),
        })? {
            EffectsRpcResponse::OptionalString { value } => Ok(value),
            other => Err(unexpected_response("ForgeRemoteHead", &other)),
        }
    }

    fn query_revset(
        &self,
        worktree: &Path,
        revset: &str,
        limit: usize,
    ) -> KataResult<RevsetQueryResult> {
        match self.call_simple(&EffectsRpcRequest::QueryRevset {
            worktree: worktree.to_path_buf(),
            revset: revset.to_owned(),
            limit,
        })? {
            EffectsRpcResponse::RevsetQueryResult { result } => Ok(result),
            other => Err(unexpected_response("QueryRevset", &other)),
        }
    }
}

impl Forge for RemoteEffectsClient {
    fn create_pull_request(&self, req: &PullRequestSpec) -> KataResult<PullRequestReceipt> {
        match self.call_simple(&EffectsRpcRequest::ForgeCreatePullRequest { spec: req.clone() })? {
            EffectsRpcResponse::PullRequestReceipt { receipt } => Ok(receipt),
            other => Err(unexpected_response("ForgeCreatePullRequest", &other)),
        }
    }

    fn confirm_repository(&self, repository: &str) -> KataResult<()> {
        match self.call_simple(&EffectsRpcRequest::ForgeConfirmRepository {
            repository: repository.to_owned(),
        })? {
            EffectsRpcResponse::Unit => Ok(()),
            other => Err(unexpected_response("ForgeConfirmRepository", &other)),
        }
    }

    fn find_open_pr(
        &self,
        repository: &str,
        head: &str,
        base: &str,
    ) -> KataResult<Option<PullRequestReceipt>> {
        match self.call_simple(&EffectsRpcRequest::ForgeFindOpenPr {
            repository: repository.to_owned(),
            head: head.to_owned(),
            base: base.to_owned(),
        })? {
            EffectsRpcResponse::OptionalPullRequestReceipt { receipt } => Ok(receipt),
            other => Err(unexpected_response("ForgeFindOpenPr", &other)),
        }
    }

    fn find_marked_pull_request(
        &self,
        repository: &str,
        head: &str,
        marker: &str,
    ) -> KataResult<MarkedPullRequest> {
        match self.call_simple(&EffectsRpcRequest::ForgeFindMarkedPullRequest {
            repository: repository.to_owned(),
            head: head.to_owned(),
            marker: marker.to_owned(),
        })? {
            EffectsRpcResponse::MarkedPullRequest { marked } => Ok(marked),
            other => Err(unexpected_response("ForgeFindMarkedPullRequest", &other)),
        }
    }

    fn resolve_pull_request(
        &self,
        number: u64,
        bound: Duration,
    ) -> Result<ForgePullRequest, TargetRefusal> {
        match self.call_raw(
            &EffectsRpcRequest::ForgeResolvePullRequest {
                number,
                bound_ms: duration_to_ms(bound),
            },
            |_| CallbackResponse::Err {
                error: WireKataError {
                    kind: "protocol".to_owned(),
                    message: "unexpected callback during resolve_pull_request".to_owned(),
                },
            },
        ) {
            Ok(EffectsRpcResponse::ForgePullRequest { pr }) => Ok(pr),
            Ok(other) => Err(TargetRefusal::new(
                TARGET_FORGE_UNAVAILABLE,
                format!("unexpected response: {other:?}"),
            )),
            Err(WireRpcError::TargetRefusal(r)) => Err(TargetRefusal::from(r)),
            Err(WireRpcError::Kata(k)) => Err(TargetRefusal::new(
                TARGET_FORGE_UNAVAILABLE,
                format!("effects rpc failure: {}", k.message),
            )),
        }
    }

    fn repository_url(&self, bound: Duration) -> Result<String, TargetRefusal> {
        match self.call_raw(
            &EffectsRpcRequest::ForgeRepositoryUrl {
                bound_ms: duration_to_ms(bound),
            },
            |_| CallbackResponse::Err {
                error: WireKataError {
                    kind: "protocol".to_owned(),
                    message: "unexpected callback during repository_url".to_owned(),
                },
            },
        ) {
            Ok(EffectsRpcResponse::String { value }) => Ok(value),
            Ok(other) => Err(TargetRefusal::new(
                TARGET_FORGE_UNAVAILABLE,
                format!("unexpected response: {other:?}"),
            )),
            Err(WireRpcError::TargetRefusal(r)) => Err(TargetRefusal::from(r)),
            Err(WireRpcError::Kata(k)) => Err(TargetRefusal::new(
                TARGET_FORGE_UNAVAILABLE,
                format!("effects rpc failure: {}", k.message),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    use super::*;

    fn client(repo: Option<&str>, timeout: Duration) -> RemoteEffectsClient {
        let client = RemoteEffectsClient::new(
            EffectsEndpoint::Unix(PathBuf::from("/run/kata/effects.sock")),
            SigningKey::from_seed([7u8; 32]),
        )
        .with_io_timeout(timeout);
        match repo {
            Some(repo) => client.with_repo(repo),
            None => client,
        }
    }

    fn io(kind: ErrorKind) -> KataError {
        KataError::Io(Error::new(kind, "socket said no"))
    }

    #[test]
    fn default_io_timeout_is_330_seconds() {
        assert_eq!(DEFAULT_EFFECTS_IO_TIMEOUT, Duration::from_secs(330));
        let fresh = RemoteEffectsClient::new(
            EffectsEndpoint::Tcp("127.0.0.1:9".parse().unwrap()),
            SigningKey::from_seed([7u8; 32]),
        );
        assert_eq!(fresh.io_timeout(), Duration::from_secs(330));
        assert_eq!(
            client(None, Duration::from_millis(80)).io_timeout(),
            Duration::from_millis(80)
        );
    }

    #[test]
    fn endpoint_display_names_transport() {
        assert_eq!(
            EffectsEndpoint::Unix(PathBuf::from("/run/x.sock")).to_string(),
            "unix:/run/x.sock"
        );
        assert_eq!(
            EffectsEndpoint::Tcp("127.0.0.1:4100".parse().unwrap()).to_string(),
            "tcp:127.0.0.1:4100"
        );
    }

    #[test]
    fn timeout_formatting_is_human_readable() {
        assert_eq!(format_timeout(Duration::from_secs(330)), "330s");
        assert_eq!(format_timeout(Duration::from_millis(80)), "80ms");
        assert_eq!(format_timeout(Duration::from_millis(1500)), "1500ms");
        assert_eq!(format_timeout(Duration::from_micros(1500)), "1.5ms");
    }

    #[test]
    fn would_block_while_waiting_maps_to_ambiguous_timeout() {
        let c = client(Some("alpha"), Duration::from_secs(330));
        let mapped = c.map_transport_error(
            "park_workspace_effect",
            RpcPhase::Waiting,
            io(ErrorKind::WouldBlock),
        );
        let KataError::Timeout(msg) = mapped else {
            panic!("expected Timeout, got {mapped:?}");
        };
        for needle in [
            "kata-effects rpc park_workspace_effect repo=alpha",
            "(unix:/run/kata/effects.sock)",
            "waiting for response",
            "330s",
            "may still be running or have completed",
            "(socket said no)",
        ] {
            assert!(msg.contains(needle), "{needle:?} missing from {msg:?}");
        }
    }

    #[test]
    fn timed_out_sending_request_is_not_ambiguous() {
        let c = client(None, Duration::from_millis(80));
        let mapped = c.map_transport_error("ping", RpcPhase::Sending, io(ErrorKind::TimedOut));
        let KataError::Timeout(msg) = mapped else {
            panic!("expected Timeout, got {mapped:?}");
        };
        assert!(msg.contains("kata-effects rpc ping ("), "{msg}");
        assert!(msg.contains("sending request"), "{msg}");
        assert!(msg.contains("80ms"), "{msg}");
        assert!(!msg.contains("repo="), "{msg}");
        assert!(!msg.contains("may still be running"), "{msg}");
    }

    #[test]
    fn timed_out_sending_callback_reply_is_ambiguous() {
        let c = client(None, Duration::from_secs(5));
        let mapped = c.map_transport_error(
            "apply_work_delta",
            RpcPhase::CallbackReply,
            io(ErrorKind::TimedOut),
        );
        let KataError::Timeout(msg) = mapped else {
            panic!("expected Timeout, got {mapped:?}");
        };
        assert!(msg.contains("sending callback reply"), "{msg}");
        assert!(msg.contains("5s"), "{msg}");
        assert!(
            msg.contains("may still be running or have completed"),
            "{msg}"
        );
    }

    #[test]
    fn other_io_failures_map_to_network() {
        let c = client(Some("beta"), Duration::from_secs(330));
        for kind in [
            ErrorKind::UnexpectedEof,
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionReset,
        ] {
            let mapped = c.map_transport_error("promote_workspace", RpcPhase::Waiting, io(kind));
            let KataError::Network(msg) = mapped else {
                panic!("expected Network for {kind:?}, got {mapped:?}");
            };
            assert_eq!(
                msg,
                "kata-effects rpc promote_workspace repo=beta (unix:/run/kata/effects.sock) \
                 waiting for response failed: socket said no"
            );
        }
    }

    #[test]
    fn non_io_errors_pass_through_unchanged() {
        let c = client(None, Duration::from_secs(330));
        let protocol = c.map_transport_error(
            "ping",
            RpcPhase::Waiting,
            KataError::Protocol("decode effects rpc frame: bad".to_owned()),
        );
        assert!(
            matches!(&protocol, KataError::Protocol(m) if m == "decode effects rpc frame: bad"),
            "{protocol:?}"
        );
        let serialization = c.map_transport_error(
            "ping",
            RpcPhase::Sending,
            KataError::Serialization("encode".to_owned()),
        );
        assert!(
            matches!(&serialization, KataError::Serialization(m) if m == "encode"),
            "{serialization:?}"
        );
    }

    #[test]
    fn zero_io_timeout_is_refused_before_dialing() {
        let Err(err) = client(None, Duration::ZERO).connect() else {
            panic!("a zero io_timeout must be refused");
        };
        assert!(matches!(err, KataError::Config(_)), "{err:?}");
    }

    /// Exhaustive variant index over [`EffectsRpcRequest`]: adding a new
    /// variant without adding it here (and to `method_name_matches_serde_tag`)
    /// fails to compile.
    const fn request_variant_index(request: &EffectsRpcRequest) -> usize {
        match request {
            EffectsRpcRequest::Ping => 0,
            EffectsRpcRequest::ListRepos => 1,
            EffectsRpcRequest::Backend => 2,
            EffectsRpcRequest::PromotionSnapshotsDirty => 3,
            EffectsRpcRequest::ResolveTarget { .. } => 4,
            EffectsRpcRequest::ReleaseTargetPins { .. } => 5,
            EffectsRpcRequest::SweepTargetPins => 6,
            EffectsRpcRequest::CreateWorkspace { .. } => 7,
            EffectsRpcRequest::RefuseUnsupportedRepositoryFeatures { .. } => 8,
            EffectsRpcRequest::CommittedBaseTree { .. } => 9,
            EffectsRpcRequest::CommittedBaseGitHistory { .. } => 10,
            EffectsRpcRequest::LookupWorkspace { .. } => 11,
            EffectsRpcRequest::WorkspaceStatus { .. } => 12,
            EffectsRpcRequest::RemoveWorkspace { .. } => 13,
            EffectsRpcRequest::ReapTerminalWorkspaces { .. } => 14,
            EffectsRpcRequest::PromoteWorkspace { .. } => 15,
            EffectsRpcRequest::ParkWorkspace { .. } => 16,
            EffectsRpcRequest::ParkedRefName { .. } => 17,
            EffectsRpcRequest::LookupParkedWorkspace { .. } => 18,
            EffectsRpcRequest::LookupPromotedWorkspace { .. } => 19,
            EffectsRpcRequest::ApplyWorkDelta { .. } => 20,
            EffectsRpcRequest::ClassifyWorkApply { .. } => 21,
            EffectsRpcRequest::RepairStaleCheckout { .. } => 22,
            EffectsRpcRequest::CommitWorkspaceEffect { .. } => 23,
            EffectsRpcRequest::ParkWorkspaceEffect { .. } => 24,
            EffectsRpcRequest::PromoteWorkspaceEffect { .. } => 25,
            EffectsRpcRequest::WorkspaceEffectDeliveredCommit { .. } => 26,
            EffectsRpcRequest::RequireCleanRecordedCandidate { .. } => 27,
            EffectsRpcRequest::ClassifyWorkspaceEffect { .. } => 28,
            EffectsRpcRequest::EnsureWorkspaceRef { .. } => 29,
            EffectsRpcRequest::TeardownWorkspaceEffect { .. } => 30,
            EffectsRpcRequest::WriteWorkspaceEffectForgeRef { .. } => 31,
            EffectsRpcRequest::PushWorkspaceEffectRefExpecting { .. } => 32,
            EffectsRpcRequest::ParkWorkspaceRecorded { .. } => 33,
            EffectsRpcRequest::RecordedWorkspaceStatus { .. } => 34,
            EffectsRpcRequest::RecordedCommitDiff { .. } => 35,
            EffectsRpcRequest::RecordedCommitTextDiff { .. } => 36,
            EffectsRpcRequest::WorkspaceEffectCandidateCommit { .. } => 37,
            EffectsRpcRequest::CommitTreeId { .. } => 38,
            EffectsRpcRequest::WorkspaceEffectCandidateTree { .. } => 39,
            EffectsRpcRequest::ForgeExportRemote { .. } => 40,
            EffectsRpcRequest::ForgeExportRepository { .. } => 41,
            EffectsRpcRequest::ForgeRemoteHead { .. } => 42,
            EffectsRpcRequest::QueryRevset { .. } => 43,
            EffectsRpcRequest::ForgeCreatePullRequest { .. } => 44,
            EffectsRpcRequest::ForgeConfirmRepository { .. } => 45,
            EffectsRpcRequest::ForgeFindOpenPr { .. } => 46,
            EffectsRpcRequest::ForgeFindMarkedPullRequest { .. } => 47,
            EffectsRpcRequest::ForgeResolvePullRequest { .. } => 48,
            EffectsRpcRequest::ForgeRepositoryUrl { .. } => 49,
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn method_name_matches_serde_tag() {
        const VARIANT_COUNT: usize = 50;
        let key = || ExecutionWorkspaceKey::execution(Ulid::nil());
        let handle = || ExecutionWorkspaceHandle {
            key: key(),
            path: PathBuf::from("/w"),
            backend: ExecutionWorkspaceBackend::Jj,
        };
        let target = || ExecutionTarget {
            spec: TargetSpec::Trunk,
            head: kata_types::target::TargetHead::Unborn,
            branch: None,
            compare: None,
            pull_request: None,
        };
        let delta = || {
            TreeDelta::new(
                kata_types::execution_contract::ArtifactRef::new(
                    ObjectId::new([0u8; 32]),
                    0,
                    kata_types::execution_contract::ArtifactPrivacy::Public,
                ),
                vec![],
            )
            .expect("empty tree delta")
        };
        let s = String::new;
        let requests = vec![
            EffectsRpcRequest::Ping,
            EffectsRpcRequest::ListRepos,
            EffectsRpcRequest::Backend,
            EffectsRpcRequest::PromotionSnapshotsDirty,
            EffectsRpcRequest::ResolveTarget {
                execution_id: Ulid::nil(),
                spec: TargetSpec::Trunk,
                use_server_forge: false,
            },
            EffectsRpcRequest::ReleaseTargetPins {
                execution_id: Ulid::nil(),
            },
            EffectsRpcRequest::SweepTargetPins,
            EffectsRpcRequest::CreateWorkspace {
                key: key(),
                target: target(),
            },
            EffectsRpcRequest::RefuseUnsupportedRepositoryFeatures { handle: handle() },
            EffectsRpcRequest::CommittedBaseTree {
                handle: handle(),
                bounds: WorkTreeInputBounds::default(),
            },
            EffectsRpcRequest::CommittedBaseGitHistory {
                handle: handle(),
                target: target(),
                history_depth: None,
                history_bytes_ceiling: 0,
            },
            EffectsRpcRequest::LookupWorkspace { key: key() },
            EffectsRpcRequest::WorkspaceStatus { key: key() },
            EffectsRpcRequest::RemoveWorkspace { key: key() },
            EffectsRpcRequest::ReapTerminalWorkspaces {
                policy: TerminalWorkspaceReapPolicy {
                    terminal_ttl: Duration::ZERO,
                    unknown_ttl: Duration::ZERO,
                    terminal_grace: Duration::ZERO,
                },
            },
            EffectsRpcRequest::PromoteWorkspace {
                key: key(),
                pin: CandidateTreePin::Unpinned,
                landing_branch: None,
            },
            EffectsRpcRequest::ParkWorkspace {
                key: key(),
                label: None,
            },
            EffectsRpcRequest::ParkedRefName {
                key: key(),
                label: None,
            },
            EffectsRpcRequest::LookupParkedWorkspace {
                key: key(),
                ref_name: s(),
            },
            EffectsRpcRequest::LookupPromotedWorkspace {
                key: key(),
                base_ref: s(),
                candidate_commit_sha: s(),
            },
            EffectsRpcRequest::ApplyWorkDelta {
                handle: handle(),
                expected_wc_commit: s(),
                delta: delta(),
                effect_tag: s(),
            },
            EffectsRpcRequest::ClassifyWorkApply {
                handle: handle(),
                recorded_head_commit: s(),
                effect_tag: s(),
                delta: delta(),
                since_ms: 0,
            },
            EffectsRpcRequest::RepairStaleCheckout { handle: handle() },
            EffectsRpcRequest::CommitWorkspaceEffect {
                key: key(),
                expected_wc_commit: s(),
                effect_tag: s(),
            },
            EffectsRpcRequest::ParkWorkspaceEffect {
                key: key(),
                expected_wc_commit: s(),
                delivered_commit: s(),
                effect_tag: s(),
            },
            EffectsRpcRequest::PromoteWorkspaceEffect {
                key: key(),
                pin: CandidateTreePin::Unpinned,
                expected_wc_commit: s(),
                delivered_commit: s(),
                effect_tag: s(),
                landing_branch: None,
            },
            EffectsRpcRequest::WorkspaceEffectDeliveredCommit {
                op: WorkspaceEffectOp::Park,
                candidate_commit: s(),
                committed_commit: s(),
            },
            EffectsRpcRequest::RequireCleanRecordedCandidate {
                key: key(),
                expected_wc_commit: s(),
            },
            EffectsRpcRequest::ClassifyWorkspaceEffect {
                key: key(),
                handle: None,
                op: WorkspaceEffectOp::Promote,
                recorded_candidate: s(),
                delivered_commit: s(),
                landing_branch: None,
            },
            EffectsRpcRequest::EnsureWorkspaceRef {
                key: key(),
                ref_name: s(),
                commit_sha: s(),
                effect_tag: s(),
            },
            EffectsRpcRequest::TeardownWorkspaceEffect {
                key: key(),
                effect_tag: s(),
            },
            EffectsRpcRequest::WriteWorkspaceEffectForgeRef {
                key: key(),
                branch: s(),
                expected_wc_commit: s(),
                delivered_commit: s(),
                effect_tag: s(),
            },
            EffectsRpcRequest::PushWorkspaceEffectRefExpecting {
                remote: s(),
                branch: s(),
                commit: s(),
                expected_remote: None,
            },
            EffectsRpcRequest::ParkWorkspaceRecorded {
                key: key(),
                label: None,
                expected_wc_commit: s(),
            },
            EffectsRpcRequest::RecordedWorkspaceStatus { key: key() },
            EffectsRpcRequest::RecordedCommitDiff {
                base_commit: s(),
                head_commit: s(),
            },
            EffectsRpcRequest::RecordedCommitTextDiff {
                base_commit: s(),
                head_commit: s(),
                max_bytes: 0,
                path: Some(s()),
            },
            EffectsRpcRequest::WorkspaceEffectCandidateCommit { key: key() },
            EffectsRpcRequest::CommitTreeId { commit_sha: s() },
            EffectsRpcRequest::WorkspaceEffectCandidateTree { key: key() },
            EffectsRpcRequest::ForgeExportRemote { branch: s() },
            EffectsRpcRequest::ForgeExportRepository { remote: s() },
            EffectsRpcRequest::ForgeRemoteHead {
                remote: s(),
                branch: s(),
                timeout_ms: 0,
            },
            EffectsRpcRequest::QueryRevset {
                worktree: PathBuf::from("/w"),
                revset: s(),
                limit: 0,
            },
            EffectsRpcRequest::ForgeCreatePullRequest {
                spec: PullRequestSpec {
                    repository: s(),
                    title: s(),
                    body: s(),
                    base: s(),
                    head: s(),
                },
            },
            EffectsRpcRequest::ForgeConfirmRepository { repository: s() },
            EffectsRpcRequest::ForgeFindOpenPr {
                repository: s(),
                head: s(),
                base: s(),
            },
            EffectsRpcRequest::ForgeFindMarkedPullRequest {
                repository: s(),
                head: s(),
                marker: s(),
            },
            EffectsRpcRequest::ForgeResolvePullRequest {
                number: 1,
                bound_ms: 0,
            },
            EffectsRpcRequest::ForgeRepositoryUrl { bound_ms: 0 },
        ];
        let mut seen = [false; VARIANT_COUNT];
        for request in &requests {
            let idx = request_variant_index(request);
            assert!(!seen[idx], "duplicate request variant index {idx}");
            seen[idx] = true;
            let wire = serde_json::to_value(request).expect("encode request");
            assert_eq!(
                wire["method"].as_str(),
                Some(request.method_name()),
                "{request:?}"
            );
        }
        assert!(
            seen.iter().all(|visited| *visited),
            "every EffectsRpcRequest variant must be tested: {seen:?}"
        );
    }
}
