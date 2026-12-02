//! Synchronous Ed25519-authenticated client implementing both
//! [`ExecutionWorkspaceProvider`] and [`Forge`] over a Unix domain socket or TCP.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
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

/// Where [`RemoteEffectsClient`] dials `kata-effects`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectsEndpoint {
    /// Local Unix domain socket (production default on Linux, `0660` / socket-activated).
    Unix(PathBuf),
    /// TCP socket address (loopback or mTLS tunnel).
    Tcp(SocketAddr),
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
            io_timeout: Duration::from_secs(330),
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

    /// Override the per-RPC socket read/write timeout.
    #[must_use]
    pub const fn with_io_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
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
        match &self.endpoint {
            EffectsEndpoint::Unix(path) => {
                let stream = UnixStream::connect(path).map_err(|err| {
                    KataError::Network(format!(
                        "connect kata-effects unix socket {}: {err}",
                        path.display()
                    ))
                })?;
                stream.set_read_timeout(Some(self.io_timeout))?;
                stream.set_write_timeout(Some(self.io_timeout))?;
                Ok(SyncStream::Unix(stream))
            }
            EffectsEndpoint::Tcp(addr) => {
                let stream =
                    TcpStream::connect_timeout(addr, Duration::from_secs(10)).map_err(|err| {
                        KataError::Network(format!("connect kata-effects tcp {addr}: {err}"))
                    })?;
                stream.set_read_timeout(Some(self.io_timeout))?;
                stream.set_write_timeout(Some(self.io_timeout))?;
                Ok(SyncStream::Tcp(stream))
            }
        }
    }

    fn call_raw<F>(
        &self,
        request: &EffectsRpcRequest,
        mut on_callback: F,
    ) -> Result<EffectsRpcResponse, WireRpcError>
    where
        F: FnMut(CallbackRequest) -> CallbackResponse,
    {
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
            .map_err(|e| WireRpcError::Kata(WireKataError::from(&e)))?;

        loop {
            let frame: ServerFrame = read_frame_sync(&mut stream)
                .map_err(|e| WireRpcError::Kata(WireKataError::from(&e)))?;
            match frame {
                ServerFrame::Callback(cb_req) => {
                    let reply = on_callback(cb_req);
                    write_frame_sync(&mut stream, &ClientFrame::CallbackReply(reply))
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

fn unexpected_response(op: &str, response: &EffectsRpcResponse) -> KataError {
    KataError::Protocol(format!(
        "unexpected effects rpc response for {op}: {response:?}"
    ))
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
        let resp = self.call_kata(
            &EffectsRpcRequest::CommittedBaseTree {
                handle: handle.clone(),
                bounds,
            },
            |cb| match cb {
                CallbackRequest::PutMember { bytes_b64 } => match BASE64.decode(bytes_b64) {
                    Ok(bytes) => match put_member(&bytes) {
                        Ok(object_id) => CallbackResponse::PutMemberOk { object_id },
                        Err(err) => CallbackResponse::Err {
                            error: WireKataError::from(&err),
                        },
                    },
                    Err(err) => CallbackResponse::Err {
                        error: WireKataError {
                            kind: "protocol".to_owned(),
                            message: format!("decode PutMember b64: {err}"),
                        },
                    },
                },
                other => CallbackResponse::Err {
                    error: WireKataError {
                        kind: "protocol".to_owned(),
                        message: format!(
                            "unexpected callback during committed_base_tree: {other:?}"
                        ),
                    },
                },
            },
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
        let resp = self.call_kata(
            &EffectsRpcRequest::CommittedBaseGitHistory {
                handle: handle.clone(),
                target: target.clone(),
                history_depth,
                history_bytes_ceiling,
            },
            |cb| match cb {
                CallbackRequest::PutMember { bytes_b64 } => match BASE64.decode(bytes_b64) {
                    Ok(bytes) => match put_member(&bytes) {
                        Ok(object_id) => CallbackResponse::PutMemberOk { object_id },
                        Err(err) => CallbackResponse::Err {
                            error: WireKataError::from(&err),
                        },
                    },
                    Err(err) => CallbackResponse::Err {
                        error: WireKataError {
                            kind: "protocol".to_owned(),
                            message: format!("decode PutMember b64: {err}"),
                        },
                    },
                },
                other => CallbackResponse::Err {
                    error: WireKataError {
                        kind: "protocol".to_owned(),
                        message: format!(
                            "unexpected callback during committed_base_git_history: {other:?}"
                        ),
                    },
                },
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
    ) -> KataResult<RecordedTextDiff> {
        match self.call_simple(&EffectsRpcRequest::RecordedCommitTextDiff {
            base_commit: base_commit.to_owned(),
            head_commit: head_commit.to_owned(),
            max_bytes,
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
