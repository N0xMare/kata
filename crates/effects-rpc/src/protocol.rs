//! Length-prefixed JSON wire protocol, Ed25519 request authentication, and
//! lossless error codecs for `kata-effects-rpc`.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kata_crypto::{Signature, SigningKey, VerifyingKey};
use kata_effects_contract::{
    AppliedCandidate, CommittedEffect, ExecutionLiveness, ExecutionWorkspaceBackend,
    ExecutionWorkspaceHandle, ExecutionWorkspaceKey, ExecutionWorkspaceStatus, ForgePullRequest,
    MarkedPullRequest, ParkedWorkspace, PromotedWorkspace, PullRequestReceipt, PullRequestSpec,
    RecordedPathChange, RecordedTextDiff, RecordedWorkspaceStatus, RevsetQueryResult,
    TargetPinClaim, TargetPinSweep, TerminalWorkspaceReapPolicy, WorkApplyState,
    WorkspaceEffectClass,
};
use kata_types::error::KataError;
use kata_types::execution::CandidateTreePin;
use kata_types::primitives::ObjectId;
use kata_types::target::{
    ExecutionTarget, TARGET_CHILDREN_UNSUPPORTED, TARGET_COMPARE_INVALID,
    TARGET_FIELDS_INCONSISTENT, TARGET_FORGE_UNAVAILABLE, TARGET_HEAD_INVALID,
    TARGET_KIND_UNSUPPORTED, TARGET_NOT_LANDABLE, TARGET_PR_FETCH_FAILED, TARGET_PR_HEAD_RACED,
    TARGET_PR_NO_MERGE_BASE, TARGET_PR_NOT_FOUND, TARGET_PR_REF_INVALID,
    TARGET_PR_REMOTE_UNRESOLVED, TARGET_PR_TEXT_OVER_BOUND, TARGET_PR_URL_INVALID,
    TARGET_PRESENCE_INVALID, TARGET_REQUIRES_GIT_BACKEND, TARGET_REQUIRES_ISOLATED_WORKSPACE,
    TARGET_SPEC_INVALID, TARGET_TRUNK_RACED, TARGET_TRUNK_RENAMED, TargetRefusal, TargetSpec,
};
use kata_types::tree_artifact::{CommittedBaseGitView, CommittedBaseTree, WorkTreeInputBounds};
use kata_types::tree_delta::TreeDelta;
use kata_types::workflow::WorkspaceEffectOp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ulid::Ulid;

/// Current wire protocol version (v2 binds target `repo` into the Ed25519 signing preimage).
pub const EFFECTS_RPC_PROTOCOL_VERSION: u32 = 2;

/// Default repository name used when single-repo mode is configured.
pub const DEFAULT_EFFECTS_REPO: &str = "default";

/// Hard frame cap (64 MiB — matches `TreeManifest::MAXIMUM_ENCODED_BYTES`).
pub const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Default allowed clock skew for Ed25519 signed requests (30 seconds).
pub const DEFAULT_MAX_AUTH_SKEW_MS: u64 = 30_000;

/// Current wall-clock timestamp in Unix milliseconds.
#[must_use]
pub fn unix_now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

/// Canonical Ed25519 signing preimage binding protocol version, timestamp,
/// optional target repository name, and SHA-256 digest of the raw request JSON payload.
#[must_use]
pub fn build_signing_preimage(
    protocol_version: u32,
    timestamp_unix_ms: u64,
    repo: Option<&str>,
    request_json: &[u8],
) -> Vec<u8> {
    let body_sha = hex::encode(Sha256::digest(request_json));
    let repo_label = repo.unwrap_or("");
    format!("kata-effects-rpc-v{protocol_version}\n{timestamp_unix_ms}\n{repo_label}\n{body_sha}")
        .into_bytes()
}

/// Top-level Ed25519-authenticated request frame sent by `kata-control`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedRequestEnvelope {
    pub protocol_version: u32,
    pub control_pubkey_hex: String,
    pub timestamp_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    pub signature_hex: String,
    pub request_json: String,
}

impl SignedRequestEnvelope {
    /// Sign `request` for the server's default repository.
    pub fn sign(
        request: &EffectsRpcRequest,
        signing_key: &SigningKey,
        timestamp_unix_ms: u64,
    ) -> Result<Self, KataError> {
        Self::sign_for_repo(request, None, signing_key, timestamp_unix_ms)
    }

    /// Sign `request` bound cryptographically to optional target repository `repo`.
    pub fn sign_for_repo(
        request: &EffectsRpcRequest,
        repo: Option<&str>,
        signing_key: &SigningKey,
        timestamp_unix_ms: u64,
    ) -> Result<Self, KataError> {
        let request_json = serde_json::to_string(request).map_err(|err| {
            KataError::Serialization(format!("encode effects rpc request: {err}"))
        })?;
        let preimage = build_signing_preimage(
            EFFECTS_RPC_PROTOCOL_VERSION,
            timestamp_unix_ms,
            repo,
            request_json.as_bytes(),
        );
        let signature = signing_key.sign(&preimage);
        Ok(Self {
            protocol_version: EFFECTS_RPC_PROTOCOL_VERSION,
            control_pubkey_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            timestamp_unix_ms,
            repo: repo.map(str::to_owned),
            signature_hex: hex::encode(signature.to_bytes()),
            request_json,
        })
    }

    /// Verify protocol version, clock skew, Ed25519 signature, and decode the
    /// inner [`EffectsRpcRequest`] alongside the signed target repository name.
    pub fn verify_and_decode(
        &self,
        now_ms: u64,
        max_auth_skew_ms: u64,
    ) -> Result<(String, Option<String>, EffectsRpcRequest), KataError> {
        if self.protocol_version != EFFECTS_RPC_PROTOCOL_VERSION {
            return Err(KataError::Protocol(format!(
                "unsupported effects rpc protocol version {}; expected {}",
                self.protocol_version, EFFECTS_RPC_PROTOCOL_VERSION
            )));
        }
        let skew = now_ms.abs_diff(self.timestamp_unix_ms);
        if skew > max_auth_skew_ms {
            return Err(KataError::Authentication(format!(
                "effects rpc request timestamp skew {skew}ms exceeds max {max_auth_skew_ms}ms"
            )));
        }
        let pub_bytes: [u8; 32] = hex::decode(&self.control_pubkey_hex)
            .map_err(|err| KataError::Authentication(format!("invalid control pubkey hex: {err}")))?
            .try_into()
            .map_err(|_| KataError::Authentication("control pubkey must be 32 bytes".to_owned()))?;
        let sig_bytes: [u8; 64] = hex::decode(&self.signature_hex)
            .map_err(|err| KataError::Authentication(format!("invalid signature hex: {err}")))?
            .try_into()
            .map_err(|_| KataError::Authentication("signature must be 64 bytes".to_owned()))?;
        let verifying_key = VerifyingKey::from_bytes(pub_bytes)
            .map_err(|err| KataError::Authentication(format!("invalid ed25519 pubkey: {err}")))?;
        let signature = Signature::from_bytes(sig_bytes);
        let preimage = build_signing_preimage(
            self.protocol_version,
            self.timestamp_unix_ms,
            self.repo.as_deref(),
            self.request_json.as_bytes(),
        );
        verifying_key.verify(&preimage, &signature).map_err(|err| {
            KataError::Authentication(format!("ed25519 verification failed: {err}"))
        })?;
        let request: EffectsRpcRequest = serde_json::from_str(&self.request_json)
            .map_err(|err| KataError::Protocol(format!("decode effects rpc request: {err}")))?;
        Ok((
            self.control_pubkey_hex.to_ascii_lowercase(),
            self.repo.clone(),
            request,
        ))
    }
}

/// Canonical Ed25519 signing preimage for [`SignedResponseEnvelope`] returned
/// by `kata-effects` over an outbound WSS reverse tunnel (ADR 0009).
#[must_use]
pub fn build_response_signing_preimage(
    protocol_version: u32,
    timestamp_unix_ms: u64,
    response_json: &[u8],
) -> Vec<u8> {
    let body_sha = hex::encode(Sha256::digest(response_json));
    format!("kata-effects-rpc-resp-v{protocol_version}\n{timestamp_unix_ms}\n{body_sha}")
        .into_bytes()
}

/// Top-level Ed25519-authenticated response frame returned by `kata-effects`
/// over an outbound WSS reverse tunnel (ADR 0009).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedResponseEnvelope {
    pub protocol_version: u32,
    pub effects_pubkey_hex: String,
    pub timestamp_unix_ms: u64,
    pub signature_hex: String,
    pub response_json: String,
}

impl SignedResponseEnvelope {
    /// Sign `frame` (`ServerFrame::FinalOk` or `ServerFrame::FinalErr`) using
    /// `kata-effects`'s Ed25519 signing key.
    pub fn sign(
        frame: &ServerFrame,
        signing_key: &SigningKey,
        timestamp_unix_ms: u64,
    ) -> Result<Self, KataError> {
        let response_json = serde_json::to_string(frame).map_err(|err| {
            KataError::Serialization(format!("encode effects rpc response: {err}"))
        })?;
        let preimage = build_response_signing_preimage(
            EFFECTS_RPC_PROTOCOL_VERSION,
            timestamp_unix_ms,
            response_json.as_bytes(),
        );
        let signature = signing_key.sign(&preimage);
        Ok(Self {
            protocol_version: EFFECTS_RPC_PROTOCOL_VERSION,
            effects_pubkey_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            timestamp_unix_ms,
            signature_hex: hex::encode(signature.to_bytes()),
            response_json,
        })
    }

    /// Verify protocol version, clock skew, Ed25519 signature, and decode the
    /// inner [`ServerFrame`]. Returns `(effects_pubkey_hex_lower, frame)`.
    pub fn verify_and_decode(
        &self,
        now_ms: u64,
        max_auth_skew_ms: u64,
    ) -> Result<(String, ServerFrame), KataError> {
        if self.protocol_version != EFFECTS_RPC_PROTOCOL_VERSION {
            return Err(KataError::Protocol(format!(
                "unsupported effects rpc response protocol version {}; expected {}",
                self.protocol_version, EFFECTS_RPC_PROTOCOL_VERSION
            )));
        }
        let skew = now_ms.abs_diff(self.timestamp_unix_ms);
        if skew > max_auth_skew_ms {
            return Err(KataError::Authentication(format!(
                "effects rpc response timestamp skew {skew}ms exceeds max {max_auth_skew_ms}ms"
            )));
        }
        let pub_bytes: [u8; 32] = hex::decode(&self.effects_pubkey_hex)
            .map_err(|err| KataError::Authentication(format!("invalid effects pubkey hex: {err}")))?
            .try_into()
            .map_err(|_| KataError::Authentication("effects pubkey must be 32 bytes".to_owned()))?;
        let sig_bytes: [u8; 64] = hex::decode(&self.signature_hex)
            .map_err(|err| KataError::Authentication(format!("invalid signature hex: {err}")))?
            .try_into()
            .map_err(|_| KataError::Authentication("signature must be 64 bytes".to_owned()))?;
        let verifying_key = VerifyingKey::from_bytes(pub_bytes)
            .map_err(|err| KataError::Authentication(format!("invalid ed25519 pubkey: {err}")))?;
        let signature = Signature::from_bytes(sig_bytes);
        let preimage = build_response_signing_preimage(
            self.protocol_version,
            self.timestamp_unix_ms,
            self.response_json.as_bytes(),
        );
        verifying_key.verify(&preimage, &signature).map_err(|err| {
            KataError::Authentication(format!(
                "effects response ed25519 verification failed: {err}"
            ))
        })?;
        let frame: ServerFrame = serde_json::from_str(&self.response_json)
            .map_err(|err| KataError::Protocol(format!("decode effects rpc response: {err}")))?;
        Ok((self.effects_pubkey_hex.to_ascii_lowercase(), frame))
    }
}

/// Lossless wire representation of [`KataError`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WireKataError {
    pub kind: String,
    pub message: String,
}

impl From<&KataError> for WireKataError {
    fn from(error: &KataError) -> Self {
        let (kind, message) = match error {
            KataError::Config(msg) => ("config", msg.clone()),
            KataError::Serialization(msg) => ("serialization", msg.clone()),
            KataError::Io(err) => ("io", err.to_string()),
            KataError::Crypto(msg) => ("crypto", msg.clone()),
            KataError::Storage(msg) => ("storage", msg.clone()),
            KataError::SchemaMigrationRequired(msg) => ("schema_migration_required", msg.clone()),
            KataError::Network(msg) => ("network", msg.clone()),
            KataError::Protocol(msg) => ("protocol", msg.clone()),
            KataError::Validation(msg) => ("validation", msg.clone()),
            KataError::Timeout(msg) => ("timeout", msg.clone()),
            KataError::OutcomeUnknown(msg) => ("outcome_unknown", msg.clone()),
            KataError::AdmissionClosed(msg) => ("admission_closed", msg.clone()),
            KataError::Authentication(msg) => ("authentication", msg.clone()),
            KataError::Internal(msg) => ("internal", msg.clone()),
        };
        Self {
            kind: kind.to_owned(),
            message,
        }
    }
}

impl From<WireKataError> for KataError {
    fn from(wire: WireKataError) -> Self {
        match wire.kind.as_str() {
            "config" => Self::Config(wire.message),
            "serialization" => Self::Serialization(wire.message),
            "io" => Self::Io(std::io::Error::other(wire.message)),
            "crypto" => Self::Crypto(wire.message),
            "storage" => Self::Storage(wire.message),
            "schema_migration_required" => Self::SchemaMigrationRequired(wire.message),
            "network" => Self::Network(wire.message),
            "protocol" => Self::Protocol(wire.message),
            "validation" => Self::Validation(wire.message),
            "timeout" => Self::Timeout(wire.message),
            "outcome_unknown" => Self::OutcomeUnknown(wire.message),
            "admission_closed" => Self::AdmissionClosed(wire.message),
            "authentication" => Self::Authentication(wire.message),
            _ => Self::Internal(wire.message),
        }
    }
}

/// Lossless wire representation of [`TargetRefusal`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WireTargetRefusal {
    pub code: String,
    pub message: String,
}

impl From<&TargetRefusal> for WireTargetRefusal {
    fn from(refusal: &TargetRefusal) -> Self {
        Self {
            code: refusal.code().to_owned(),
            message: refusal.to_string(),
        }
    }
}

impl From<WireTargetRefusal> for TargetRefusal {
    fn from(wire: WireTargetRefusal) -> Self {
        let static_code = match wire.code.as_str() {
            TARGET_SPEC_INVALID => TARGET_SPEC_INVALID,
            TARGET_KIND_UNSUPPORTED => TARGET_KIND_UNSUPPORTED,
            TARGET_REQUIRES_ISOLATED_WORKSPACE => TARGET_REQUIRES_ISOLATED_WORKSPACE,
            TARGET_CHILDREN_UNSUPPORTED => TARGET_CHILDREN_UNSUPPORTED,
            TARGET_NOT_LANDABLE => TARGET_NOT_LANDABLE,
            TARGET_TRUNK_RENAMED => TARGET_TRUNK_RENAMED,
            TARGET_TRUNK_RACED => TARGET_TRUNK_RACED,
            TARGET_HEAD_INVALID => TARGET_HEAD_INVALID,
            TARGET_COMPARE_INVALID => TARGET_COMPARE_INVALID,
            TARGET_FIELDS_INCONSISTENT => TARGET_FIELDS_INCONSISTENT,
            TARGET_PR_TEXT_OVER_BOUND => TARGET_PR_TEXT_OVER_BOUND,
            TARGET_PR_NOT_FOUND => TARGET_PR_NOT_FOUND,
            TARGET_PR_REF_INVALID => TARGET_PR_REF_INVALID,
            TARGET_PR_REMOTE_UNRESOLVED => TARGET_PR_REMOTE_UNRESOLVED,
            TARGET_PR_FETCH_FAILED => TARGET_PR_FETCH_FAILED,
            TARGET_PR_HEAD_RACED => TARGET_PR_HEAD_RACED,
            TARGET_PR_NO_MERGE_BASE => TARGET_PR_NO_MERGE_BASE,
            TARGET_REQUIRES_GIT_BACKEND => TARGET_REQUIRES_GIT_BACKEND,
            TARGET_PR_URL_INVALID => TARGET_PR_URL_INVALID,
            TARGET_PRESENCE_INVALID => TARGET_PRESENCE_INVALID,
            _ => TARGET_FORGE_UNAVAILABLE,
        };
        let stripped = wire
            .message
            .strip_prefix(&format!("{static_code}: "))
            .unwrap_or(&wire.message);
        TargetRefusal::new(static_code, stripped)
    }
}

/// RPC error payload returned in [`ServerFrame::Final`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "error_type", rename_all = "snake_case")]
pub enum WireRpcError {
    Kata(WireKataError),
    TargetRefusal(WireTargetRefusal),
}

/// Every operation served by `kata-effects`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum EffectsRpcRequest {
    Ping,
    ListRepos,
    Backend,
    PromotionSnapshotsDirty,
    ResolveTarget {
        execution_id: Ulid,
        spec: TargetSpec,
        use_server_forge: bool,
    },
    ReleaseTargetPins {
        execution_id: Ulid,
    },
    SweepTargetPins,
    CreateWorkspace {
        key: ExecutionWorkspaceKey,
        target: ExecutionTarget,
    },
    RefuseUnsupportedRepositoryFeatures {
        handle: ExecutionWorkspaceHandle,
    },
    CommittedBaseTree {
        handle: ExecutionWorkspaceHandle,
        bounds: WorkTreeInputBounds,
    },
    CommittedBaseGitHistory {
        handle: ExecutionWorkspaceHandle,
        target: ExecutionTarget,
        history_depth: Option<u32>,
        history_bytes_ceiling: u64,
    },
    LookupWorkspace {
        key: ExecutionWorkspaceKey,
    },
    WorkspaceStatus {
        key: ExecutionWorkspaceKey,
    },
    RemoveWorkspace {
        key: ExecutionWorkspaceKey,
    },
    ReapTerminalWorkspaces {
        policy: TerminalWorkspaceReapPolicy,
    },
    PromoteWorkspace {
        key: ExecutionWorkspaceKey,
        pin: CandidateTreePin,
        landing_branch: Option<String>,
    },
    ParkWorkspace {
        key: ExecutionWorkspaceKey,
        label: Option<String>,
    },
    ParkedRefName {
        key: ExecutionWorkspaceKey,
        label: Option<String>,
    },
    LookupParkedWorkspace {
        key: ExecutionWorkspaceKey,
        ref_name: String,
    },
    LookupPromotedWorkspace {
        key: ExecutionWorkspaceKey,
        base_ref: String,
        candidate_commit_sha: String,
    },
    ApplyWorkDelta {
        handle: ExecutionWorkspaceHandle,
        expected_wc_commit: String,
        delta: TreeDelta,
        effect_tag: String,
    },
    ClassifyWorkApply {
        handle: ExecutionWorkspaceHandle,
        recorded_head_commit: String,
        effect_tag: String,
        delta: TreeDelta,
        since_ms: i64,
    },
    RepairStaleCheckout {
        handle: ExecutionWorkspaceHandle,
    },
    CommitWorkspaceEffect {
        key: ExecutionWorkspaceKey,
        expected_wc_commit: String,
        effect_tag: String,
    },
    ParkWorkspaceEffect {
        key: ExecutionWorkspaceKey,
        expected_wc_commit: String,
        delivered_commit: String,
        effect_tag: String,
    },
    PromoteWorkspaceEffect {
        key: ExecutionWorkspaceKey,
        pin: CandidateTreePin,
        expected_wc_commit: String,
        delivered_commit: String,
        effect_tag: String,
        landing_branch: Option<String>,
    },
    WorkspaceEffectDeliveredCommit {
        op: WorkspaceEffectOp,
        candidate_commit: String,
        committed_commit: String,
    },
    RequireCleanRecordedCandidate {
        key: ExecutionWorkspaceKey,
        expected_wc_commit: String,
    },
    ClassifyWorkspaceEffect {
        key: ExecutionWorkspaceKey,
        handle: Option<ExecutionWorkspaceHandle>,
        op: WorkspaceEffectOp,
        recorded_candidate: String,
        delivered_commit: String,
        landing_branch: Option<String>,
    },
    EnsureWorkspaceRef {
        key: ExecutionWorkspaceKey,
        ref_name: String,
        commit_sha: String,
        effect_tag: String,
    },
    TeardownWorkspaceEffect {
        key: ExecutionWorkspaceKey,
        effect_tag: String,
    },
    WriteWorkspaceEffectForgeRef {
        key: ExecutionWorkspaceKey,
        branch: String,
        expected_wc_commit: String,
        delivered_commit: String,
        effect_tag: String,
    },
    PushWorkspaceEffectRefExpecting {
        remote: String,
        branch: String,
        commit: String,
        expected_remote: Option<String>,
    },
    ParkWorkspaceRecorded {
        key: ExecutionWorkspaceKey,
        label: Option<String>,
        expected_wc_commit: String,
    },
    RecordedWorkspaceStatus {
        key: ExecutionWorkspaceKey,
    },
    RecordedCommitDiff {
        base_commit: String,
        head_commit: String,
    },
    RecordedCommitTextDiff {
        base_commit: String,
        head_commit: String,
        max_bytes: usize,
        /// Exact file or directory prefix the diff is limited to; `None` for
        /// the whole diff.
        path: Option<String>,
    },
    WorkspaceEffectCandidateCommit {
        key: ExecutionWorkspaceKey,
    },
    CommitTreeId {
        commit_sha: String,
    },
    WorkspaceEffectCandidateTree {
        key: ExecutionWorkspaceKey,
    },
    ForgeExportRemote {
        branch: String,
    },
    ForgeExportRepository {
        remote: String,
    },
    ForgeRemoteHead {
        remote: String,
        branch: String,
        timeout_ms: u64,
    },
    QueryRevset {
        worktree: PathBuf,
        revset: String,
        limit: usize,
    },
    // ─── Forge trait ─────────────────────────────────────────────────────
    ForgeCreatePullRequest {
        spec: PullRequestSpec,
    },
    ForgeConfirmRepository {
        repository: String,
    },
    ForgeFindOpenPr {
        repository: String,
        head: String,
        base: String,
    },
    ForgeFindMarkedPullRequest {
        repository: String,
        head: String,
        marker: String,
    },
    ForgeResolvePullRequest {
        number: u64,
        bound_ms: u64,
    },
    ForgeRepositoryUrl {
        bound_ms: u64,
    },
}

impl EffectsRpcRequest {
    /// The wire method name: exactly this variant's serde `method` tag.
    #[must_use]
    pub const fn method_name(&self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::ListRepos => "list_repos",
            Self::Backend => "backend",
            Self::PromotionSnapshotsDirty => "promotion_snapshots_dirty",
            Self::ResolveTarget { .. } => "resolve_target",
            Self::ReleaseTargetPins { .. } => "release_target_pins",
            Self::SweepTargetPins => "sweep_target_pins",
            Self::CreateWorkspace { .. } => "create_workspace",
            Self::RefuseUnsupportedRepositoryFeatures { .. } => {
                "refuse_unsupported_repository_features"
            }
            Self::CommittedBaseTree { .. } => "committed_base_tree",
            Self::CommittedBaseGitHistory { .. } => "committed_base_git_history",
            Self::LookupWorkspace { .. } => "lookup_workspace",
            Self::WorkspaceStatus { .. } => "workspace_status",
            Self::RemoveWorkspace { .. } => "remove_workspace",
            Self::ReapTerminalWorkspaces { .. } => "reap_terminal_workspaces",
            Self::PromoteWorkspace { .. } => "promote_workspace",
            Self::ParkWorkspace { .. } => "park_workspace",
            Self::ParkedRefName { .. } => "parked_ref_name",
            Self::LookupParkedWorkspace { .. } => "lookup_parked_workspace",
            Self::LookupPromotedWorkspace { .. } => "lookup_promoted_workspace",
            Self::ApplyWorkDelta { .. } => "apply_work_delta",
            Self::ClassifyWorkApply { .. } => "classify_work_apply",
            Self::RepairStaleCheckout { .. } => "repair_stale_checkout",
            Self::CommitWorkspaceEffect { .. } => "commit_workspace_effect",
            Self::ParkWorkspaceEffect { .. } => "park_workspace_effect",
            Self::PromoteWorkspaceEffect { .. } => "promote_workspace_effect",
            Self::WorkspaceEffectDeliveredCommit { .. } => "workspace_effect_delivered_commit",
            Self::RequireCleanRecordedCandidate { .. } => "require_clean_recorded_candidate",
            Self::ClassifyWorkspaceEffect { .. } => "classify_workspace_effect",
            Self::EnsureWorkspaceRef { .. } => "ensure_workspace_ref",
            Self::TeardownWorkspaceEffect { .. } => "teardown_workspace_effect",
            Self::WriteWorkspaceEffectForgeRef { .. } => "write_workspace_effect_forge_ref",
            Self::PushWorkspaceEffectRefExpecting { .. } => "push_workspace_effect_ref_expecting",
            Self::ParkWorkspaceRecorded { .. } => "park_workspace_recorded",
            Self::RecordedWorkspaceStatus { .. } => "recorded_workspace_status",
            Self::RecordedCommitDiff { .. } => "recorded_commit_diff",
            Self::RecordedCommitTextDiff { .. } => "recorded_commit_text_diff",
            Self::WorkspaceEffectCandidateCommit { .. } => "workspace_effect_candidate_commit",
            Self::CommitTreeId { .. } => "commit_tree_id",
            Self::WorkspaceEffectCandidateTree { .. } => "workspace_effect_candidate_tree",
            Self::ForgeExportRemote { .. } => "forge_export_remote",
            Self::ForgeExportRepository { .. } => "forge_export_repository",
            Self::ForgeRemoteHead { .. } => "forge_remote_head",
            Self::QueryRevset { .. } => "query_revset",
            Self::ForgeCreatePullRequest { .. } => "forge_create_pull_request",
            Self::ForgeConfirmRepository { .. } => "forge_confirm_repository",
            Self::ForgeFindOpenPr { .. } => "forge_find_open_pr",
            Self::ForgeFindMarkedPullRequest { .. } => "forge_find_marked_pull_request",
            Self::ForgeResolvePullRequest { .. } => "forge_resolve_pull_request",
            Self::ForgeRepositoryUrl { .. } => "forge_repository_url",
        }
    }
}

/// Typed RPC success payloads returned by `kata-effects`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "result_type", rename_all = "snake_case")]
pub enum EffectsRpcResponse {
    Pong {
        protocol_version: u32,
    },
    Repos {
        repos: Vec<String>,
    },
    Unit,
    Bool {
        value: bool,
    },
    Usize {
        value: usize,
    },
    String {
        value: String,
    },
    OptionalString {
        value: Option<String>,
    },
    Backend {
        backend: ExecutionWorkspaceBackend,
    },
    ExecutionTarget {
        target: ExecutionTarget,
    },
    TargetPinSweep {
        sweep: TargetPinSweep,
    },
    WorkspaceHandle {
        handle: ExecutionWorkspaceHandle,
    },
    OptionalWorkspaceHandle {
        handle: Option<ExecutionWorkspaceHandle>,
    },
    WorkspaceStatus {
        status: ExecutionWorkspaceStatus,
    },
    OptionalWorkspaceStatus {
        status: Option<ExecutionWorkspaceStatus>,
    },
    CommittedBaseTree {
        tree: CommittedBaseTree,
    },
    CommittedBaseGitView {
        view: CommittedBaseGitView,
    },
    PromotedWorkspace {
        promoted: PromotedWorkspace,
    },
    OptionalPromotedWorkspace {
        promoted: Option<PromotedWorkspace>,
    },
    ParkedWorkspace {
        parked: ParkedWorkspace,
    },
    OptionalParkedWorkspace {
        parked: Option<ParkedWorkspace>,
    },
    AppliedCandidate {
        applied: AppliedCandidate,
    },
    WorkApplyState {
        state: WorkApplyState,
    },
    CommittedEffect {
        committed: CommittedEffect,
    },
    WorkspaceEffectClass {
        class: WorkspaceEffectClass,
    },
    OptionalRecordedWorkspaceStatus {
        status: Option<RecordedWorkspaceStatus>,
    },
    RecordedPathChanges {
        changes: Vec<RecordedPathChange>,
    },
    RecordedTextDiff {
        diff: RecordedTextDiff,
    },
    RevsetQueryResult {
        result: RevsetQueryResult,
    },
    PullRequestReceipt {
        receipt: PullRequestReceipt,
    },
    OptionalPullRequestReceipt {
        receipt: Option<PullRequestReceipt>,
    },
    MarkedPullRequest {
        marked: MarkedPullRequest,
    },
    ForgePullRequest {
        pr: ForgePullRequest,
    },
}

/// Server -> Client callback for closure-bearing trait methods on the same connection.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "cb", rename_all = "snake_case")]
pub enum CallbackRequest {
    PutMember {
        bytes_b64: String,
    },
    /// Chunked upload for members whose base64 encoding would exceed `MAX_FRAME_BYTES`
    /// on local Unix/TCP sockets (e.g. 32–64 MiB git packfiles).
    PutMemberChunk {
        total_bytes: u64,
        offset: u64,
        bytes_b64: String,
        is_final: bool,
    },
    LoadMember {
        object_id: ObjectId,
        size_bytes: u64,
    },
    /// Chunked download for members whose base64 encoding would exceed `MAX_FRAME_BYTES`
    /// on local Unix/TCP sockets.
    LoadMemberChunk {
        object_id: ObjectId,
        size_bytes: u64,
        offset: u64,
        max_bytes: u32,
    },
    RequestPresignedPut {
        object_id: String,
        size_bytes: u64,
    },
    CommitPresignedPut {
        object_id: String,
        size_bytes: u64,
    },
    RequestPresignedGet {
        object_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size_bytes: Option<u64>,
    },
    ClassifyLiveness {
        execution_id: Ulid,
    },
    ClassifyTargetPin {
        execution_id: Ulid,
    },
}

/// Client -> Server reply to [`CallbackRequest`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "cb_reply", rename_all = "snake_case")]
pub enum CallbackResponse {
    PutMemberOk {
        object_id: ObjectId,
    },
    PutMemberChunkOk,
    LoadMemberOk {
        bytes_b64: String,
    },
    LoadMemberChunkOk {
        bytes_b64: String,
        is_final: bool,
    },
    PresignedPut {
        transfer: kata_content_contract::PresignedTransfer,
    },
    AlreadyPresent {
        object_id: String,
    },
    PresignedPutCommitted {
        object_id: String,
    },
    PresignedGet {
        transfer: kata_content_contract::PresignedTransfer,
    },
    Liveness {
        liveness: ExecutionLiveness,
    },
    TargetPin {
        claim: TargetPinClaim,
    },
    Err {
        error: WireKataError,
    },
}

/// Wire frame sent from server to client during one RPC exchange.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum ServerFrame {
    Callback(CallbackRequest),
    FinalOk(Box<EffectsRpcResponse>),
    FinalErr(WireRpcError),
}

/// Wire frame sent from client to server in response to a callback.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
pub enum ClientFrame {
    CallbackReply(CallbackResponse),
}

/// Convert a [`Duration`] to milliseconds, saturating at `u64::MAX`.
#[must_use]
pub fn duration_to_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Write one length-prefixed JSON frame synchronously.
pub fn write_frame_sync<W: Write, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), KataError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|err| KataError::Serialization(format!("encode effects rpc frame: {err}")))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(KataError::Protocol(format!(
            "effects rpc frame size {} exceeds max {MAX_FRAME_BYTES}",
            bytes.len()
        )));
    }
    let len = u32::try_from(bytes.len())
        .map_err(|_| KataError::Protocol("effects rpc frame length overflow".to_owned()))?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// Read one length-prefixed JSON frame synchronously.
pub fn read_frame_sync<R: Read, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<T, KataError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| KataError::Protocol("frame length conversion overflow".to_owned()))?;
    if len > MAX_FRAME_BYTES {
        return Err(KataError::Protocol(format!(
            "effects rpc frame size {len} exceeds max {MAX_FRAME_BYTES}"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    serde_json::from_slice(&buf)
        .map_err(|err| KataError::Protocol(format!("decode effects rpc frame: {err}")))
}

/// Write one length-prefixed JSON frame asynchronously.
pub async fn write_frame_async<W: AsyncWriteExt + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), KataError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|err| KataError::Serialization(format!("encode effects rpc frame: {err}")))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(KataError::Protocol(format!(
            "effects rpc frame size {} exceeds max {MAX_FRAME_BYTES}",
            bytes.len()
        )));
    }
    let len = u32::try_from(bytes.len())
        .map_err(|_| KataError::Protocol("effects rpc frame length overflow".to_owned()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one length-prefixed JSON frame asynchronously.
pub async fn read_frame_async<R: AsyncReadExt + Unpin, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<T, KataError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = usize::try_from(u32::from_be_bytes(len_buf))
        .map_err(|_| KataError::Protocol("frame length conversion overflow".to_owned()))?;
    if len > MAX_FRAME_BYTES {
        return Err(KataError::Protocol(format!(
            "effects rpc frame size {len} exceeds max {MAX_FRAME_BYTES}"
        )));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf)
        .map_err(|err| KataError::Protocol(format!("decode effects rpc frame: {err}")))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use kata_content_contract::{CONTENT_PROTOCOL_VERSION, PresignedTransfer, TransferMethod};
    use kata_types::cache::cas_address_for_canonical_bytes;

    use super::*;

    #[test]
    fn presigned_r2_callback_variants_round_trip_json() {
        let addr = cas_address_for_canonical_bytes(b"presigned-callback-test");
        let oid = addr.hash().to_string();
        let mut required_headers = BTreeMap::new();
        required_headers.insert("content-length".to_owned(), "23".to_owned());
        required_headers.insert("x-amz-content-sha256".to_owned(), oid.clone());
        let put_transfer = PresignedTransfer {
            protocol_version: CONTENT_PROTOCOL_VERSION,
            method: TransferMethod::Put,
            url: "https://acct.r2.cloudflarestorage.com/bucket/cas/aa/obj?X-Amz-Signature=deadbeef"
                .to_owned(),
            required_headers,
            expected_address: addr,
            expected_size_bytes: 23,
            expires_at_unix: 1_900_000_000,
        };
        let get_transfer = PresignedTransfer {
            protocol_version: CONTENT_PROTOCOL_VERSION,
            method: TransferMethod::Get,
            url: "https://acct.r2.cloudflarestorage.com/bucket/cas/aa/obj?X-Amz-Signature=cafebabe"
                .to_owned(),
            required_headers: BTreeMap::new(),
            expected_address: addr,
            expected_size_bytes: 23,
            expires_at_unix: 1_900_000_000,
        };

        let req_put = CallbackRequest::RequestPresignedPut {
            object_id: oid.clone(),
            size_bytes: 23,
        };
        let json = serde_json::to_string(&req_put).unwrap();
        assert!(json.contains(r#""cb":"request_presigned_put""#), "{json}");
        assert!(!json.contains("bytes_b64"), "{json}");
        let decoded: CallbackRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            decoded,
            CallbackRequest::RequestPresignedPut {
                object_id,
                size_bytes: 23
            } if object_id == oid
        ));

        let req_commit = CallbackRequest::CommitPresignedPut {
            object_id: oid.clone(),
            size_bytes: 23,
        };
        let json = serde_json::to_string(&req_commit).unwrap();
        assert!(json.contains(r#""cb":"commit_presigned_put""#), "{json}");
        let decoded: CallbackRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            decoded,
            CallbackRequest::CommitPresignedPut {
                object_id,
                size_bytes: 23
            } if object_id == oid
        ));

        let req_get_none = CallbackRequest::RequestPresignedGet {
            object_id: oid.clone(),
            size_bytes: None,
        };
        let json = serde_json::to_string(&req_get_none).unwrap();
        assert!(json.contains(r#""cb":"request_presigned_get""#), "{json}");
        assert!(!json.contains("size_bytes"), "{json}");
        let decoded: CallbackRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            decoded,
            CallbackRequest::RequestPresignedGet {
                object_id,
                size_bytes: None
            } if object_id == oid
        ));

        let req_get_some = CallbackRequest::RequestPresignedGet {
            object_id: oid.clone(),
            size_bytes: Some(23),
        };
        let json = serde_json::to_string(&req_get_some).unwrap();
        let decoded: CallbackRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            decoded,
            CallbackRequest::RequestPresignedGet {
                object_id,
                size_bytes: Some(23)
            } if object_id == oid
        ));

        for (resp, expected_tag) in [
            (
                CallbackResponse::PresignedPut {
                    transfer: put_transfer,
                },
                r#""cb_reply":"presigned_put""#,
            ),
            (
                CallbackResponse::AlreadyPresent {
                    object_id: oid.clone(),
                },
                r#""cb_reply":"already_present""#,
            ),
            (
                CallbackResponse::PresignedPutCommitted {
                    object_id: oid.clone(),
                },
                r#""cb_reply":"presigned_put_committed""#,
            ),
            (
                CallbackResponse::PresignedGet {
                    transfer: get_transfer,
                },
                r#""cb_reply":"presigned_get""#,
            ),
        ] {
            let encoded = serde_json::to_string(&resp).unwrap();
            assert!(encoded.contains(expected_tag), "{encoded}");
            assert!(!encoded.contains("bytes_b64"), "{encoded}");
            let _: CallbackResponse = serde_json::from_str(&encoded).unwrap();
        }
    }
}
