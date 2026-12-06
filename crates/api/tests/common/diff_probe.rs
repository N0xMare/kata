#![allow(dead_code)]
//! A workspace provider that delegates to a real [`kata_vcs::JjBackend`],
//! counting `recorded_commit_diff` and `recorded_commit_text_diff` calls and,
//! once told to, refusing the former.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use kata_effects_contract::{
    AppliedCandidate, CommittedEffect, ExecutionLiveness, ExecutionWorkspaceBackend,
    ExecutionWorkspaceHandle, ExecutionWorkspaceKey, ExecutionWorkspaceProvider,
    ExecutionWorkspaceStatus, Forge, ParkedWorkspace, PromotedWorkspace, RecordedPathChange,
    RecordedTextDiff, RecordedWorkspaceStatus, RevsetQueryResult, TargetPinClaim, TargetPinSweep,
    TerminalWorkspaceReapPolicy, WorkApplyState, WorkspaceEffectClass,
};
use kata_types::error::{KataError, KataResult};
use kata_types::execution::CandidateTreePin;
use kata_types::primitives::ObjectId;
use kata_types::target::{ExecutionTarget, TargetSpec};
use kata_types::tree_artifact::{CommittedBaseGitView, CommittedBaseTree, WorkTreeInputBounds};
use kata_types::tree_delta::TreeDelta;
use kata_types::workflow::WorkspaceEffectOp;
use kata_vcs::JjBackend;
use ulid::Ulid;

pub struct DiffProbe {
    inner: Arc<JjBackend>,
    diff_calls: AtomicUsize,
    text_diff_calls: AtomicUsize,
    fail_diff: AtomicBool,
    fail_diff_network: AtomicBool,
}

impl DiffProbe {
    pub fn new(inner: Arc<JjBackend>) -> Self {
        Self {
            inner,
            diff_calls: AtomicUsize::new(0),
            text_diff_calls: AtomicUsize::new(0),
            fail_diff: AtomicBool::new(false),
            fail_diff_network: AtomicBool::new(false),
        }
    }

    pub fn diff_calls(&self) -> usize {
        self.diff_calls.load(Ordering::SeqCst)
    }

    pub fn text_diff_calls(&self) -> usize {
        self.text_diff_calls.load(Ordering::SeqCst)
    }

    pub fn fail_diff(&self) {
        self.fail_diff_network.store(false, Ordering::SeqCst);
        self.fail_diff.store(true, Ordering::SeqCst);
    }

    pub fn fail_diff_network(&self) {
        self.fail_diff.store(false, Ordering::SeqCst);
        self.fail_diff_network.store(true, Ordering::SeqCst);
    }
}

impl ExecutionWorkspaceProvider for DiffProbe {
    fn backend(&self) -> ExecutionWorkspaceBackend {
        ExecutionWorkspaceProvider::backend(&*self.inner)
    }

    fn promotion_snapshots_dirty(&self) -> bool {
        ExecutionWorkspaceProvider::promotion_snapshots_dirty(&*self.inner)
    }

    fn resolve_target(
        &self,
        execution_id: Ulid,
        spec: &TargetSpec,
        forge: Option<&dyn Forge>,
    ) -> KataResult<ExecutionTarget> {
        ExecutionWorkspaceProvider::resolve_target(&*self.inner, execution_id, spec, forge)
    }

    fn release_target_pins(&self, execution_id: Ulid) -> KataResult<()> {
        ExecutionWorkspaceProvider::release_target_pins(&*self.inner, execution_id)
    }

    fn sweep_target_pins(
        &self,
        claim: &dyn Fn(Ulid) -> TargetPinClaim,
    ) -> KataResult<TargetPinSweep> {
        ExecutionWorkspaceProvider::sweep_target_pins(&*self.inner, claim)
    }

    fn create_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        target: &ExecutionTarget,
    ) -> KataResult<ExecutionWorkspaceHandle> {
        ExecutionWorkspaceProvider::create_workspace(&*self.inner, key, target)
    }

    fn refuse_unsupported_repository_features(
        &self,
        handle: &ExecutionWorkspaceHandle,
    ) -> KataResult<()> {
        ExecutionWorkspaceProvider::refuse_unsupported_repository_features(&*self.inner, handle)
    }

    fn committed_base_tree(
        &self,
        handle: &ExecutionWorkspaceHandle,
        bounds: WorkTreeInputBounds,
        put_member: &mut dyn FnMut(&[u8]) -> KataResult<ObjectId>,
    ) -> KataResult<CommittedBaseTree> {
        ExecutionWorkspaceProvider::committed_base_tree(&*self.inner, handle, bounds, put_member)
    }

    fn committed_base_git_history(
        &self,
        handle: &ExecutionWorkspaceHandle,
        target: &ExecutionTarget,
        history_depth: Option<u32>,
        history_bytes_ceiling: u64,
        put_member: &mut dyn FnMut(&[u8]) -> KataResult<ObjectId>,
    ) -> KataResult<CommittedBaseGitView> {
        ExecutionWorkspaceProvider::committed_base_git_history(
            &*self.inner,
            handle,
            target,
            history_depth,
            history_bytes_ceiling,
            put_member,
        )
    }

    fn lookup_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<ExecutionWorkspaceHandle>> {
        ExecutionWorkspaceProvider::lookup_workspace(&*self.inner, key)
    }

    fn workspace_status(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<ExecutionWorkspaceStatus>> {
        ExecutionWorkspaceProvider::workspace_status(&*self.inner, key)
    }

    fn remove_workspace(&self, key: &ExecutionWorkspaceKey) -> KataResult<()> {
        ExecutionWorkspaceProvider::remove_workspace(&*self.inner, key)
    }

    fn reap_terminal_workspaces(
        &self,
        policy: TerminalWorkspaceReapPolicy,
        classify: &dyn Fn(Ulid) -> ExecutionLiveness,
    ) -> KataResult<usize> {
        ExecutionWorkspaceProvider::reap_terminal_workspaces(&*self.inner, policy, classify)
    }

    fn promote_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        pin: &CandidateTreePin,
        landing_branch: Option<&str>,
    ) -> KataResult<PromotedWorkspace> {
        ExecutionWorkspaceProvider::promote_workspace(&*self.inner, key, pin, landing_branch)
    }

    fn park_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        label: Option<&str>,
    ) -> KataResult<ParkedWorkspace> {
        ExecutionWorkspaceProvider::park_workspace(&*self.inner, key, label)
    }

    fn parked_ref_name(&self, key: &ExecutionWorkspaceKey, label: Option<&str>) -> String {
        ExecutionWorkspaceProvider::parked_ref_name(&*self.inner, key, label)
    }

    fn lookup_parked_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        ref_name: &str,
    ) -> KataResult<Option<ParkedWorkspace>> {
        ExecutionWorkspaceProvider::lookup_parked_workspace(&*self.inner, key, ref_name)
    }

    fn lookup_promoted_workspace(
        &self,
        key: &ExecutionWorkspaceKey,
        base_ref: &str,
        candidate_commit_sha: &str,
    ) -> KataResult<Option<PromotedWorkspace>> {
        ExecutionWorkspaceProvider::lookup_promoted_workspace(
            &*self.inner,
            key,
            base_ref,
            candidate_commit_sha,
        )
    }

    fn apply_work_delta(
        &self,
        handle: &ExecutionWorkspaceHandle,
        expected_wc_commit: &str,
        delta: &TreeDelta,
        members: &dyn Fn(ObjectId, u64) -> KataResult<Vec<u8>>,
        effect_tag: &str,
    ) -> KataResult<AppliedCandidate> {
        ExecutionWorkspaceProvider::apply_work_delta(
            &*self.inner,
            handle,
            expected_wc_commit,
            delta,
            members,
            effect_tag,
        )
    }

    fn classify_work_apply(
        &self,
        handle: &ExecutionWorkspaceHandle,
        recorded_head_commit: &str,
        effect_tag: &str,
        delta: &TreeDelta,
        since_ms: i64,
    ) -> KataResult<WorkApplyState> {
        ExecutionWorkspaceProvider::classify_work_apply(
            &*self.inner,
            handle,
            recorded_head_commit,
            effect_tag,
            delta,
            since_ms,
        )
    }

    fn repair_stale_checkout(&self, handle: &ExecutionWorkspaceHandle) -> KataResult<()> {
        ExecutionWorkspaceProvider::repair_stale_checkout(&*self.inner, handle)
    }

    fn commit_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        expected_wc_commit: &str,
        effect_tag: &str,
    ) -> KataResult<CommittedEffect> {
        ExecutionWorkspaceProvider::commit_workspace_effect(
            &*self.inner,
            key,
            expected_wc_commit,
            effect_tag,
        )
    }

    fn park_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        expected_wc_commit: &str,
        delivered_commit: &str,
        effect_tag: &str,
    ) -> KataResult<ParkedWorkspace> {
        ExecutionWorkspaceProvider::park_workspace_effect(
            &*self.inner,
            key,
            expected_wc_commit,
            delivered_commit,
            effect_tag,
        )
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
        ExecutionWorkspaceProvider::promote_workspace_effect(
            &*self.inner,
            key,
            pin,
            expected_wc_commit,
            delivered_commit,
            effect_tag,
            landing_branch,
        )
    }

    fn workspace_effect_delivered_commit(
        &self,
        op: WorkspaceEffectOp,
        candidate_commit: &str,
        committed_commit: &str,
    ) -> KataResult<String> {
        ExecutionWorkspaceProvider::workspace_effect_delivered_commit(
            &*self.inner,
            op,
            candidate_commit,
            committed_commit,
        )
    }

    fn require_clean_recorded_candidate(
        &self,
        key: &ExecutionWorkspaceKey,
        expected_wc_commit: &str,
    ) -> KataResult<ExecutionWorkspaceStatus> {
        ExecutionWorkspaceProvider::require_clean_recorded_candidate(
            &*self.inner,
            key,
            expected_wc_commit,
        )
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
        ExecutionWorkspaceProvider::classify_workspace_effect(
            &*self.inner,
            key,
            handle,
            op,
            recorded_candidate,
            delivered_commit,
            landing_branch,
        )
    }

    fn ensure_workspace_ref(
        &self,
        key: &ExecutionWorkspaceKey,
        ref_name: &str,
        commit_sha: &str,
        effect_tag: &str,
    ) -> KataResult<()> {
        ExecutionWorkspaceProvider::ensure_workspace_ref(
            &*self.inner,
            key,
            ref_name,
            commit_sha,
            effect_tag,
        )
    }

    fn teardown_workspace_effect(
        &self,
        key: &ExecutionWorkspaceKey,
        effect_tag: &str,
    ) -> KataResult<()> {
        ExecutionWorkspaceProvider::teardown_workspace_effect(&*self.inner, key, effect_tag)
    }

    fn write_workspace_effect_forge_ref(
        &self,
        key: &ExecutionWorkspaceKey,
        branch: &str,
        expected_wc_commit: &str,
        delivered_commit: &str,
        effect_tag: &str,
    ) -> KataResult<()> {
        ExecutionWorkspaceProvider::write_workspace_effect_forge_ref(
            &*self.inner,
            key,
            branch,
            expected_wc_commit,
            delivered_commit,
            effect_tag,
        )
    }

    fn push_workspace_effect_ref_expecting(
        &self,
        remote: &str,
        branch: &str,
        commit: &str,
        expected_remote: Option<&str>,
    ) -> KataResult<()> {
        ExecutionWorkspaceProvider::push_workspace_effect_ref_expecting(
            &*self.inner,
            remote,
            branch,
            commit,
            expected_remote,
        )
    }

    fn park_workspace_recorded(
        &self,
        key: &ExecutionWorkspaceKey,
        label: Option<&str>,
        expected_wc_commit: &str,
    ) -> KataResult<ParkedWorkspace> {
        ExecutionWorkspaceProvider::park_workspace_recorded(
            &*self.inner,
            key,
            label,
            expected_wc_commit,
        )
    }

    fn recorded_workspace_status(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<RecordedWorkspaceStatus>> {
        ExecutionWorkspaceProvider::recorded_workspace_status(&*self.inner, key)
    }

    fn recorded_commit_diff(
        &self,
        base_commit: &str,
        head_commit: &str,
    ) -> KataResult<Vec<RecordedPathChange>> {
        self.diff_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_diff_network.load(Ordering::SeqCst) {
            return Err(KataError::Network(
                "injected recorded_commit_diff transport error".into(),
            ));
        }
        if self.fail_diff.load(Ordering::SeqCst) {
            return Err(KataError::Internal(
                "injected recorded_commit_diff refusal".into(),
            ));
        }
        ExecutionWorkspaceProvider::recorded_commit_diff(&*self.inner, base_commit, head_commit)
    }

    fn recorded_commit_text_diff(
        &self,
        base_commit: &str,
        head_commit: &str,
        max_bytes: usize,
        path: Option<&str>,
    ) -> KataResult<RecordedTextDiff> {
        self.text_diff_calls.fetch_add(1, Ordering::SeqCst);
        ExecutionWorkspaceProvider::recorded_commit_text_diff(
            &*self.inner,
            base_commit,
            head_commit,
            max_bytes,
            path,
        )
    }

    fn workspace_effect_candidate_commit(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<String>> {
        ExecutionWorkspaceProvider::workspace_effect_candidate_commit(&*self.inner, key)
    }

    fn commit_tree_id(&self, commit_sha: &str) -> KataResult<String> {
        ExecutionWorkspaceProvider::commit_tree_id(&*self.inner, commit_sha)
    }

    fn workspace_effect_candidate_tree(
        &self,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<Option<String>> {
        ExecutionWorkspaceProvider::workspace_effect_candidate_tree(&*self.inner, key)
    }

    fn forge_export_remote(&self, branch: &str) -> KataResult<String> {
        ExecutionWorkspaceProvider::forge_export_remote(&*self.inner, branch)
    }

    fn forge_export_repository(&self, remote: &str) -> KataResult<String> {
        ExecutionWorkspaceProvider::forge_export_repository(&*self.inner, remote)
    }

    fn forge_remote_head(
        &self,
        remote: &str,
        branch: &str,
        timeout: Duration,
    ) -> KataResult<Option<String>> {
        ExecutionWorkspaceProvider::forge_remote_head(&*self.inner, remote, branch, timeout)
    }

    fn query_revset(
        &self,
        worktree: &Path,
        revset: &str,
        limit: usize,
    ) -> KataResult<RevsetQueryResult> {
        ExecutionWorkspaceProvider::query_revset(&*self.inner, worktree, revset, limit)
    }
}
