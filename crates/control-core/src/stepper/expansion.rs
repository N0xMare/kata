//! Layer B expansion logic for the sans-IO DAG stepper:
//! - Review loops (`review_loops`, `ExpandBounded`, `verdict_tag`, `RolloverContext`,
//!   `LoopSpend` + `loop_bounds_trip`, `OnMaxAction::{Accept,Fail,Escalate}`,
//!   `is_unjudged_accept_exhaustion`)
//! - Static `topology(..)` (required-first failure + `ReviewQuorumPreview`,
//!   converting unmet quorum inside a loop gate to `refine`)
//! - `dynamic_fanout` (`fanout_limit`, `max_concurrency`, `mutation_policy=owned_paths`,
//!   and `validate_owned_path_disjointness`).

use std::collections::BTreeSet;

use kata_program_ir::execution_program::expansion::{
    ExpansionOnMax, ExpansionRecord, ExpansionResolution,
};
use kata_program_ir::execution_program::select::verdict_tag;
use kata_program_ir::execution_program::{ExecutionInvocationEnvelope, ExecutionProgram};
use kata_program_ir::invocation_plan::{InvocationRoleKind, ReviewQuorumPreview};
use kata_types::execution_contract::CHILD_INVOCATION_MARKER;
use kata_types::review_loop::{LoopVerdictAction, OnMaxAction, ReviewLoop};
use kata_types::workflow::{MutationPolicy, StageId};
use smol_str::SmolStr;

use crate::stepper::state::{DagSnapshot, LoopRuntimeState, TopologyRuntimeState};

/// Parsed and validated dynamic-fanout child request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicChildRequest {
    pub child_stage: SmolStr,
    pub role: SmolStr,
    pub kind: InvocationRoleKind,
    pub agent: SmolStr,
    pub required: bool,
    pub owned_paths: Vec<SmolStr>,
    pub prompt: String,
}

/// Review vote classification matching `crates/workflow/src/runner/dispatch/review_quorum.rs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewVoteClass {
    Approve,
    Block,
    Unknown,
}

impl ReviewVoteClass {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Block => "block",
            Self::Unknown => "unknown",
        }
    }
}

/// Classify a reviewer verdict string identically to `review_quorum.rs`.
#[must_use]
pub fn classify_review_verdict(verdict: &str) -> ReviewVoteClass {
    match verdict.trim().to_ascii_lowercase().as_str() {
        "approve" | "approved" | "pass" | "passed" | "ok" => ReviewVoteClass::Approve,
        "block" | "blocked" | "fail" | "failed" | "reject" | "rejected" | "refine"
        | "changes_requested" | "request_changes" | "needs_work" => ReviewVoteClass::Block,
        _ => ReviewVoteClass::Unknown,
    }
}

/// Extract a reviewer verdict string from a child completion envelope.
#[must_use]
pub fn reviewer_verdict(output: Option<&serde_json::Value>) -> Option<String> {
    let output = output?;
    if let Some(verdict) = output
        .get("parsed")
        .and_then(|parsed| parsed.get("verdict"))
        .and_then(serde_json::Value::as_str)
    {
        return Some(verdict.trim().to_owned());
    }
    if let Some(verdict) = output.get("verdict").and_then(serde_json::Value::as_str) {
        return Some(verdict.trim().to_owned());
    }
    let content = output.get("content").and_then(serde_json::Value::as_str)?;
    let trimmed = content.trim();
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(verdict) = parsed.get("verdict").and_then(serde_json::Value::as_str)
    {
        return Some(verdict.trim().to_owned());
    }
    if !trimmed.is_empty() && !trimmed.contains(char::is_whitespace) {
        return Some(trimmed.to_owned());
    }
    None
}

/// Observation of one reviewer child for quorum evaluation.
pub struct ReviewerObservation<'a> {
    pub role: SmolStr,
    pub required: bool,
    pub output: Option<&'a serde_json::Value>,
}

/// Aggregated review-quorum counts and blockers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReviewQuorumEvaluation {
    pub required_approvals: u32,
    pub optional_approvals: u32,
    pub required_blockers: Vec<(SmolStr, String)>,
    pub optional_blockers: Vec<(SmolStr, String)>,
    pub required_missing: Vec<(SmolStr, &'static str)>,
}

impl ReviewQuorumEvaluation {
    #[must_use]
    pub const fn approvals_for_quorum(&self, quorum: &ReviewQuorumPreview) -> u32 {
        self.required_approvals
            + if quorum.count_optional_reviewers {
                self.optional_approvals
            } else {
                0
            }
    }
}

/// Evaluate review quorum across all reviewer children in deterministic order.
pub fn evaluate_review_quorum<'a>(
    reviewers: impl Iterator<Item = ReviewerObservation<'a>>,
) -> ReviewQuorumEvaluation {
    let mut evaluation = ReviewQuorumEvaluation::default();
    for reviewer in reviewers {
        let Some(output) = reviewer.output else {
            if reviewer.required {
                evaluation
                    .required_missing
                    .push((reviewer.role, "completed without output"));
            }
            continue;
        };
        let Some(verdict) = reviewer_verdict(Some(output)) else {
            if reviewer.required {
                evaluation
                    .required_missing
                    .push((reviewer.role, "output missing verdict"));
            }
            continue;
        };
        match classify_review_verdict(&verdict) {
            ReviewVoteClass::Approve if reviewer.required => evaluation.required_approvals += 1,
            ReviewVoteClass::Approve => evaluation.optional_approvals += 1,
            ReviewVoteClass::Block | ReviewVoteClass::Unknown if reviewer.required => {
                evaluation.required_blockers.push((reviewer.role, verdict));
            }
            ReviewVoteClass::Block | ReviewVoteClass::Unknown => {
                evaluation.optional_blockers.push((reviewer.role, verdict));
            }
        }
    }
    evaluation
}

/// Determine whether a review quorum failed, returning the exact failure reason.
#[must_use]
pub fn review_quorum_failure_reason(
    quorum: &ReviewQuorumPreview,
    evaluation: &ReviewQuorumEvaluation,
) -> Option<String> {
    if let Some((role, reason)) = evaluation.required_missing.first() {
        return Some(format!(
            "review quorum failed: reviewer \"{role}\" {reason}"
        ));
    }
    if quorum.block_on_any_finding
        && let Some((role, verdict)) = evaluation.required_blockers.first()
    {
        return Some(format!(
            "review quorum blocked by reviewer \"{role}\" verdict \"{verdict}\""
        ));
    }
    if quorum.block_on_any_finding
        && quorum.block_on_optional_findings
        && let Some((role, verdict)) = evaluation.optional_blockers.first()
    {
        return Some(format!(
            "review quorum blocked by advisory reviewer \"{role}\" verdict \"{verdict}\""
        ));
    }
    let approvals = evaluation.approvals_for_quorum(quorum);
    if approvals < quorum.required {
        return Some(format!(
            "review quorum failed: {approvals} approving reviewer(s), required {}",
            quorum.required
        ));
    }
    None
}

/// Evaluate the settled children of a static or dynamic topology:
/// 1. Required-first failure check (any failed required child fails immediately).
/// 2. Optional `review_quorum` check over `InvocationRoleKind::Reviewer` children.
///
/// Returns `Ok(quorum_unmet_reason)` where `Some(reason)` is returned ONLY when
/// `is_loop_gate == true` (so the loop converts unmet quorum into `refine`),
/// and `Err(reason)` when the topology itself must fail.
pub fn settle_topology_outcome(
    topo: &TopologyRuntimeState,
    quorum: Option<&ReviewQuorumPreview>,
    is_loop_gate: bool,
) -> Result<Option<String>, String> {
    // Required-first failure check (deterministic BTreeMap key order).
    for member in topo.children.values() {
        if member.required && member.status == crate::stepper::state::StageRunStatus::Failed {
            let err = member
                .error
                .as_deref()
                .unwrap_or("required child stage failed");
            return Err(format!(
                "required topology child \"{}\" (role \"{}\") failed: {err}",
                member.child_stage, member.role
            ));
        }
    }

    if let Some(q) = quorum {
        let eval = evaluate_review_quorum(
            topo.children
                .values()
                .filter(|m| m.kind == InvocationRoleKind::Reviewer)
                .map(|m| ReviewerObservation {
                    role: m.role.clone(),
                    required: m.required,
                    output: m.output.as_ref(),
                }),
        );
        if let Some(reason) = review_quorum_failure_reason(q, &eval) {
            if is_loop_gate {
                return Ok(Some(reason));
            }
            return Err(reason);
        }
    }

    Ok(None)
}

/// Parse and validate `child_invocation_requests` / `dynamic_child_invocations`
/// emitted by a `dynamic_fanout` root stage, enforcing `fanout_limit`,
/// `max_concurrency`, declared role policies, `mutation_policy=owned_paths`,
/// and [`validate_owned_path_disjointness`].
pub fn parse_dynamic_child_requests(
    plan: &ExecutionInvocationEnvelope,
    base_stage: &SmolStr,
    envelope: &serde_json::Value,
) -> Result<Vec<DynamicChildRequest>, String> {
    let Some(raw_requests) = dynamic_child_request_payload(envelope) else {
        return Err(format!(
            "stage \"{base_stage}\" topology.dynamic_fanout requires child_invocation_requests array"
        ));
    };
    let Some(raw_array) = raw_requests.as_array() else {
        return Err(format!(
            "stage \"{base_stage}\" child_invocation_requests must be an array"
        ));
    };

    if let Some(limit) = plan.fanout_limit
        && u32::try_from(raw_array.len()).map_or(true, |c| c > limit)
    {
        return Err(format!(
            "stage \"{base_stage}\" requested {} dynamic child invocation(s), exceeding fanout_limit={limit}",
            raw_array.len()
        ));
    }
    if let Some(limit) = plan.max_concurrency
        && u32::try_from(raw_array.len()).map_or(true, |c| c > limit)
    {
        return Err(format!(
            "stage \"{base_stage}\" requested {} dynamic child invocation(s), exceeding max_concurrency={limit}",
            raw_array.len()
        ));
    }

    let mut requests = Vec::with_capacity(raw_array.len());
    let mut seen_stage_names = BTreeSet::new();
    for (idx, raw) in raw_array.iter().enumerate() {
        let Some(obj) = raw.as_object() else {
            return Err(format!(
                "stage \"{base_stage}\" child_invocation_requests[{idx}] must be an object"
            ));
        };
        let role = required_string_field(obj, "role").ok_or_else(|| {
            format!(
                "stage \"{base_stage}\" child_invocation_requests[{idx}].role must be a non-empty string"
            )
        })?;
        let role_policy = plan
            .children
            .iter()
            .find(|child| child.role == role)
            .ok_or_else(|| {
                format!(
                    "stage \"{base_stage}\" child_invocation_requests[{idx}].role \"{role}\" is not declared in topology"
                )
            })?;
        let declared_agent = role_policy.agent.as_ref().ok_or_else(|| {
            format!(
                "stage \"{base_stage}\" dynamic child role \"{role}\" must declare an agent in checked topology policy"
            )
        })?;
        let prompt = required_string_field(obj, "prompt")
            .or_else(|| required_string_field(obj, "task"))
            .or_else(|| required_string_field(obj, "instructions"))
            .ok_or_else(|| {
                format!(
                    "stage \"{base_stage}\" child_invocation_requests[{idx}] must include non-empty prompt, task, or instructions"
                )
            })?;
        if let Some(requested) = optional_string_field(obj, "agent")
            && *declared_agent != requested
        {
            return Err(format!(
                "stage \"{base_stage}\" child_invocation_requests[{idx}].agent \"{requested}\" conflicts with declared role agent \"{declared_agent}\""
            ));
        }
        let requested_required = obj
            .get("required")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(role_policy.required);
        if role_policy.required && !requested_required {
            return Err(format!(
                "stage \"{base_stage}\" child_invocation_requests[{idx}] cannot downgrade required role \"{role}\""
            ));
        }
        let owned_paths = optional_owned_paths_field(base_stage, idx, obj)?;
        if matches!(plan.mutation_policy, Some(MutationPolicy::OwnedPaths))
            && role_policy.kind == InvocationRoleKind::Worker
            && owned_paths.is_empty()
        {
            return Err(format!(
                "stage \"{base_stage}\" mutation_policy=owned_paths requires child_invocation_requests[{idx}] for worker role \"{role}\" to include non-empty owned_paths"
            ));
        }
        let child_stage = dynamic_child_stage_name(base_stage, &role, idx, obj);
        if !seen_stage_names.insert(child_stage.clone()) {
            return Err(format!(
                "stage \"{base_stage}\" child_invocation_requests produced duplicate child stage \"{child_stage}\""
            ));
        }
        requests.push(DynamicChildRequest {
            child_stage,
            role,
            kind: role_policy.kind,
            agent: declared_agent.clone(),
            required: requested_required,
            owned_paths,
            prompt: prompt.to_string(),
        });
    }

    validate_owned_path_disjointness(base_stage, &requests)?;
    Ok(requests)
}

/// Fail-closed disjointness guard across all dynamic child `owned_paths`.
pub fn validate_owned_path_disjointness(
    base_stage: &SmolStr,
    requests: &[DynamicChildRequest],
) -> Result<(), String> {
    let mut scopes = Vec::new();
    for req in requests {
        for path in &req.owned_paths {
            scopes.push((&req.child_stage, &req.role, path));
        }
    }
    for (idx, (left_stage, left_role, left_path)) in scopes.iter().enumerate() {
        for (right_stage, right_role, right_path) in scopes.iter().skip(idx + 1) {
            if owned_paths_overlap(left_path.as_str(), right_path.as_str()) {
                return Err(format!(
                    "stage \"{base_stage}\" child_invocation_requests owned_paths overlap: \
                     \"{left_path}\" for {left_stage}/{left_role} conflicts with \
                     \"{right_path}\" for {right_stage}/{right_role}"
                ));
            }
        }
    }
    Ok(())
}

/// True iff `left` and `right` are identical or one is a directory prefix of the other.
#[must_use]
pub fn owned_paths_overlap(left: &str, right: &str) -> bool {
    left == right
        || left
            .strip_prefix(right)
            .is_some_and(|suffix| suffix.starts_with('/'))
        || right
            .strip_prefix(left)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

/// True iff `path` equals `owned_scope` or lies inside the `owned_scope/`
/// directory (matching `kata-workflow::runner::dispatch::path_is_inside_owned_scope`).
#[must_use]
pub fn path_is_inside_owned_scope(path: &str, owned_scope: &str) -> bool {
    let norm_path = path.trim().trim_start_matches("./").trim_start_matches('/');
    let norm_scope = owned_scope
        .trim()
        .trim_start_matches("./")
        .trim_matches('/');
    !norm_path.is_empty()
        && !norm_scope.is_empty()
        && (norm_path == norm_scope
            || norm_path
                .strip_prefix(norm_scope)
                .is_some_and(|suffix| suffix.starts_with('/')))
}

/// Validate that every observed changed path of a dynamic child lies within at
/// least one of its declared `owned_paths`. Returns the sorted list of
/// violating paths when non-empty.
#[must_use]
pub fn check_owned_path_mutation_scope(
    owned_paths: &[SmolStr],
    observed_changed_files: &[SmolStr],
) -> Vec<SmolStr> {
    let mut violations = Vec::new();
    for path in observed_changed_files {
        if !owned_paths
            .iter()
            .any(|scope| path_is_inside_owned_scope(path.as_str(), scope.as_str()))
        {
            violations.push(path.clone());
        }
    }
    violations.sort();
    violations.dedup();
    violations
}

fn dynamic_child_request_payload(envelope: &serde_json::Value) -> Option<serde_json::Value> {
    if let Some(value) = envelope.get("child_invocation_requests") {
        return Some(value.clone());
    }
    if let Some(value) = envelope.get("dynamic_child_invocations") {
        return Some(value.clone());
    }
    if let Some(value) = envelope
        .get("parsed")
        .and_then(|parsed| parsed.get("child_invocation_requests"))
    {
        return Some(value.clone());
    }
    if let Some(value) = envelope
        .get("parsed")
        .and_then(|parsed| parsed.get("dynamic_child_invocations"))
    {
        return Some(value.clone());
    }
    let content = envelope
        .get("content")
        .and_then(serde_json::Value::as_str)?;
    let parsed = serde_json::from_str::<serde_json::Value>(content.trim()).ok()?;
    if parsed.is_array() {
        return Some(parsed);
    }
    if let Some(value) = parsed.get("child_invocation_requests") {
        return Some(value.clone());
    }
    parsed.get("dynamic_child_invocations").cloned()
}

fn optional_string_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<SmolStr> {
    obj.get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(SmolStr::new)
}

fn required_string_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<SmolStr> {
    optional_string_field(obj, key)
}

fn optional_owned_paths_field(
    base_stage: &SmolStr,
    request_idx: usize,
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Vec<SmolStr>, String> {
    let Some(raw) = obj.get("owned_paths") else {
        return Ok(Vec::new());
    };
    let Some(paths) = raw.as_array() else {
        return Err(format!(
            "stage \"{base_stage}\" child_invocation_requests[{request_idx}].owned_paths must be an array"
        ));
    };
    let mut normalized = Vec::with_capacity(paths.len());
    let mut seen = BTreeSet::new();
    for (path_idx, value) in paths.iter().enumerate() {
        let Some(raw_path) = value.as_str() else {
            return Err(format!(
                "stage \"{base_stage}\" child_invocation_requests[{request_idx}].owned_paths[{path_idx}] must be a string"
            ));
        };
        let path = normalize_owned_path(base_stage, request_idx, path_idx, raw_path)?;
        if seen.insert(path.clone()) {
            normalized.push(path);
        }
    }
    Ok(normalized)
}

fn normalize_owned_path(
    base_stage: &SmolStr,
    request_idx: usize,
    path_idx: usize,
    raw_path: &str,
) -> Result<SmolStr, String> {
    let invalid = |reason: &str| {
        format!(
            "stage \"{base_stage}\" child_invocation_requests[{request_idx}].owned_paths[{path_idx}] \
             \"{raw_path}\" is invalid: {reason}"
        )
    };
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(invalid("must be non-empty"));
    }
    if trimmed.starts_with('/') {
        return Err(invalid("must be repo-relative and must not start with /"));
    }
    if trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(invalid("must use / separators and contain no NUL bytes"));
    }
    let mut components = Vec::new();
    for part in trimmed.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(invalid(
                "must be repo-relative and must not contain parent traversal",
            ));
        }
        if matches!(part, ".git" | ".jj") {
            return Err(invalid("must not target VCS metadata"));
        }
        components.push(part);
    }
    if components.is_empty() {
        return Err(invalid("must include at least one normal path component"));
    }
    Ok(SmolStr::new(components.join("/")))
}

fn dynamic_child_stage_name(
    base_stage: &SmolStr,
    role: &SmolStr,
    idx: usize,
    obj: &serde_json::Map<String, serde_json::Value>,
) -> SmolStr {
    let label = optional_string_field(obj, "name")
        .or_else(|| optional_string_field(obj, "id"))
        .map(|v| {
            v.chars()
                .map(|ch| {
                    if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                        ch
                    } else {
                        '-'
                    }
                })
                .collect::<String>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| format!("{}", idx + 1));
    SmolStr::new(format!(
        "{base_stage}{CHILD_INVOCATION_MARKER}{role}-{label}"
    ))
}

/// Classify a review-loop gate's verdict envelope according to `loop_cfg`.
pub fn classify_loop_verdict(
    loop_cfg: &ReviewLoop,
    envelope: &serde_json::Value,
    quorum_unmet: Option<&str>,
) -> Result<(String, LoopVerdictAction, Option<String>), String> {
    let mut feedback = extract_feedback(envelope);
    if let Some(q_reason) = quorum_unmet {
        feedback = Some(match feedback {
            Some(existing) if !existing.is_empty() => format!("{existing}\n{q_reason}"),
            _ => q_reason.to_owned(),
        });
        let raw_tag = verdict_tag(
            envelope,
            loop_cfg.effective_gate_verdict().verdict_field.as_str(),
        )
        .unwrap_or_else(|| "quorum_unmet".to_owned());
        return Ok((raw_tag, LoopVerdictAction::Refine, feedback));
    }

    let verdict_cfg = loop_cfg.effective_gate_verdict();
    let tag = verdict_tag(envelope, verdict_cfg.verdict_field.as_str()).ok_or_else(|| {
        format!(
            "review loop gate \"{}\" output carries no readable verdict tag at parsed.{}",
            loop_cfg.reviewer_stage, verdict_cfg.verdict_field
        )
    })?;
    let action = verdict_cfg.classify(&tag).ok_or_else(|| {
        format!(
            "review loop gate \"{}\" produced unrecognized verdict tag \"{tag}\"",
            loop_cfg.reviewer_stage
        )
    })?;
    Ok((tag, action, feedback))
}

/// Extract optional feedback text from a reviewer completion envelope.
#[must_use]
pub fn extract_feedback(envelope: &serde_json::Value) -> Option<String> {
    envelope
        .get("parsed")
        .and_then(|p| p.get("feedback"))
        .and_then(serde_json::Value::as_str)
        .or_else(|| envelope.get("feedback").and_then(serde_json::Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Convert [`OnMaxAction`] to [`ExpansionOnMax`].
#[must_use]
pub const fn to_expansion_on_max(action: OnMaxAction) -> ExpansionOnMax {
    match action {
        OnMaxAction::Accept => ExpansionOnMax::Accept,
        OnMaxAction::Fail => ExpansionOnMax::Fail,
        OnMaxAction::Escalate => ExpansionOnMax::Escalate,
    }
}

/// Build an [`ExpansionRecord`] for a review loop's resolution.
#[must_use]
pub fn build_loop_expansion_record(
    program: &ExecutionProgram,
    loop_cfg: &ReviewLoop,
    state: &LoopRuntimeState,
    resolution: ExpansionResolution,
    quorum_unmet: Option<String>,
) -> ExpansionRecord {
    let op_coord = program.stages.len() + program.branch_routes.len() + state.loop_index;
    ExpansionRecord {
        operation: format!("loop:{}:{}", loop_cfg.worker_stage, state.loop_index),
        path: format!("#op/{op_coord}"),
        stage: loop_cfg.worker_stage.to_string(),
        resolution,
        members: state.members.clone(),
        verdicts: state.verdicts.clone(),
        quorum_unmet,
    }
}

/// Return the loop index if `stage_id` is the reviewer gate of a review loop.
#[must_use]
pub fn loop_index_for_reviewer(program: &ExecutionProgram, stage_id: &StageId) -> Option<usize> {
    program
        .review_loops
        .iter()
        .position(|l| l.reviewer_stage == stage_id.0)
}

/// Return the loop index if `stage_id` is any participant (body or reviewer) of a loop.
#[must_use]
pub fn loop_index_for_participant(program: &ExecutionProgram, stage_id: &StageId) -> Option<usize> {
    program.review_loops.iter().position(|l| {
        l.worker_stage == stage_id.0
            || l.reviewer_stage == stage_id.0
            || l.body_stages.iter().any(|b| b == stage_id)
    })
}

/// True iff any stage outside `loop_cfg` that transitively depends on the loop's
/// worker or reviewer completed after the loop resolved.
#[must_use]
pub fn downstream_ran_after_loop(
    program: &ExecutionProgram,
    snapshot: &DagSnapshot,
    loop_cfg: &ReviewLoop,
) -> bool {
    let worker_id = StageId(loop_cfg.worker_stage.clone());
    let reviewer_id = StageId(loop_cfg.reviewer_stage.clone());
    let body_set: BTreeSet<StageId> = loop_cfg.effective_body_stages().into_iter().collect();

    for (sid, stage_state) in &snapshot.stages {
        let id = StageId(sid.clone());
        if id == reviewer_id || body_set.contains(&id) {
            continue;
        }
        if stage_state.status != crate::stepper::state::StageRunStatus::Completed {
            continue;
        }
        let closure = program.dependency_closure(&id);
        if closure.contains(&worker_id) || closure.contains(&reviewer_id) {
            return true;
        }
    }
    false
}
