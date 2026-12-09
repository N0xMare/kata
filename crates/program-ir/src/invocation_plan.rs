//! Non-executing invocation-plan preview types derived from stage topology.
//!
//! Pure serializable data structures carried on the lowered
//! [`ExecutionProgram`](crate::execution_program::ExecutionProgram) and
//! invocation-plan preview surfaces. Derivation from a checked authoring
//! definition (`build_invocation_plan_preview`) stays in `kata-program`.

use std::collections::BTreeMap;

use kata_types::workflow::{MutationPolicy, StageId};
use serde::{Deserialize, Serialize};
use smol_str::SmolStr;

/// A whole-workflow preview of the invocation tree each stage would own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowInvocationPlanPreview {
    pub stages: BTreeMap<StageId, StageInvocationPlanPreview>,
}

/// The non-executing invocation shape for one stage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageInvocationPlanPreview {
    pub stage_id: StageId,
    pub stage_agent: SmolStr,
    pub topology_kind: SmolStr,
    pub root: InvocationRolePreview,
    pub children: Vec<InvocationRolePreview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fanout_limit: Option<u32>,
    pub dynamic_fanout: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_policy: Option<MutationPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_quorum: Option<ReviewQuorumPreview>,
    /// Always true: the plan is a preview. Future runtime execution should add a
    /// separate observed invocation graph rather than mutating this contract.
    pub preview_only: bool,
}

/// Role kind inside a stage-level invocation plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvocationRoleKind {
    Root,
    Worker,
    Reviewer,
    Stage,
}

/// One planned invocation role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationRolePreview {
    pub kind: InvocationRoleKind,
    pub role: SmolStr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<SmolStr>,
    pub required: bool,
}

/// Review quorum lowered into an inspectable form with reviewer counts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewQuorumPreview {
    pub required: u32,
    pub block_on_any_finding: bool,
    pub count_optional_reviewers: bool,
    pub block_on_optional_findings: bool,
    pub available_reviewers: u32,
    pub required_reviewers: u32,
    pub advisory_reviewers: u32,
}
