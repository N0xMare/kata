//! Live Execution Cockpit wire types for `/api/v1/executions/{id}/graph`,
//! `/api/v1/executions/{id}/timeline`, `/api/v1/executions/{id}/diff`, and
//! `event: escrow` SSE frames.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Real-time execution-scoped budget & gateway slice escrow telemetry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExecutionEscrowSummary {
    pub execution_id: String,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub ceiling_microdollars: Option<u64>,
    #[serde(default)]
    pub reserved_microdollars: u64,
    #[serde(default)]
    pub settled_microdollars: u64,
    #[serde(default)]
    pub remaining_microdollars: Option<u64>,
    #[serde(default)]
    pub burn_rate_microdollars_per_min: u64,
    #[serde(default)]
    pub active_slices: usize,
    #[serde(default)]
    pub token_ceiling: Option<u64>,
    #[serde(default)]
    pub tokens_reserved: u64,
    #[serde(default)]
    pub tokens_settled: u64,
    #[serde(default)]
    pub tokens_remaining: Option<u64>,
    #[serde(default)]
    pub frozen: bool,
    #[serde(default)]
    pub frozen_reason: Option<String>,
    #[serde(default)]
    pub scopes: Vec<EscrowScopeSnapshot>,
    #[serde(default)]
    pub slices: Vec<EscrowSliceSnapshot>,
}

/// One durable row from `gateway_budget_scopes`, projected for operators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EscrowScopeSnapshot {
    pub scope_id: String,
    #[serde(default)]
    pub ceiling_microdollars: Option<u64>,
    #[serde(default)]
    pub reserved_microdollars: u64,
    #[serde(default)]
    pub settled_microdollars: u64,
    #[serde(default)]
    pub remaining_microdollars: Option<u64>,
    #[serde(default)]
    pub token_ceiling: Option<u64>,
    #[serde(default)]
    pub tokens_reserved: u64,
    #[serde(default)]
    pub tokens_settled: u64,
    #[serde(default)]
    pub tokens_remaining: Option<u64>,
    #[serde(default)]
    pub frozen_reason: Option<String>,
}

/// One durable row from `gateway_slices`, projected for operators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EscrowSliceSnapshot {
    pub slice_id: String,
    pub attempt_id: String,
    pub stage_id: String,
    pub status: String,
    pub protocol: String,
    #[serde(default)]
    pub grant_cost_microdollars: Option<u64>,
    #[serde(default)]
    pub spent_cost_microdollars: u64,
    #[serde(default)]
    pub grant_tokens: Option<u64>,
    #[serde(default)]
    pub spent_tokens: u64,
    #[serde(default)]
    pub refill_count: u64,
    #[serde(default)]
    pub has_unknown_usage: bool,
}

/// One chronological entry in `GET /api/v1/executions/{id}/timeline`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CockpitTimelineEvent {
    #[serde(default)]
    pub seq: Option<i64>,
    pub at_ms: u64,
    pub kind: String,
    #[serde(default)]
    pub stage: Option<String>,
    #[serde(default)]
    pub attempt_id: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub tool_call_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
}

/// Bounded stage log tail + session summary for one stage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StageLogTail {
    pub stage: String,
    #[serde(default)]
    pub attempt_id: Option<String>,
    pub state: String,
    pub source: String,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub truncated: bool,
    #[serde(default)]
    pub byte_offset: Option<u64>,
    #[serde(default)]
    pub progress_dropped: u64,
    #[serde(default)]
    pub tool_calls: usize,
    #[serde(default)]
    pub model_calls: usize,
    #[serde(default)]
    pub session_events_dropped: u32,
    #[serde(default)]
    pub scratch_commits: usize,
    #[serde(default)]
    pub model_reported: Option<String>,
    #[serde(default)]
    pub stop_reason: Option<String>,
}

/// Response body of `GET /api/v1/executions/{id}/timeline`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExecutionTimelineResponse {
    pub execution_id: String,
    pub workflow_name: String,
    pub status: String,
    pub elapsed_ms: u64,
    pub escrow: ExecutionEscrowSummary,
    pub events: Vec<CockpitTimelineEvent>,
    pub stage_logs: Vec<StageLogTail>,
}

/// Response body of `GET /api/v1/executions/{id}/diff`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExecutionDiffResponse {
    pub execution_id: String,
    pub available: bool,
    #[serde(default)]
    pub unavailable_reason: Option<String>,
    #[serde(default)]
    pub base_commit: Option<String>,
    #[serde(default)]
    pub head_commit: Option<String>,
    #[serde(default)]
    pub parked_ref: Option<String>,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub diff: String,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub total_bytes: Option<usize>,
}

/// Compact workspace action availability embedded in `GET /api/v1/executions/{id}/graph`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[allow(clippy::struct_excessive_bools)]
pub struct GraphWorkspaceActions {
    pub has_candidate: bool,
    pub can_promote: bool,
    pub can_park: bool,
    pub parked: bool,
    #[serde(default)]
    pub parked_ref: Option<String>,
    pub promotion_status: String,
    #[serde(default)]
    pub promotion_blockers: Vec<String>,
    pub parking_status: String,
    #[serde(default)]
    pub parking_blockers: Vec<String>,
}

/// One node in `GET /api/v1/executions/{id}/graph`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub agent: String,
    pub state: String,
    pub iterations: usize,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub worker_id: Option<String>,
    #[serde(default)]
    pub attempt_id: Option<String>,
    #[serde(default)]
    pub live_preview: Option<String>,
    #[serde(default)]
    pub sandbox: Option<String>,
    #[serde(default)]
    pub approval_required: bool,
    #[serde(default)]
    pub in_loop: Option<String>,
}

/// One directed edge in `GET /api/v1/executions/{id}/graph`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
    #[serde(default)]
    pub label: Option<String>,
    pub active: bool,
    pub traversed_count: usize,
}

/// One review-loop summary in `GET /api/v1/executions/{id}/graph`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphLoop {
    pub id: String,
    pub worker_stage: String,
    pub reviewer_stage: String,
    pub current_iteration: usize,
    pub max_iterations: u32,
    pub active: bool,
}

/// Pending approval summary attached to `GET /api/v1/executions/{id}/graph`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphPendingApproval {
    pub assignment_id: String,
    pub stage_name: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Cluster + execution stage counts embedded in `GET /api/v1/executions/{id}/graph`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GraphStats {
    pub total_stages: usize,
    pub active_stages: usize,
    pub completed_stages: usize,
    pub failed_stages: usize,
    pub workers_alive: usize,
    pub slots_total: u32,
    pub active_assignments: u32,
}

/// Response body of `GET /api/v1/executions/{id}/graph`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExecutionGraph {
    pub execution_id: String,
    pub workflow_name: String,
    pub status: String,
    pub paused: bool,
    #[serde(default)]
    pub pause_reason: Option<String>,
    pub submitted_at_ms: u64,
    #[serde(default)]
    pub started_at_ms: Option<u64>,
    #[serde(default)]
    pub finished_at_ms: Option<u64>,
    pub elapsed_ms: u64,
    pub running_cost_micro_usd: u64,
    #[serde(default)]
    pub escrow: Option<ExecutionEscrowSummary>,
    #[serde(default)]
    pub workspace: Option<GraphWorkspaceActions>,
    #[serde(default)]
    pub error: Option<String>,
    pub is_cyclic: bool,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub loops: Vec<GraphLoop>,
    pub pending_approvals: Vec<GraphPendingApproval>,
    pub stats: GraphStats,
}
