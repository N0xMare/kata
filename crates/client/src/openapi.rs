//! Authoritative OpenAPI 3.1.0 + JSON Schema exporter for the `kata-api`
//! operator REST and SSE surface.
//!
//! This module is the single Rust source of truth for
//! `sdk/schema/kata-api.openapi.json`, from which `scripts/generate-sdks.py`
//! generates both the TypeScript SDK (`sdk/typescript/src/types.ts`) and the
//! Python SDK (`sdk/python/kata_sdk/types.py`).
//!
//! Every `kata-client` DTO (`ExecutionGraph`, `ExecutionTimelineResponse`,
//! `ExecutionDiffResponse`, `ExecutionEscrowSummary`, `VersionInfo`,
//! `SystemStatus`, etc.) and every `kata-op-contract` DTO (`CheckRequest`,
//! `CheckResponse`, `OpError`, `OpErrorCode`, etc.) derives `JsonSchema`
//! directly. Wire mirrors of `kata-types` structs are pinned by round-trip
//! serde parity tests against the real `kata-types` values so field drift is
//! rejected at test time.

use std::collections::BTreeMap;

use kata_op_contract::requests::CheckRequest;
use kata_op_contract::responses::{CheckDiagnostic, CheckResponse, StageCapsuleNetwork};
use kata_op_contract::{OpError, OpErrorCode};
use schemars::JsonSchema;
use schemars::r#gen::{SchemaGenerator, SchemaSettings};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::client::VersionInfo;
use crate::types::{
    AuditEntry, CockpitTimelineEvent, EscrowScopeSnapshot, EscrowSliceSnapshot,
    ExecutionDiffResponse, ExecutionEscrowSummary, ExecutionGraph, ExecutionTimelineResponse,
    GraphEdge, GraphLoop, GraphNode, GraphPendingApproval, GraphStats, GraphWorkspaceActions,
    StageLogTail, SystemStatus,
};

/// OpenAPI specification version emitted by [`openapi_document`].
pub const OPENAPI_VERSION: &str = "3.1.0";

/// Contract schema version embedded in `info.x-kata-schema-version`.
pub const KATA_API_SCHEMA_VERSION: u32 = 1;

// ---------------------------------------------------------------------------
// Wire schema types matching `kata-types` & `kata-api` REST handlers
// ---------------------------------------------------------------------------

/// Subsystem identifier in `GET /api/v1/health`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(rename = "SubsystemId")]
pub enum SubsystemIdSchema {
    Agent,
    Workflow,
    Storage,
    Vcs,
    Api,
    Core,
    WorkerPool,
}

/// Operational health of a single subsystem in `GET /api/v1/health`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
#[schemars(rename = "SubsystemHealth")]
pub enum SubsystemHealthSchema {
    Healthy,
    Degraded { since: u64, reason: String },
    Unavailable { since: u64, reason: String },
}

/// Response body of `GET /api/v1/health`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "HealthSnapshot")]
pub struct HealthSnapshotSchema {
    /// Unix millis of the last subsystem health report (`0` if none reported).
    pub last_updated_millis: u64,
    /// Per-subsystem health pairs sorted by subsystem identifier.
    pub subsystems: Vec<(SubsystemIdSchema, SubsystemHealthSchema)>,
}

/// Containment policy section of `GET /api/v1/deployment/facts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ContainmentConfig")]
pub struct ContainmentConfigSchema {
    pub require_contained_model_stages: bool,
}

/// Node-wide capsule budget ceilings in `GET /api/v1/deployment/facts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "NodeBudgetCeilings")]
pub struct NodeBudgetCeilingsSchema {
    pub output_bytes: u64,
    pub work_delta_bytes: u64,
    pub work_delta_entries: u32,
    pub capsule_memory_bytes: Option<u64>,
    pub capsule_process_count: Option<u32>,
}

/// Optional per-profile resource ceiling overrides in `GET /api/v1/deployment/facts`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ProfileResourceCeiling")]
pub struct ProfileResourceCeilingSchema {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_delta_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_delta_entries: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capsule_memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capsule_process_count: Option<u32>,
}

/// Exact `host:port` egress authority in `GET /api/v1/deployment/facts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "EgressAuthority")]
pub struct EgressAuthoritySchema {
    pub host: String,
    pub port: u16,
}

/// Self-verifying deployment facts snapshot served by `GET /api/v1/deployment/facts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "DeploymentFactsDocument")]
pub struct DeploymentFactsDocumentSchema {
    pub schema_version: u32,
    pub digest: String,
    pub containment: ContainmentConfigSchema,
    pub budget_ceilings: NodeBudgetCeilingsSchema,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profile_ceilings: BTreeMap<String, ProfileResourceCeilingSchema>,
    pub agents: BTreeMap<String, Value>,
    pub egress_allow: Vec<EgressAuthoritySchema>,
    #[serde(default)]
    pub environment_programs: Option<Vec<String>>,
}

/// Canonical self-verifying workflow source bundle accepted by `POST /api/v1/executions`
/// and `POST /api/v1/ops/check`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "SourceBundle")]
pub struct SourceBundleSchema {
    pub schema_version: u32,
    /// Canonical relative POSIX path of the root `.star` workflow inside `files`.
    pub entry: String,
    /// Every Starlark source file needed to compile `entry`, keyed by relative path.
    pub files: BTreeMap<String, String>,
    /// Mapping from `subworkflow(pack = "<name>")` pack name to relative file path.
    #[serde(default)]
    pub subworkflows: BTreeMap<String, String>,
    /// Per-file BLAKE3 content hashes (`kata.workflow.frontend_source.v1`) matching `files`.
    pub file_hashes: BTreeMap<String, String>,
    /// Optional expected compiled `ExecutionProgram::program_hash` (64 hex chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_program_hash: Option<String>,
    /// Canonical BLAKE3 self-verifying digest (`kata.source_bundle.v1\0`) over all fields.
    pub digest: String,
}

/// Side-channel external input row accepted on submission or `POST /api/v1/executions/{id}/external-inputs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ExternalInputAppendRequest")]
pub struct ExternalInputAppendRequestSchema {
    pub channel: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

/// Request body for `POST /api/v1/executions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "CreateExecutionRequest")]
pub struct CreateExecutionRequestSchema {
    pub source_bundle: SourceBundleSchema,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_inputs: Vec<ExternalInputAppendRequestSchema>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// Response body of `POST /api/v1/executions` (`202 Accepted`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "CreateExecutionResponse")]
pub struct CreateExecutionResponseSchema {
    pub id: String,
    pub status: String,
}

/// Operation envelope returned by `POST /api/v1/ops/check`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "CheckOpEnvelope")]
pub struct CheckOpEnvelopeSchema {
    pub op: String,
    pub schema_version: u32,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<CheckResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<OpError>,
}

/// Aggregate execution lifecycle status on `ExecutionRecord`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(rename = "ExecutionStatus")]
pub enum ExecutionStatusSchema {
    Pending,
    Running,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

/// Workflow-class identity embedded inside `ExecutionProgramIdentity`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "WorkflowClassIdentity")]
pub struct WorkflowClassIdentitySchema {
    pub schema_version: u32,
    pub id: String,
}

/// Checked execution-program identity attached to `ExecutionRecord`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ExecutionProgramIdentity")]
pub struct ExecutionProgramIdentitySchema {
    pub schema_version: u32,
    pub program_hash: String,
    pub workflow_class: WorkflowClassIdentitySchema,
}

/// Branch routing decision recorded on `ExecutionRecord.routing`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "RoutingDecision")]
pub struct RoutingDecisionSchema {
    pub condition: String,
    pub taken: String,
    pub not_taken: Vec<String>,
}

/// Capsule network posture (`offline` or `egress` with exact allowlist).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "posture", rename_all = "snake_case")]
#[schemars(rename = "CapsuleNetworkPosture")]
pub enum CapsuleNetworkPostureSchema {
    Offline,
    Egress { allowlist: Vec<String> },
}

/// Declared capsule network row attached to `ExecutionRecord.capsule_networks`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ExecutionStageCapsuleNetwork")]
pub struct ExecutionStageCapsuleNetworkSchema {
    pub stage: String,
    pub capsule_id: String,
    pub network: CapsuleNetworkPostureSchema,
}

/// Execution lifecycle record returned by `GET /api/v1/executions` and `GET /api/v1/executions/{id}`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ExecutionRecord")]
pub struct ExecutionRecordSchema {
    pub id: String,
    pub workflow_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_program: Option<ExecutionProgramIdentitySchema>,
    pub status: ExecutionStatusSchema,
    pub submitted_at_ms: u64,
    pub started_at_ms: Option<u64>,
    pub finished_at_ms: Option<u64>,
    pub worker_id: String,
    pub outputs: Option<BTreeMap<String, Value>>,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_reason: Option<String>,
    #[serde(default)]
    pub running_cost_micro_usd: u64,
    #[serde(default)]
    pub child_cost_micro_usd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metering: Option<Value>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_invocation_graph: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Value>,
    #[serde(default)]
    pub routing: Vec<RoutingDecisionSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Value>,
    #[serde(default)]
    pub capsule_networks: Vec<ExecutionStageCapsuleNetworkSchema>,
}

/// Capsule detail attached to a pending approval gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "PendingCapsuleGate")]
pub struct PendingCapsuleGateSchema {
    pub capsule_id: String,
    pub argv: Vec<String>,
    pub work_tree_artifact_id: String,
    pub environment_id: String,
    #[serde(default)]
    pub produces_files: Vec<String>,
    pub network: CapsuleNetworkPostureSchema,
}

/// Workspace-effect detail attached to a pending approval gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "PendingWorkspaceEffectGate")]
pub struct PendingWorkspaceEffectGateSchema {
    pub op: String,
    pub target: String,
    pub candidate_commit: String,
    pub candidate_tree_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forge_remote: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forge_base: Option<String>,
}

/// Bounded-expansion detail attached to a pending approval gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "PendingExpansionGate")]
pub struct PendingExpansionGateSchema {
    pub path: String,
    pub stage: String,
    pub maximum: u32,
    pub iterations: u32,
}

/// One parked assignment awaiting operator sign-off (`GET /api/v1/approvals`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "PendingApproval")]
pub struct PendingApprovalSchema {
    pub execution_id: String,
    pub assignment_id: String,
    pub stage_name: String,
    pub reason: String,
    pub awaiting_since_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capsule: Option<PendingCapsuleGateSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_effect: Option<PendingWorkspaceEffectGateSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expansion: Option<PendingExpansionGateSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Value>,
    #[serde(default)]
    pub params: Vec<Value>,
}

/// Request body for `POST /api/v1/executions/{id}/approve`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ApproveExecutionRequest")]
pub struct ApproveExecutionRequestSchema {
    pub assignment_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
}

/// Response body of `POST /api/v1/executions/{id}/approve`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ApproveExecutionResponse")]
pub struct ApproveExecutionResponseSchema {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steering_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance_digest: Option<String>,
}

/// Request body for `POST /api/v1/approvals/{gate_id}/approve`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ApproveGateRequest")]
pub struct ApproveGateRequestSchema {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
}

/// Response body of `POST /api/v1/approvals/{gate_id}/approve`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ApproveGateResponse")]
pub struct ApproveGateResponseSchema {
    pub status: String,
    pub execution_id: String,
    pub assignment_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steering_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance_digest: Option<String>,
}

/// Request body for `POST /api/v1/executions/{id}/steer`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "SteerExecutionRequest")]
pub struct SteerExecutionRequestSchema {
    pub guidance: String,
}

/// Response body of `POST /api/v1/executions/{id}/steer`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "SteerExecutionResponse")]
pub struct SteerExecutionResponseSchema {
    pub status: String,
    pub execution_id: String,
    pub attempt_id: String,
    pub seq: u64,
    pub guidance_bytes: u64,
    pub guidance_digest: String,
    pub delivered: bool,
}

/// Per-stage comparison summary inside `ExecutionComparisonItem`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ExecutionComparisonStageSummary")]
pub struct ExecutionComparisonStageSummarySchema {
    pub stage: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_reported: Option<String>,
    pub cost_micro_usd: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// One execution's comparison entry in `GET /api/v1/executions/compare`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ExecutionComparisonItem")]
pub struct ExecutionComparisonItemSchema {
    pub execution_id: String,
    pub workflow_name: String,
    pub status: ExecutionStatusSchema,
    pub submitted_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    pub stage_count: usize,
    pub completed_stages: usize,
    pub failed_stages: usize,
    pub cost_micro_usd: u64,
    pub gateway_settled_micro_usd: u64,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub total_cache_write_tokens: u64,
    pub total_tokens: u64,
    pub steering_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub stages: Vec<ExecutionComparisonStageSummarySchema>,
}

/// Per-stage output diff across compared executions.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ExecutionComparisonOutputDiff")]
pub struct ExecutionComparisonOutputDiffSchema {
    pub stage: String,
    pub identical: bool,
    pub values: BTreeMap<String, Value>,
}

/// Aggregate delta summary across compared executions.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ExecutionComparisonDelta")]
pub struct ExecutionComparisonDeltaSchema {
    pub baseline_execution_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fastest_execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slowest_execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_spread_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lowest_cost_execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest_cost_execution_id: Option<String>,
    pub cost_spread_micro_usd: u64,
    pub token_spread: u64,
    pub all_same_status: bool,
    #[serde(default)]
    pub differing_output_stages: Vec<String>,
    #[serde(default)]
    pub output_diffs: Vec<ExecutionComparisonOutputDiffSchema>,
}

/// Response body of `GET /api/v1/executions/compare`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ExecutionComparisonResponse")]
pub struct ExecutionComparisonResponseSchema {
    pub executions: Vec<ExecutionComparisonItemSchema>,
    pub delta: ExecutionComparisonDeltaSchema,
}

/// Request body for `POST /api/v1/executions/{id}/reject`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "RejectExecutionRequest")]
pub struct RejectExecutionRequestSchema {
    pub assignment_id: String,
    pub reason: String,
}

/// Response body of `POST /api/v1/executions/{id}/reject`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "RejectExecutionResponse")]
pub struct RejectExecutionResponseSchema {
    pub status: String,
}

/// Optional request body for `POST /api/v1/executions/{id}/cancel`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "CancelExecutionRequest")]
pub struct CancelExecutionRequestSchema {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response body of `POST /api/v1/executions/{id}/cancel`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "CancelExecutionResponse")]
pub struct CancelExecutionResponseSchema {
    pub status: String,
    pub assignments_asked_to_stop: usize,
    pub main_side_settled: usize,
    pub child_executions_cancelled: usize,
}

/// Optional request body for `POST /api/v1/executions/{id}/pause`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "PauseExecutionRequest")]
pub struct PauseExecutionRequestSchema {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response body of `POST /api/v1/executions/{id}/pause`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "PauseExecutionResponse")]
pub struct PauseExecutionResponseSchema {
    pub status: String,
    pub paused: bool,
    pub already_paused: bool,
}

/// Response body of `POST /api/v1/executions/{id}/resume`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ResumeExecutionResponse")]
pub struct ResumeExecutionResponseSchema {
    pub status: String,
    pub resumed: bool,
}

/// Response body of `POST /api/v1/executions/{id}/promote`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "PromoteExecutionResponse")]
pub struct PromoteExecutionResponseSchema {
    pub status: String,
}

/// Optional request body for `POST /api/v1/executions/{id}/park`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ParkExecutionRequest")]
pub struct ParkExecutionRequestSchema {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_name: Option<String>,
}

/// Workspace identity provenance attached to `ParkedExecution`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "ExecutionWorkspaceIdentity")]
pub struct ExecutionWorkspaceIdentitySchema {
    pub schema_version: u32,
    pub execution_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_name: Option<String>,
    pub backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
}

/// Response body of `POST /api/v1/executions/{id}/park`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ParkedExecution")]
pub struct ParkedExecutionSchema {
    pub status: String,
    pub parked_ref: String,
    pub commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<ExecutionWorkspaceIdentitySchema>,
}

/// Read-only snapshot of one registered worker (`GET /api/v1/workers`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "WorkerSnapshot")]
pub struct WorkerSnapshotSchema {
    pub id: String,
    pub transport: String,
    pub capabilities: Vec<String>,
    pub alive: bool,
    pub active_assignment_count: u32,
    pub slots: u32,
}

/// Tagged assignment lifecycle status carried inside SSE `LedgerEvent` frames.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[schemars(rename = "AssignmentStatus")]
pub enum AssignmentStatusSchema {
    Pending,
    AwaitingApproval {
        worker_id: Option<String>,
        reason: String,
    },
    AwaitingChildCompletion {
        child_execution_id: String,
        reason: String,
    },
    Dispatched {
        worker_id: String,
    },
    Running {
        worker_id: String,
    },
    Completed {
        worker_id: Option<String>,
    },
    Failed {
        worker_id: Option<String>,
        reason: String,
    },
    Cancelled {
        worker_id: Option<String>,
        reason: String,
    },
    Orphaned {
        prev_worker: Option<String>,
        reason: String,
    },
    Stalled {
        worker_id: String,
        last_heartbeat_at_ms: u64,
        stalled_for_secs: u64,
    },
}

/// Payload of `event: ledger` SSE frames from `GET /api/v1/events`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "LedgerEvent")]
pub struct LedgerEventSchema {
    pub execution_id: String,
    pub assignment_id: String,
    pub stage_name: String,
    pub new_status: AssignmentStatusSchema,
    pub output: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_charge: Option<Value>,
}

/// Payload of `event: progress` SSE frames from `GET /api/v1/events`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ProgressEvent")]
pub struct ProgressEventSchema {
    pub execution_id: String,
    pub assignment_id: String,
    pub stage_name: String,
    pub byte_offset: u64,
    pub preview: String,
    #[serde(default)]
    pub dropped: u64,
    pub at_ms: u64,
}

/// Typed Server-Sent Event frame emitted by `GET /api/v1/events`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "event", rename_all = "snake_case")]
#[schemars(rename = "SseEventFrame")]
pub enum SseEventFrameSchema {
    Ledger {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
        data: LedgerEventSchema,
    },
    Progress {
        data: ProgressEventSchema,
    },
    ProgressLagged {
        data: bool,
    },
    Escrow {
        data: ExecutionEscrowSummary,
    },
    Error {
        data: String,
    },
}

/// Error body emitted by REST endpoints on 4xx/5xx responses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(rename = "ApiErrorBody")]
pub struct ApiErrorBodySchema {
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_values: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

// ---------------------------------------------------------------------------
// OpenAPI 3.1.0 document builder
// ---------------------------------------------------------------------------

fn register_schema<T: JsonSchema>(schemas: &mut BTreeMap<String, Value>, name: &str) {
    let mut settings = SchemaSettings::draft2019_09();
    "#/components/schemas/".clone_into(&mut settings.definitions_path);
    settings.option_nullable = false;
    settings.option_add_null_type = true;
    let generator = SchemaGenerator::new(settings);
    let root = generator.into_root_schema_for::<T>();

    for (def_name, def_schema) in root.definitions {
        let mut value =
            serde_json::to_value(def_schema).expect("schemars definition always serializes");
        normalize_schema_value(&mut value);
        schemas.entry(def_name).or_insert(value);
    }

    let mut body =
        serde_json::to_value(root.schema).expect("schemars root schema always serializes");
    normalize_schema_value(&mut body);
    schemas.insert(name.to_owned(), body);
}

fn normalize_schema_value(value: &mut Value) {
    if let Value::Object(map) = value {
        map.remove("$schema");
        for child in map.values_mut() {
            normalize_schema_value(child);
        }
    } else if let Value::Array(items) = value {
        for item in items {
            normalize_schema_value(item);
        }
    }
}

fn ref_schema(name: &str) -> Value {
    json!({ "$ref": format!("#/components/schemas/{name}") })
}

fn json_content(schema: Value) -> Value {
    json!({
        "application/json": {
            "schema": schema,
        }
    })
}

fn error_response(description: &str) -> Value {
    json!({
        "description": description,
        "content": json_content(ref_schema("ApiErrorBody")),
    })
}

fn query_param(name: &str, schema_type: &str, description: &str) -> Value {
    json!({
        "name": name,
        "in": "query",
        "required": false,
        "description": description,
        "schema": { "type": schema_type },
    })
}

fn path_id_param() -> Value {
    json!({
        "name": "id",
        "in": "path",
        "required": true,
        "description": "Execution ULID.",
        "schema": { "type": "string" },
    })
}

fn collect_component_schemas() -> BTreeMap<String, Value> {
    let mut schemas = BTreeMap::new();

    // Health, system, build & deployment metadata
    register_schema::<SubsystemIdSchema>(&mut schemas, "SubsystemId");
    register_schema::<SubsystemHealthSchema>(&mut schemas, "SubsystemHealth");
    register_schema::<HealthSnapshotSchema>(&mut schemas, "HealthSnapshot");
    register_schema::<SystemStatus>(&mut schemas, "SystemStatus");
    register_schema::<VersionInfo>(&mut schemas, "VersionInfo");
    register_schema::<ContainmentConfigSchema>(&mut schemas, "ContainmentConfig");
    register_schema::<NodeBudgetCeilingsSchema>(&mut schemas, "NodeBudgetCeilings");
    register_schema::<ProfileResourceCeilingSchema>(&mut schemas, "ProfileResourceCeiling");
    register_schema::<EgressAuthoritySchema>(&mut schemas, "EgressAuthority");
    register_schema::<DeploymentFactsDocumentSchema>(&mut schemas, "DeploymentFactsDocument");

    // Workflow check & checked SourceBundle submit
    register_schema::<SourceBundleSchema>(&mut schemas, "SourceBundle");
    register_schema::<ExternalInputAppendRequestSchema>(&mut schemas, "ExternalInputAppendRequest");
    register_schema::<CreateExecutionRequestSchema>(&mut schemas, "CreateExecutionRequest");
    register_schema::<CreateExecutionResponseSchema>(&mut schemas, "CreateExecutionResponse");
    register_schema::<CheckRequest>(&mut schemas, "CheckRequest");
    register_schema::<CheckDiagnostic>(&mut schemas, "CheckDiagnostic");
    register_schema::<StageCapsuleNetwork>(&mut schemas, "StageCapsuleNetwork");
    register_schema::<CheckResponse>(&mut schemas, "CheckResponse");
    register_schema::<OpErrorCode>(&mut schemas, "OpErrorCode");
    register_schema::<OpError>(&mut schemas, "OpError");
    register_schema::<CheckOpEnvelopeSchema>(&mut schemas, "CheckOpEnvelope");

    // Execution records & lifecycle controls
    register_schema::<ExecutionStatusSchema>(&mut schemas, "ExecutionStatus");
    register_schema::<WorkflowClassIdentitySchema>(&mut schemas, "WorkflowClassIdentity");
    register_schema::<ExecutionProgramIdentitySchema>(&mut schemas, "ExecutionProgramIdentity");
    register_schema::<RoutingDecisionSchema>(&mut schemas, "RoutingDecision");
    register_schema::<CapsuleNetworkPostureSchema>(&mut schemas, "CapsuleNetworkPosture");
    register_schema::<ExecutionStageCapsuleNetworkSchema>(
        &mut schemas,
        "ExecutionStageCapsuleNetwork",
    );
    register_schema::<ExecutionRecordSchema>(&mut schemas, "ExecutionRecord");
    register_schema::<CancelExecutionRequestSchema>(&mut schemas, "CancelExecutionRequest");
    register_schema::<CancelExecutionResponseSchema>(&mut schemas, "CancelExecutionResponse");
    register_schema::<PauseExecutionRequestSchema>(&mut schemas, "PauseExecutionRequest");
    register_schema::<PauseExecutionResponseSchema>(&mut schemas, "PauseExecutionResponse");
    register_schema::<ResumeExecutionResponseSchema>(&mut schemas, "ResumeExecutionResponse");

    // Wave 2 Live Execution Cockpit DTOs (direct kata-client types)
    register_schema::<EscrowScopeSnapshot>(&mut schemas, "EscrowScopeSnapshot");
    register_schema::<EscrowSliceSnapshot>(&mut schemas, "EscrowSliceSnapshot");
    register_schema::<ExecutionEscrowSummary>(&mut schemas, "ExecutionEscrowSummary");
    register_schema::<GraphWorkspaceActions>(&mut schemas, "GraphWorkspaceActions");
    register_schema::<GraphNode>(&mut schemas, "GraphNode");
    register_schema::<GraphEdge>(&mut schemas, "GraphEdge");
    register_schema::<GraphLoop>(&mut schemas, "GraphLoop");
    register_schema::<GraphPendingApproval>(&mut schemas, "GraphPendingApproval");
    register_schema::<GraphStats>(&mut schemas, "GraphStats");
    register_schema::<ExecutionGraph>(&mut schemas, "ExecutionGraph");
    register_schema::<CockpitTimelineEvent>(&mut schemas, "CockpitTimelineEvent");
    register_schema::<StageLogTail>(&mut schemas, "StageLogTail");
    register_schema::<ExecutionTimelineResponse>(&mut schemas, "ExecutionTimelineResponse");
    register_schema::<ExecutionDiffResponse>(&mut schemas, "ExecutionDiffResponse");
    register_schema::<ExecutionComparisonStageSummarySchema>(
        &mut schemas,
        "ExecutionComparisonStageSummary",
    );
    register_schema::<ExecutionComparisonItemSchema>(&mut schemas, "ExecutionComparisonItem");
    register_schema::<ExecutionComparisonOutputDiffSchema>(
        &mut schemas,
        "ExecutionComparisonOutputDiff",
    );
    register_schema::<ExecutionComparisonDeltaSchema>(&mut schemas, "ExecutionComparisonDelta");
    register_schema::<ExecutionComparisonResponseSchema>(
        &mut schemas,
        "ExecutionComparisonResponse",
    );

    // Approvals, steering & workspace landing actions
    register_schema::<PendingCapsuleGateSchema>(&mut schemas, "PendingCapsuleGate");
    register_schema::<PendingWorkspaceEffectGateSchema>(&mut schemas, "PendingWorkspaceEffectGate");
    register_schema::<PendingExpansionGateSchema>(&mut schemas, "PendingExpansionGate");
    register_schema::<PendingApprovalSchema>(&mut schemas, "PendingApproval");
    register_schema::<ApproveExecutionRequestSchema>(&mut schemas, "ApproveExecutionRequest");
    register_schema::<ApproveExecutionResponseSchema>(&mut schemas, "ApproveExecutionResponse");
    register_schema::<ApproveGateRequestSchema>(&mut schemas, "ApproveGateRequest");
    register_schema::<ApproveGateResponseSchema>(&mut schemas, "ApproveGateResponse");
    register_schema::<SteerExecutionRequestSchema>(&mut schemas, "SteerExecutionRequest");
    register_schema::<SteerExecutionResponseSchema>(&mut schemas, "SteerExecutionResponse");
    register_schema::<RejectExecutionRequestSchema>(&mut schemas, "RejectExecutionRequest");
    register_schema::<RejectExecutionResponseSchema>(&mut schemas, "RejectExecutionResponse");
    register_schema::<PromoteExecutionResponseSchema>(&mut schemas, "PromoteExecutionResponse");
    register_schema::<ParkExecutionRequestSchema>(&mut schemas, "ParkExecutionRequest");
    register_schema::<ExecutionWorkspaceIdentitySchema>(&mut schemas, "ExecutionWorkspaceIdentity");
    register_schema::<ParkedExecutionSchema>(&mut schemas, "ParkedExecution");

    // Workers, audit log & SSE live event stream
    register_schema::<AuditEntry>(&mut schemas, "AuditEntry");
    register_schema::<WorkerSnapshotSchema>(&mut schemas, "WorkerSnapshot");
    register_schema::<AssignmentStatusSchema>(&mut schemas, "AssignmentStatus");
    register_schema::<LedgerEventSchema>(&mut schemas, "LedgerEvent");
    register_schema::<ProgressEventSchema>(&mut schemas, "ProgressEvent");
    register_schema::<SseEventFrameSchema>(&mut schemas, "SseEventFrame");
    register_schema::<ApiErrorBodySchema>(&mut schemas, "ApiErrorBody");

    schemas
}

fn add_meta_paths(paths: &mut Map<String, Value>) {
    paths.insert(
        "/api/v1/health".to_owned(),
        json!({
            "get": {
                "operationId": "getHealth",
                "summary": "Subsystem health snapshot (unauthenticated).",
                "security": [],
                "responses": {
                    "200": {
                        "description": "All subsystems healthy or degraded.",
                        "content": json_content(ref_schema("HealthSnapshot")),
                    },
                    "503": {
                        "description": "One or more subsystems unavailable.",
                        "content": json_content(ref_schema("HealthSnapshot")),
                    },
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/system/status".to_owned(),
        json!({
            "get": {
                "operationId": "getSystemStatus",
                "summary": "Node identity, readiness, and uptime snapshot.",
                "responses": {
                    "200": {
                        "description": "System status snapshot.",
                        "content": json_content(ref_schema("SystemStatus")),
                    },
                    "401": error_response("Unauthorized."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/version".to_owned(),
        json!({
            "get": {
                "operationId": "getVersion",
                "summary": "Running daemon build provenance and release digest.",
                "responses": {
                    "200": {
                        "description": "Daemon build provenance.",
                        "content": json_content(ref_schema("VersionInfo")),
                    },
                    "401": error_response("Unauthorized."),
                    "503": error_response("Version info not wired."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/deployment/facts".to_owned(),
        json!({
            "get": {
                "operationId": "getDeploymentFacts",
                "summary": "Self-verifying deployment admission facts snapshot.",
                "responses": {
                    "200": {
                        "description": "Deployment facts document.",
                        "content": json_content(ref_schema("DeploymentFactsDocument")),
                    },
                    "401": error_response("Unauthorized."),
                    "503": error_response("Deployment facts not wired."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/ops/check".to_owned(),
        json!({
            "post": {
                "operationId": "checkWorkflow",
                "summary": "Compile and statically verify a canonical SourceBundle via the confined eval-child.",
                "requestBody": {
                    "required": true,
                    "content": json_content(ref_schema("CheckRequest")),
                },
                "responses": {
                    "200": {
                        "description": "Check operation envelope.",
                        "content": json_content(ref_schema("CheckOpEnvelope")),
                    },
                    "401": error_response("Unauthorized."),
                },
            }
        }),
    );
}

fn add_execution_paths(paths: &mut Map<String, Value>) {
    paths.insert(
        "/api/v1/executions".to_owned(),
        json!({
            "get": {
                "operationId": "listExecutions",
                "summary": "List executions with optional status filter and pagination.",
                "parameters": [
                    query_param("limit", "integer", "Maximum number of executions to return."),
                    query_param("offset", "integer", "Number of executions to skip."),
                    query_param("status", "string", "Comma-separated lifecycle status tags."),
                ],
                "responses": {
                    "200": {
                        "description": "Execution records.",
                        "content": json_content(json!({
                            "type": "array",
                            "items": ref_schema("ExecutionRecord"),
                        })),
                    },
                    "400": error_response("Unknown status filter tag."),
                    "401": error_response("Unauthorized."),
                },
            },
            "post": {
                "operationId": "submitWorkflow",
                "summary": "Submit a canonical self-verifying SourceBundle for execution.",
                "requestBody": {
                    "required": true,
                    "content": json_content(ref_schema("CreateExecutionRequest")),
                },
                "responses": {
                    "202": {
                        "description": "Execution admitted.",
                        "content": json_content(ref_schema("CreateExecutionResponse")),
                    },
                    "400": error_response("Invalid bundle, params, target, or workflow compile failure."),
                    "401": error_response("Unauthorized."),
                    "503": error_response("Executor or eval-child unavailable."),
                },
            },
        }),
    );

    paths.insert(
        "/api/v1/executions/compare".to_owned(),
        json!({
            "get": {
                "operationId": "compareExecutions",
                "summary": "Compare 2..=16 unique executions side-by-side (status, duration, cost, tokens, stage outputs).",
                "parameters": [
                    {
                        "name": "ids",
                        "in": "query",
                        "required": true,
                        "description": "Comma-separated list of 2..=16 unique execution ULIDs.",
                        "schema": { "type": "string" },
                    },
                ],
                "responses": {
                    "200": {
                        "description": "Side-by-side execution comparison.",
                        "content": json_content(ref_schema("ExecutionComparisonResponse")),
                    },
                    "400": error_response("Invalid, duplicate, or out-of-range execution ids."),
                    "401": error_response("Unauthorized."),
                    "404": error_response("One or more executions not found."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/executions/{id}".to_owned(),
        json!({
            "get": {
                "operationId": "getExecution",
                "summary": "Fetch a single execution record.",
                "parameters": [path_id_param()],
                "responses": {
                    "200": {
                        "description": "Execution record.",
                        "content": json_content(ref_schema("ExecutionRecord")),
                    },
                    "401": error_response("Unauthorized."),
                    "404": error_response("Execution not found."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/executions/{id}/graph".to_owned(),
        json!({
            "get": {
                "operationId": "getExecutionGraph",
                "summary": "Live DAG + cyclic loop topology, escrow telemetry, and workspace action readiness.",
                "parameters": [path_id_param()],
                "responses": {
                    "200": {
                        "description": "Live execution graph.",
                        "content": json_content(ref_schema("ExecutionGraph")),
                    },
                    "400": error_response("Malformed execution id."),
                    "401": error_response("Unauthorized."),
                    "404": error_response("Execution not found."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/executions/{id}/timeline".to_owned(),
        json!({
            "get": {
                "operationId": "getExecutionTimeline",
                "summary": "Structured stage transitions, decoded session evidence, bounded log tails, and escrow metrics.",
                "parameters": [
                    path_id_param(),
                    query_param("stage", "string", "Filter events and logs to one stage."),
                    query_param("max_log_bytes", "integer", "Bounded tail length per stage log."),
                    query_param("limit", "integer", "Maximum timeline events to return."),
                ],
                "responses": {
                    "200": {
                        "description": "Execution timeline.",
                        "content": json_content(ref_schema("ExecutionTimelineResponse")),
                    },
                    "400": error_response("Invalid query bounds or execution id."),
                    "401": error_response("Unauthorized."),
                    "404": error_response("Execution not found."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/executions/{id}/diff".to_owned(),
        json!({
            "get": {
                "operationId": "getExecutionDiff",
                "summary": "Bounded unified candidate workspace diff against execution base commit.",
                "parameters": [
                    path_id_param(),
                    query_param("path", "string", "Repo-relative path filter."),
                    query_param("max_bytes", "integer", "Maximum diff bytes returned."),
                ],
                "responses": {
                    "200": {
                        "description": "Candidate diff response.",
                        "content": json_content(ref_schema("ExecutionDiffResponse")),
                    },
                    "400": error_response("Invalid path filter, max_bytes, or execution id."),
                    "401": error_response("Unauthorized."),
                    "404": error_response("Execution not found."),
                },
            }
        }),
    );
}

fn add_control_and_stream_paths(paths: &mut Map<String, Value>) {
    paths.insert(
        "/api/v1/executions/{id}/approve".to_owned(),
        json!({
            "post": {
                "operationId": "approveExecution",
                "summary": "Approve a parked human-approval gate (requires Operator scope).",
                "parameters": [path_id_param()],
                "requestBody": {
                    "required": true,
                    "content": json_content(ref_schema("ApproveExecutionRequest")),
                },
                "responses": {
                    "200": {
                        "description": "Gate approved.",
                        "content": json_content(ref_schema("ApproveExecutionResponse")),
                    },
                    "401": error_response("Unauthorized."),
                    "403": error_response("Insufficient token scope."),
                    "409": error_response("Gate conflict."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/executions/{id}/reject".to_owned(),
        json!({
            "post": {
                "operationId": "rejectExecution",
                "summary": "Reject a parked human-approval gate (requires Operator scope).",
                "parameters": [path_id_param()],
                "requestBody": {
                    "required": true,
                    "content": json_content(ref_schema("RejectExecutionRequest")),
                },
                "responses": {
                    "200": {
                        "description": "Gate rejected.",
                        "content": json_content(ref_schema("RejectExecutionResponse")),
                    },
                    "401": error_response("Unauthorized."),
                    "403": error_response("Insufficient token scope."),
                    "409": error_response("Gate conflict."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/executions/{id}/steer".to_owned(),
        json!({
            "post": {
                "operationId": "steerExecution",
                "summary": "Durably record bounded live steering guidance (<= 16 KiB) and route it to the active interactive agent attempt (requires Operator scope).",
                "parameters": [path_id_param()],
                "requestBody": {
                    "required": true,
                    "content": json_content(ref_schema("SteerExecutionRequest")),
                },
                "responses": {
                    "200": {
                        "description": "Steering recorded and routed.",
                        "content": json_content(ref_schema("SteerExecutionResponse")),
                    },
                    "400": error_response("Invalid execution id or guidance exceeds 16 KiB / NUL / empty."),
                    "401": error_response("Unauthorized."),
                    "403": error_response("Insufficient token scope."),
                    "404": error_response("Execution not found."),
                    "409": error_response("Execution has no active interactive agent attempt."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/executions/{id}/cancel".to_owned(),
        json!({
            "post": {
                "operationId": "cancelExecution",
                "summary": "Request cancellation of an in-flight execution.",
                "parameters": [path_id_param()],
                "requestBody": {
                    "required": false,
                    "content": json_content(ref_schema("CancelExecutionRequest")),
                },
                "responses": {
                    "200": {
                        "description": "Cancellation requested.",
                        "content": json_content(ref_schema("CancelExecutionResponse")),
                    },
                    "401": error_response("Unauthorized."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/executions/{id}/pause".to_owned(),
        json!({
            "post": {
                "operationId": "pauseExecution",
                "summary": "Durably pause an execution at its next stage boundary.",
                "parameters": [path_id_param()],
                "requestBody": {
                    "required": false,
                    "content": json_content(ref_schema("PauseExecutionRequest")),
                },
                "responses": {
                    "200": {
                        "description": "Pause latched.",
                        "content": json_content(ref_schema("PauseExecutionResponse")),
                    },
                    "401": error_response("Unauthorized."),
                    "404": error_response("Execution not found."),
                    "409": error_response("Execution already terminal."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/executions/{id}/resume".to_owned(),
        json!({
            "post": {
                "operationId": "resumeExecution",
                "summary": "Clear a durable pause latch on an execution.",
                "parameters": [path_id_param()],
                "responses": {
                    "200": {
                        "description": "Execution resumed.",
                        "content": json_content(ref_schema("ResumeExecutionResponse")),
                    },
                    "401": error_response("Unauthorized."),
                    "404": error_response("Execution not found."),
                    "409": error_response("Execution already terminal."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/executions/{id}/promote".to_owned(),
        json!({
            "post": {
                "operationId": "promoteExecution",
                "summary": "Fast-forward trunk from a validated isolated execution candidate (requires Operator scope).",
                "parameters": [path_id_param()],
                "responses": {
                    "200": {
                        "description": "Candidate promoted.",
                        "content": json_content(ref_schema("PromoteExecutionResponse")),
                    },
                    "401": error_response("Unauthorized."),
                    "403": error_response("Insufficient token scope."),
                    "404": error_response("Execution or workspace not found."),
                    "409": error_response("Target trunk conflict."),
                    "412": error_response("Validation precondition failed."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/executions/{id}/park".to_owned(),
        json!({
            "post": {
                "operationId": "parkExecution",
                "summary": "Snapshot an isolated candidate commit under refs/heads/parked/... (requires Operator scope).",
                "parameters": [path_id_param()],
                "requestBody": {
                    "required": false,
                    "content": json_content(ref_schema("ParkExecutionRequest")),
                },
                "responses": {
                    "200": {
                        "description": "Candidate parked.",
                        "content": json_content(ref_schema("ParkedExecution")),
                    },
                    "401": error_response("Unauthorized."),
                    "403": error_response("Insufficient token scope."),
                    "404": error_response("Execution or workspace not found."),
                    "412": error_response("Precondition failed."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/approvals".to_owned(),
        json!({
            "get": {
                "operationId": "listApprovals",
                "summary": "List all parked assignments currently awaiting operator approval.",
                "responses": {
                    "200": {
                        "description": "Pending approval gates.",
                        "content": json_content(json!({
                            "type": "array",
                            "items": ref_schema("PendingApproval"),
                        })),
                    },
                    "401": error_response("Unauthorized."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/approvals/{gate_id}/approve".to_owned(),
        json!({
            "post": {
                "operationId": "approveGate",
                "summary": "Approve a parked approval gate by gate ULID with optional bounded operator guidance (requires Operator scope).",
                "parameters": [
                    {
                        "name": "gate_id",
                        "in": "path",
                        "required": true,
                        "description": "Approval gate / assignment ULID.",
                        "schema": { "type": "string" },
                    },
                ],
                "requestBody": {
                    "required": false,
                    "content": json_content(ref_schema("ApproveGateRequest")),
                },
                "responses": {
                    "200": {
                        "description": "Gate approved.",
                        "content": json_content(ref_schema("ApproveGateResponse")),
                    },
                    "400": error_response("Invalid gate id or guidance exceeds 16 KiB / NUL / empty."),
                    "401": error_response("Unauthorized."),
                    "403": error_response("Insufficient token scope."),
                    "404": error_response("Approval gate not found."),
                    "409": error_response("Gate conflict."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/workers".to_owned(),
        json!({
            "get": {
                "operationId": "listWorkers",
                "summary": "List registered worker nodes and live slot utilization.",
                "responses": {
                    "200": {
                        "description": "Worker inventory.",
                        "content": json_content(json!({
                            "type": "array",
                            "items": ref_schema("WorkerSnapshot"),
                        })),
                    },
                    "401": error_response("Unauthorized."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/audit".to_owned(),
        json!({
            "get": {
                "operationId": "listAudit",
                "summary": "List durable API authorization and mutation audit log entries (requires Admin scope).",
                "parameters": [
                    query_param("principal", "string", "Filter by authenticated principal label."),
                    query_param("method", "string", "Filter by HTTP method (case-insensitive)."),
                    query_param("since_ms", "integer", "Return entries recorded at or after Unix millis."),
                    query_param("limit", "integer", "Maximum number of rows to return (default 100, max 500)."),
                    query_param("offset", "integer", "Number of rows to skip."),
                ],
                "responses": {
                    "200": {
                        "description": "Audit log entries in newest-first order.",
                        "content": json_content(json!({
                            "type": "array",
                            "items": ref_schema("AuditEntry"),
                        })),
                    },
                    "401": error_response("Unauthorized."),
                    "403": error_response("Admin scope required."),
                },
            }
        }),
    );

    paths.insert(
        "/api/v1/events".to_owned(),
        json!({
            "get": {
                "operationId": "streamEvents",
                "summary": "Server-Sent Events stream of ledger transitions, live progress, and cockpit escrow snapshots.",
                "parameters": [
                    query_param("execution_id", "string", "Restrict frames to one execution ULID."),
                    query_param("status", "string", "Comma-separated AssignmentStatus kind filter."),
                    query_param("since", "integer", "Resume after durable delivery sequence number."),
                    query_param("cockpit", "boolean", "Merge periodic event: escrow frames for execution_id."),
                ],
                "responses": {
                    "200": {
                        "description": "Server-Sent Event stream.",
                        "content": {
                            "text/event-stream": {
                                "schema": ref_schema("SseEventFrame"),
                            }
                        },
                    },
                    "400": error_response("Invalid status filter or execution_id."),
                    "401": error_response("Unauthorized."),
                    "416": error_response("Requested cursor exceeds current delivery head."),
                },
            }
        }),
    );
}

/// Build the authoritative OpenAPI 3.1.0 + JSON Schema document for `kata-api`.
#[must_use]
pub fn openapi_document() -> Value {
    let schemas = collect_component_schemas();
    let mut paths = Map::new();
    add_meta_paths(&mut paths);
    add_execution_paths(&mut paths);
    add_control_and_stream_paths(&mut paths);

    json!({
        "openapi": OPENAPI_VERSION,
        "info": {
            "title": "kata-api",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Authoritative operator REST and SSE schema for kata-control / kata-api.",
            "x-kata-schema-version": KATA_API_SCHEMA_VERSION,
        },
        "security": [
            { "bearerAuth": [] }
        ],
        "paths": Value::Object(paths),
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "kata-ed25519-token",
                    "description": "Scoped Ed25519-signed API bearer token (Viewer / Submitter / Operator / Admin).",
                }
            },
            "schemas": schemas,
        },
    })
}

/// Serialize [`openapi_document`] as canonical deterministic pretty JSON with a
/// single trailing newline (matches `sdk/schema/kata-api.openapi.json` byte-for-byte).
#[must_use]
pub fn openapi_document_json() -> String {
    let doc = openapi_document();
    let mut text = serde_json::to_string_pretty(&doc).expect("OpenAPI document always serializes");
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use kata_types::approval::{
        PendingApproval, PendingCapsuleGate, PendingExpansionGate, PendingWorkspaceEffectGate,
    };
    use kata_types::bundle::SourceBundle;
    use kata_types::config::{AgentBackendConfig, AgentCredentialDecl, ContainmentConfig};
    use kata_types::deployment_facts::DeploymentFacts;
    use kata_types::execution::{
        ExecutionProgramIdentity, ExecutionRecord, ExecutionStatus, ExecutionWorkspaceIdentity,
        ParkedExecution, RoutingDecision, StageCapsuleNetwork as RecordStageCapsuleNetwork,
        WorkflowClassIdentity,
    };
    use kata_types::execution_contract::{CapsuleNetworkPosture, EgressAuthority};
    use kata_types::health::{HealthSnapshot, SubsystemHealth, SubsystemId};
    use kata_types::ledger::{AssignmentStatus, LedgerEvent, ProgressEvent};
    use kata_types::node_profile::{DEFAULT_NODE_BUDGET_CEILINGS, NodeBudgetCeilings};
    use kata_types::primitives::ContentHash;
    use kata_types::worker::WorkerSnapshot;
    use smol_str::SmolStr;
    use ulid::Ulid;

    use super::*;

    #[test]
    fn committed_openapi_schema_matches_rust_exporter_byte_for_byte() {
        let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("crates/client sits two levels beneath repo root");
        let schema_path = workspace_root.join("sdk/schema/kata-api.openapi.json");
        let committed = std::fs::read_to_string(&schema_path).unwrap_or_else(|err| {
            panic!(
                "failed to read {}: {err} (regenerate with `cargo run -q -p kata-client --example export_openapi > sdk/schema/kata-api.openapi.json`)",
                schema_path.display()
            )
        });
        let expected = openapi_document_json();
        assert_eq!(
            committed, expected,
            "sdk/schema/kata-api.openapi.json drifted from kata_client::openapi::openapi_document_json()"
        );
    }

    #[test]
    fn openapi_document_is_deterministic_and_covers_all_operator_routes() {
        let a = openapi_document_json();
        let b = openapi_document_json();
        assert_eq!(a, b);

        let parsed: Value = serde_json::from_str(&a).expect("valid json");
        assert_eq!(parsed["openapi"], "3.1.0");
        let paths = parsed["paths"].as_object().expect("paths object");
        for required_path in [
            "/api/v1/health",
            "/api/v1/system/status",
            "/api/v1/version",
            "/api/v1/deployment/facts",
            "/api/v1/ops/check",
            "/api/v1/executions",
            "/api/v1/executions/{id}",
            "/api/v1/executions/{id}/graph",
            "/api/v1/executions/{id}/timeline",
            "/api/v1/executions/{id}/diff",
            "/api/v1/executions/{id}/approve",
            "/api/v1/executions/{id}/reject",
            "/api/v1/executions/{id}/cancel",
            "/api/v1/executions/{id}/pause",
            "/api/v1/executions/{id}/resume",
            "/api/v1/executions/{id}/promote",
            "/api/v1/executions/{id}/park",
            "/api/v1/approvals",
            "/api/v1/workers",
            "/api/v1/audit",
            "/api/v1/events",
        ] {
            assert!(
                paths.contains_key(required_path),
                "missing OpenAPI path {required_path}"
            );
        }

        let schemas = parsed["components"]["schemas"]
            .as_object()
            .expect("components.schemas object");
        for required_schema in [
            "HealthSnapshot",
            "VersionInfo",
            "DeploymentFactsDocument",
            "SourceBundle",
            "CheckRequest",
            "CheckResponse",
            "CheckOpEnvelope",
            "CreateExecutionRequest",
            "CreateExecutionResponse",
            "ExecutionRecord",
            "ExecutionStatus",
            "ExecutionGraph",
            "ExecutionTimelineResponse",
            "ExecutionDiffResponse",
            "ExecutionEscrowSummary",
            "PendingApproval",
            "ParkedExecution",
            "WorkerSnapshot",
            "AuditEntry",
            "LedgerEvent",
            "ProgressEvent",
            "AssignmentStatus",
            "SseEventFrame",
            "ApiErrorBody",
        ] {
            assert!(
                schemas.contains_key(required_schema),
                "missing component schema {required_schema}"
            );
        }
    }

    #[test]
    fn schema_mirrors_round_trip_canonical_kata_types_wire_payloads() {
        // 1. HealthSnapshot
        let health = HealthSnapshot {
            last_updated_millis: 1_700_000_000_000,
            subsystems: vec![
                (SubsystemId::Api, SubsystemHealth::Healthy),
                (
                    SubsystemId::Storage,
                    SubsystemHealth::Degraded {
                        since: 1_700_000_000_100,
                        reason: "slow disk".to_owned(),
                    },
                ),
            ],
        };
        let health_val = serde_json::to_value(&health).unwrap();
        let health_mirror: HealthSnapshotSchema =
            serde_json::from_value(health_val.clone()).unwrap();
        assert_eq!(serde_json::to_value(&health_mirror).unwrap(), health_val);

        // 2. DeploymentFactsDocument
        let facts = DeploymentFacts::new(
            ContainmentConfig {
                require_contained_model_stages: true,
            },
            NodeBudgetCeilings {
                capsule_memory_bytes: Some(512 * 1024 * 1024),
                capsule_process_count: Some(64),
                ..DEFAULT_NODE_BUDGET_CEILINGS
            },
            BTreeMap::from([(
                "default".to_owned(),
                AgentBackendConfig::Harness {
                    model: Some("claude-sonnet-4-6".to_owned()),
                    reasoning_effort: None,
                    adapter: Some("nanocode_anthropic".to_owned()),
                    provider: None,
                    credential: Some(AgentCredentialDecl {
                        mode: "api_key".to_owned(),
                        source: "env:ANTHROPIC_API_KEY".to_owned(),
                    }),
                    env: BTreeMap::new(),
                },
            )]),
            BTreeSet::from([EgressAuthority::from_authority_str("api.example.com:443").unwrap()]),
            Some(BTreeSet::from(["git".to_owned(), "sh".to_owned()])),
        );
        let facts_val = serde_json::to_value(facts.to_document()).unwrap();
        let facts_mirror: DeploymentFactsDocumentSchema =
            serde_json::from_value(facts_val.clone()).unwrap();
        assert_eq!(serde_json::to_value(&facts_mirror).unwrap(), facts_val);

        // 3. SourceBundle
        let bundle = SourceBundle::new(
            "demo.star".to_owned(),
            BTreeMap::from([(
                "demo.star".to_owned(),
                "s = stage(id = \"s\", prompt = \"hi\")\nworkflow(\"demo\", root = [s])\n"
                    .to_owned(),
            )]),
            BTreeMap::new(),
            None,
        )
        .unwrap();
        let bundle_val = serde_json::to_value(&bundle).unwrap();
        let bundle_mirror: SourceBundleSchema = serde_json::from_value(bundle_val.clone()).unwrap();
        assert_eq!(serde_json::to_value(&bundle_mirror).unwrap(), bundle_val);

        // 4. ExecutionRecord
        let record = ExecutionRecord {
            id: Ulid::new().to_string(),
            workflow_name: "demo".to_owned(),
            execution_program: Some(ExecutionProgramIdentity {
                schema_version: 1,
                program_hash: ContentHash::new([0x11; 32]),
                workflow_class: WorkflowClassIdentity {
                    schema_version: 1,
                    id: ContentHash::new([0x22; 32]),
                },
            }),
            status: ExecutionStatus::Completed,
            submitted_at_ms: 1000,
            started_at_ms: Some(1005),
            finished_at_ms: Some(1500),
            worker_id: "local-worker-0".to_owned(),
            outputs: Some(BTreeMap::from([("s".to_owned(), json!({"ok": true}))])),
            error: None,
            pause_reason: None,
            running_cost_micro_usd: 42,
            child_cost_micro_usd: 0,
            metering: kata_types::metering::MeteringSummary::default(),
            warnings: vec!["note".to_owned()],
            agent_invocation_graph: None,
            evidence: kata_types::execution::ExecutionEvidence::default(),
            routing: vec![RoutingDecision {
                condition: "check".to_owned(),
                taken: "yes".to_owned(),
                not_taken: vec!["no".to_owned()],
            }],
            target: None,
            capsule_networks: vec![RecordStageCapsuleNetwork {
                stage: "s".to_owned(),
                capsule_id: "cap-1".to_owned(),
                network: CapsuleNetworkPosture::Egress {
                    allowlist: vec!["api.example.com:443".to_owned()],
                },
            }],
        };
        let record_val = serde_json::to_value(&record).unwrap();
        let record_mirror: ExecutionRecordSchema =
            serde_json::from_value(record_val.clone()).unwrap();
        let back_to_real: ExecutionRecord =
            serde_json::from_value(serde_json::to_value(&record_mirror).unwrap()).unwrap();
        assert_eq!(back_to_real.id, record.id);
        assert_eq!(back_to_real.status, record.status);
        assert_eq!(back_to_real.routing, record.routing);
        assert_eq!(back_to_real.capsule_networks, record.capsule_networks);

        // 5. PendingApproval
        let approval = PendingApproval {
            execution_id: Ulid::new().to_string(),
            assignment_id: Ulid::new().to_string(),
            stage_name: "deploy".to_owned(),
            reason: "needs sign-off".to_owned(),
            awaiting_since_ms: Some(2000),
            capsule: Some(PendingCapsuleGate {
                capsule_id: "cap-2".to_owned(),
                argv: vec!["sh".to_owned(), "-c".to_owned(), "echo hi".to_owned()],
                work_tree_artifact_id: "aa".repeat(32),
                environment_id: "bb".repeat(32),
                produces_files: vec!["out.txt".to_owned()],
                network: CapsuleNetworkPosture::Offline,
            }),
            workspace_effect: Some(PendingWorkspaceEffectGate {
                op: "promote".to_owned(),
                target: "main".to_owned(),
                candidate_commit: "deadbeef".to_owned(),
                candidate_tree_id: "cc".repeat(32),
                forge_remote: None,
                forge_base: None,
            }),
            expansion: Some(PendingExpansionGate {
                path: "#op/0".to_owned(),
                stage: "refine".to_owned(),
                maximum: 3,
                iterations: 3,
            }),
            target: None,
            params: Vec::new(),
        };
        let approval_val = serde_json::to_value(&approval).unwrap();
        let approval_mirror: PendingApprovalSchema =
            serde_json::from_value(approval_val.clone()).unwrap();
        assert_eq!(approval_mirror.stage_name, approval.stage_name);
        assert_eq!(
            approval_mirror.capsule.as_ref().unwrap().capsule_id,
            "cap-2"
        );

        // 6. ParkedExecution
        let parked = ParkedExecution {
            status: "parked".to_owned(),
            parked_ref: "refs/heads/parked/demo".to_owned(),
            commit_sha: "abc123".to_owned(),
            identity: Some(ExecutionWorkspaceIdentity {
                schema_version: 1,
                execution_id: Ulid::new().to_string(),
                invocation_id: None,
                stage_name: None,
                backend: "jj".to_owned(),
                workspace_ref: Some("refs/heads/parked/demo".to_owned()),
                workspace_commit_sha: Some("abc123".to_owned()),
                base_ref: Some("main".to_owned()),
                base_commit_sha: Some("000111".to_owned()),
                target_ref: Some("refs/heads/parked/demo".to_owned()),
                target_commit_sha: Some("abc123".to_owned()),
                author: Some("Kata Bot <bot@example.com>".to_owned()),
            }),
        };
        let parked_val = serde_json::to_value(&parked).unwrap();
        let parked_mirror: ParkedExecutionSchema =
            serde_json::from_value(parked_val.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parked_mirror).unwrap(), parked_val);

        // 7. WorkerSnapshot
        let worker = WorkerSnapshot {
            id: "local-worker-0".to_owned(),
            transport: "local_socket".to_owned(),
            capabilities: vec!["agent:shell".to_owned()],
            alive: true,
            active_assignment_count: 1,
            slots: 4,
        };
        let worker_val = serde_json::to_value(&worker).unwrap();
        let worker_mirror: WorkerSnapshotSchema =
            serde_json::from_value(worker_val.clone()).unwrap();
        assert_eq!(serde_json::to_value(&worker_mirror).unwrap(), worker_val);

        // 8. LedgerEvent & ProgressEvent
        let ledger = LedgerEvent {
            execution_id: Ulid::new(),
            assignment_id: Ulid::new(),
            stage_name: SmolStr::new("work"),
            new_status: AssignmentStatus::Running {
                worker_id: SmolStr::new("local-worker-0"),
            },
            output: Some(json!({"msg": "ok"})),
            terminal_charge: None,
        };
        let ledger_val = serde_json::to_value(&ledger).unwrap();
        let ledger_mirror: LedgerEventSchema = serde_json::from_value(ledger_val.clone()).unwrap();
        assert_eq!(serde_json::to_value(&ledger_mirror).unwrap(), ledger_val);

        let progress = ProgressEvent {
            execution_id: Ulid::new(),
            assignment_id: Ulid::new(),
            stage_name: SmolStr::new("work"),
            byte_offset: 64,
            preview: "building".to_owned(),
            dropped: 0,
            at_ms: 1_700_000_000_000,
        };
        let progress_val = serde_json::to_value(&progress).unwrap();
        let progress_mirror: ProgressEventSchema =
            serde_json::from_value(progress_val.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&progress_mirror).unwrap(),
            progress_val
        );
    }
}
