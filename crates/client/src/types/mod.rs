//! Wire types of the kata REST + SSE API.
//!
//! Every type that crosses the wire lives in `kata-types`, so the SDK
//! re-exports them rather than carrying per-field mirrors that would have
//! to be kept byte-identical to the server's serde definition — the SDK's
//! job is just to pin the canonical types into a stable namespace.
//!
//! The pure re-export surfaces (agent-run, ledger/SSE, execution,
//! health, memory, worker, workspace-awareness) are grouped as
//! `pub use kata_types::…` blocks below, so `kata_client::types::*`
//! stays the stable façade without a shim file per wire type.
//!
//! One sub-module stays locally defined because its JSON shape is built
//! ad-hoc by its axum handler:
//!
//! * [`system`]     — `GET /api/v1/system/status` payload.

pub mod audit;
pub mod cockpit;
pub mod system;

pub use crate::error::DiagnosticContextValue;
pub use audit::{AuditEntry, AuditQuery};
pub use cockpit::{
    CockpitTimelineEvent, EscrowScopeSnapshot, EscrowSliceSnapshot, ExecutionDiffResponse,
    ExecutionEscrowSummary, ExecutionGraph, ExecutionTimelineResponse, GraphEdge, GraphLoop,
    GraphNode, GraphPendingApproval, GraphStats, GraphWorkspaceActions, StageLogTail,
};
pub use system::SystemStatus;

// Pure re-exports of canonical `kata-types` wire surfaces. Grouped
// here instead of a shim file per surface; external paths stay
// `kata_client::types::*`.
pub use kata_types::agent_run::{
    AgentRunAgentCapability, AgentRunCapabilities, AgentRunFeatureFlags, AgentRunId,
    AgentRunLocalCapacity, AgentRunOutput, AgentRunRequest, AgentRunResult, AgentRunStatus,
};
pub use kata_types::approval::{ApproveExecutionRequest, ApproveGateRequest, PendingApproval};
pub use kata_types::execution::{
    CHECK_ARTIFACT_EVIDENCE_SCHEMA_VERSION, CHECKED_RUNTIME_AUTHORITY_EVIDENCE_SCHEMA_VERSION,
    CONTROLLER_APPLICATION_EVIDENCE_SCHEMA_VERSION, CONTROLLER_DECISION_EVIDENCE_SCHEMA_VERSION,
    EXTERNAL_INPUT_EVIDENCE_SCHEMA_VERSION, EXTERNAL_INPUT_TEXT_MAX_CHARS,
    ExecutionCheckArtifactEvidence, ExecutionCheckedRuntimeAuthorityEvidence,
    ExecutionCloseoutEvidence, ExecutionControllerApplicationContext,
    ExecutionControllerApplicationEvidence, ExecutionControllerApplicationRecoveryEvidence,
    ExecutionControllerApplyFinalizeRequest, ExecutionControllerApplyRequest,
    ExecutionControllerApplyResponse, ExecutionControllerCompletionEvidence,
    ExecutionControllerDecisionEvidence, ExecutionControllerDecisionScopeEvidence,
    ExecutionControllerMemoryPolicyEvidence, ExecutionControllerRuntimePolicyEvidence,
    ExecutionEvidence, ExecutionExternalInputAppendRequest, ExecutionExternalInputAppendResponse,
    ExecutionExternalInputEvidence, ExecutionHumanRequestAnswerRequest,
    ExecutionHumanRequestAnswerResponse, ExecutionHumanRequestEvidence,
    ExecutionMemorySelectorEvidence, ExecutionMemoryWritebackEvidence, ExecutionProgramIdentity,
    ExecutionRecord, ExecutionStatus, ExecutionValidationCandidateEvidence,
    ExecutionValidationCriterionEvidence, ExecutionValidationCriterionStatus,
    ExecutionValidationEvidence, HUMAN_REQUEST_ANSWER_SUMMARY_MAX_CHARS,
    HUMAN_REQUEST_EVIDENCE_SCHEMA_VERSION, MEMORY_WRITEBACK_EVIDENCE_SCHEMA_VERSION,
    ParkedExecution, VALIDATION_CRITERION_EVIDENCE_SCHEMA_VERSION,
};
pub use kata_types::health::{HealthSnapshot, SubsystemHealth};
pub use kata_types::ledger::{LedgerEvent, ProgressEvent};
pub use kata_types::memory::{
    MemoryObject, MemoryObjectKind, MemoryObjectStatus, MemoryProposal, MemoryProposalResponse,
    MemorySnapshot,
};
pub use kata_types::steering::{
    ExecutionComparisonDelta, ExecutionComparisonItem, ExecutionComparisonOutputDiff,
    ExecutionComparisonResponse, ExecutionComparisonStageSummary, ExecutionSteeringEvidence,
    MAX_COMPARE_EXECUTIONS, MAX_STEERING_GUIDANCE_BYTES, MIN_COMPARE_EXECUTIONS,
    SteerExecutionRequest, SteerExecutionResponse, SteeringKind, SteeringRecorded,
};
pub use kata_types::worker::WorkerInventory;
pub use kata_types::workspace_awareness::{
    ExecutionWorkspacePromotion, ExecutionWorkspaceSnapshot, ExecutionWorkspaceWorktree,
    WORKSPACE_AWARENESS_SCHEMA_VERSION, WorkspaceAwarenessSnapshot,
};
