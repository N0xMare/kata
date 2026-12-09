//! Deterministic execution DAG lifecycle transitions, approval gates with
//! bounded guidance (`<= 16 KiB`), live steering seq allocation, latches, and
//! A/B execution comparison (`kata_types::steering`).

use std::collections::{BTreeMap, BTreeSet};

use kata_types::execution::ExecutionStatus;
use kata_types::steering::{
    ExecutionComparisonDelta, ExecutionComparisonItem, ExecutionComparisonOutputDiff,
    ExecutionComparisonResponse, ExecutionComparisonStageSummary, MAX_COMPARE_EXECUTIONS,
    MIN_COMPARE_EXECUTIONS, STEER_NO_ACTIVE_ATTEMPT, SteerExecutionResponse, SteeringKind,
    steering_audit_summary, steering_guidance_digest, validate_steering_guidance,
};
use serde::{Deserialize, Serialize};

use crate::placement::{PlacementDecision, PlacementNode, PlacementRequest, place_stage};

/// Lifecycle state of an execution managed by `ControlDO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionLifecycleStatus {
    Pending,
    Running,
    Paused,
    AwaitingApproval,
    Completed,
    Failed,
    Cancelled,
    UncertainStop,
}

impl ExecutionLifecycleStatus {
    /// True iff no further forward transitions or stage dispatches are allowed.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::UncertainStop
        )
    }

    /// Map into canonical [`ExecutionStatus`] for comparison wire projection.
    #[must_use]
    pub const fn to_execution_status(self) -> ExecutionStatus {
        match self {
            Self::Pending => ExecutionStatus::Pending,
            Self::Running | Self::AwaitingApproval => ExecutionStatus::Running,
            Self::Paused => ExecutionStatus::Paused,
            Self::Completed => ExecutionStatus::Completed,
            Self::Failed | Self::UncertainStop => ExecutionStatus::Failed,
            Self::Cancelled => ExecutionStatus::Cancelled,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::UncertainStop => "uncertain_stop",
        }
    }
}

/// Durable execution transition event row (`execution_transitions`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionTransition {
    pub execution_id: String,
    pub seq: u64,
    pub from_status: ExecutionLifecycleStatus,
    pub to_status: ExecutionLifecycleStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub recorded_at_ms: u64,
}

/// Per-stage execution snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageState {
    pub stage_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_reported: Option<String>,
    #[serde(default)]
    pub cost_micro_usd: u64,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
}

/// Durable execution snapshot managed by sans-IO DAG commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionState {
    pub execution_id: String,
    pub workflow_name: String,
    pub status: ExecutionLifecycleStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_digest_hex: Option<String>,
    #[serde(default)]
    pub cancel_requested: bool,
    #[serde(default)]
    pub pause_requested: bool,
    pub submitted_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    #[serde(default)]
    pub stages: Vec<StageState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub next_transition_seq: u64,
}

/// Approval gate status (`pending` | `approved` | `rejected`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalGateStatus {
    Pending,
    Approved,
    Rejected,
}

/// Durable approval gate row (`execution_approvals`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalGateState {
    pub gate_id: String,
    pub execution_id: String,
    pub assignment_id: String,
    pub stage_name: String,
    pub reason: String,
    pub status: ApprovalGateStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awaiting_since_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance_digest: Option<String>,
}

/// Durable steering record (`execution_steering`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteeringRecord {
    pub execution_id: String,
    pub seq: u64,
    pub kind: SteeringKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignment_id: Option<String>,
    pub guidance: String,
    pub guidance_bytes: u64,
    pub guidance_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_to_worker: Option<String>,
    pub recorded_at_ms: u64,
}

/// Command to admit a new execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmitExecutionCommand {
    pub execution_id: String,
    pub workflow_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_digest_hex: Option<String>,
    #[serde(default)]
    pub stage_ids: Vec<String>,
    pub now_ms: u64,
}

/// Outcome of [`admit_execution`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AdmitExecutionDecision {
    Admitted {
        execution: Box<ExecutionState>,
        transition: ExecutionTransition,
    },
    Refused {
        code: String,
        reason: String,
    },
}

/// Command to place and dispatch a stage within an execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchStageCommand {
    pub execution: ExecutionState,
    pub placement: PlacementRequest,
    pub nodes: Vec<PlacementNode>,
    pub attempt_id: String,
    pub now_ms: u64,
}

/// Outcome of [`dispatch_stage`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum DispatchStageDecision {
    Dispatched {
        execution: Box<ExecutionState>,
        node_id: String,
        node_name: String,
        attempt_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transition: Option<ExecutionTransition>,
    },
    Refused {
        code: String,
        reason: String,
    },
}

/// Command to park an approval gate (preserving sticky `awaiting_since_ms`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParkApprovalGateCommand {
    pub execution: ExecutionState,
    pub gate_id: String,
    pub assignment_id: String,
    pub stage_name: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_gate: Option<ApprovalGateState>,
    pub now_ms: u64,
}

/// Outcome of [`park_approval_gate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ParkApprovalGateDecision {
    Parked {
        execution: Box<ExecutionState>,
        gate: Box<ApprovalGateState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transition: Option<ExecutionTransition>,
    },
    Refused {
        code: String,
        reason: String,
    },
}

/// Command to approve or reject a parked approval gate with optional `<= 16 KiB` guidance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveApprovalGateCommand {
    pub execution: ExecutionState,
    pub gate: ApprovalGateState,
    pub approved: bool,
    pub principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guidance: Option<String>,
    pub current_max_steering_seq: u64,
    pub now_ms: u64,
}

/// Outcome of [`resolve_approval_gate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ResolveApprovalGateDecision {
    Resolved {
        execution: Box<ExecutionState>,
        gate: Box<ApprovalGateState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        steering: Option<Box<SteeringRecord>>,
        audit_detail: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transition: Option<ExecutionTransition>,
    },
    Refused {
        code: String,
        reason: String,
    },
}

/// Command to record a live steering instruction (`POST /api/v1/executions/:id/steer`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordLiveSteeringCommand {
    pub execution: ExecutionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_attempt_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_worker_id: Option<String>,
    pub guidance: String,
    pub principal: String,
    pub current_max_steering_seq: u64,
    pub now_ms: u64,
}

/// Outcome of [`record_live_steering`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RecordLiveSteeringDecision {
    Recorded {
        response: SteerExecutionResponse,
        record: Box<SteeringRecord>,
        audit_detail: String,
    },
    Refused {
        code: String,
        reason: String,
    },
}

/// Latch mutation requested for an execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionLatchOp {
    Cancel,
    Pause,
    Resume,
}

/// Command to mutate an execution's cancel/pause/resume latch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutateExecutionLatchCommand {
    pub execution: ExecutionState,
    pub latch_op: ExecutionLatchOp,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub has_active_attempts: bool,
    pub now_ms: u64,
}

/// Outcome of [`mutate_execution_latch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum MutateExecutionLatchDecision {
    Updated {
        execution: Box<ExecutionState>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        transition: Option<ExecutionTransition>,
    },
    Refused {
        code: String,
        reason: String,
    },
}

/// One execution input row fed to [`compare_executions`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CompareExecutionInput {
    pub execution_id: String,
    pub workflow_name: String,
    pub status: ExecutionLifecycleStatus,
    pub submitted_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    pub cost_micro_usd: u64,
    pub gateway_settled_micro_usd: u64,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    #[serde(default)]
    pub total_cache_read_tokens: u64,
    #[serde(default)]
    pub total_cache_write_tokens: u64,
    pub steering_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    pub stages: Vec<StageState>,
}

/// Command for `GET /api/v1/executions/compare`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CompareExecutionsCommand {
    pub executions: Vec<CompareExecutionInput>,
}

/// Outcome of [`compare_executions`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum CompareExecutionsDecision {
    Compared(ExecutionComparisonResponse),
    Refused { code: String, reason: String },
}

/// Admit a new execution in `Pending` state.
#[must_use]
pub fn admit_execution(cmd: &AdmitExecutionCommand) -> AdmitExecutionDecision {
    if cmd.execution_id.trim().is_empty() || cmd.workflow_name.trim().is_empty() {
        return AdmitExecutionDecision::Refused {
            code: "invalid_execution".to_owned(),
            reason: "execution_id and workflow_name must be non-empty".to_owned(),
        };
    }
    let stages = cmd
        .stage_ids
        .iter()
        .map(|sid| StageState {
            stage_id: sid.clone(),
            status: "pending".to_owned(),
            attempt_id: None,
            node_id: None,
            model_reported: None,
            cost_micro_usd: 0,
            input_tokens: 0,
            output_tokens: 0,
        })
        .collect();
    let execution = ExecutionState {
        execution_id: cmd.execution_id.clone(),
        workflow_name: cmd.workflow_name.clone(),
        status: ExecutionLifecycleStatus::Pending,
        submitted_by: cmd.submitted_by.clone(),
        repo: cmd.repo.clone(),
        program_digest_hex: cmd.program_digest_hex.clone(),
        cancel_requested: false,
        pause_requested: false,
        submitted_at_ms: cmd.now_ms,
        started_at_ms: None,
        finished_at_ms: None,
        stages,
        error: None,
        next_transition_seq: 2,
    };
    let transition = ExecutionTransition {
        execution_id: cmd.execution_id.clone(),
        seq: 1,
        from_status: ExecutionLifecycleStatus::Pending,
        to_status: ExecutionLifecycleStatus::Pending,
        reason: Some("admitted".to_owned()),
        actor: cmd.submitted_by.clone(),
        recorded_at_ms: cmd.now_ms,
    };
    AdmitExecutionDecision::Admitted {
        execution: Box::new(execution),
        transition,
    }
}

/// Place and dispatch a stage inside a non-terminal, unpaused, uncancelled execution.
#[must_use]
pub fn dispatch_stage(cmd: &DispatchStageCommand) -> DispatchStageDecision {
    let mut exec = cmd.execution.clone();
    if exec.status.is_terminal() {
        return DispatchStageDecision::Refused {
            code: "execution_terminal".to_owned(),
            reason: format!(
                "execution {} is already terminal ({})",
                exec.execution_id,
                exec.status.as_str()
            ),
        };
    }
    if exec.cancel_requested {
        return DispatchStageDecision::Refused {
            code: "execution_cancelling".to_owned(),
            reason: format!("execution {} has cancel latch set", exec.execution_id),
        };
    }
    if exec.pause_requested || exec.status == ExecutionLifecycleStatus::Paused {
        return DispatchStageDecision::Refused {
            code: "execution_paused".to_owned(),
            reason: format!("execution {} is paused", exec.execution_id),
        };
    }
    if exec.status == ExecutionLifecycleStatus::AwaitingApproval {
        return DispatchStageDecision::Refused {
            code: "awaiting_approval".to_owned(),
            reason: format!(
                "execution {} is parked awaiting approval",
                exec.execution_id
            ),
        };
    }
    if let Some(stage) = exec
        .stages
        .iter()
        .find(|s| s.stage_id == cmd.placement.stage_id)
        && matches!(stage.status.as_str(), "running" | "completed" | "failed")
    {
        return DispatchStageDecision::Refused {
            code: "stage_already_dispatched".to_owned(),
            reason: format!(
                "stage {:?} is already in status {:?}",
                stage.stage_id, stage.status
            ),
        };
    }

    let (node_id, node_name) = match place_stage(&cmd.placement, &cmd.nodes) {
        PlacementDecision::Placed {
            node_id, node_name, ..
        } => (node_id, node_name),
        PlacementDecision::Refused { code, reason } => {
            return DispatchStageDecision::Refused { code, reason };
        }
    };

    if let Some(stage) = exec
        .stages
        .iter_mut()
        .find(|s| s.stage_id == cmd.placement.stage_id)
    {
        "running".clone_into(&mut stage.status);
        stage.attempt_id = Some(cmd.attempt_id.clone());
        stage.node_id = Some(node_id.clone());
    } else {
        exec.stages.push(StageState {
            stage_id: cmd.placement.stage_id.clone(),
            status: "running".to_owned(),
            attempt_id: Some(cmd.attempt_id.clone()),
            node_id: Some(node_id.clone()),
            model_reported: None,
            cost_micro_usd: 0,
            input_tokens: 0,
            output_tokens: 0,
        });
    }

    let mut transition = None;
    if exec.status != ExecutionLifecycleStatus::Running {
        let from = exec.status;
        exec.status = ExecutionLifecycleStatus::Running;
        if exec.started_at_ms.is_none() {
            exec.started_at_ms = Some(cmd.now_ms);
        }
        let seq = exec.next_transition_seq;
        exec.next_transition_seq = seq.saturating_add(1);
        transition = Some(ExecutionTransition {
            execution_id: exec.execution_id.clone(),
            seq,
            from_status: from,
            to_status: ExecutionLifecycleStatus::Running,
            reason: Some(format!("dispatched stage {}", cmd.placement.stage_id)),
            actor: None,
            recorded_at_ms: cmd.now_ms,
        });
    }

    DispatchStageDecision::Dispatched {
        execution: Box::new(exec),
        node_id,
        node_name,
        attempt_id: cmd.attempt_id.clone(),
        transition,
    }
}

/// Park an approval gate while preserving sticky `awaiting_since_ms`.
#[must_use]
pub fn park_approval_gate(cmd: &ParkApprovalGateCommand) -> ParkApprovalGateDecision {
    let mut exec = cmd.execution.clone();
    if exec.status.is_terminal() {
        return ParkApprovalGateDecision::Refused {
            code: "execution_terminal".to_owned(),
            reason: format!(
                "cannot park approval gate on terminal execution {}",
                exec.execution_id
            ),
        };
    }
    if let Some(ref existing) = cmd.existing_gate
        && existing.status != ApprovalGateStatus::Pending
    {
        return ParkApprovalGateDecision::Refused {
            code: "gate_already_resolved".to_owned(),
            reason: format!(
                "approval gate {} is already {:?}",
                existing.gate_id, existing.status
            ),
        };
    }
    let sticky_since = cmd
        .existing_gate
        .as_ref()
        .and_then(|g| g.awaiting_since_ms)
        .unwrap_or(cmd.now_ms);

    let gate = ApprovalGateState {
        gate_id: cmd.gate_id.clone(),
        execution_id: exec.execution_id.clone(),
        assignment_id: cmd.assignment_id.clone(),
        stage_name: cmd.stage_name.clone(),
        reason: cmd.reason.clone(),
        status: ApprovalGateStatus::Pending,
        awaiting_since_ms: Some(sticky_since),
        decided_at_ms: None,
        decided_by: None,
        guidance: None,
        guidance_bytes: None,
        guidance_digest: None,
    };

    let mut transition = None;
    if exec.status != ExecutionLifecycleStatus::AwaitingApproval {
        let from = exec.status;
        exec.status = ExecutionLifecycleStatus::AwaitingApproval;
        let seq = exec.next_transition_seq;
        exec.next_transition_seq = seq.saturating_add(1);
        transition = Some(ExecutionTransition {
            execution_id: exec.execution_id.clone(),
            seq,
            from_status: from,
            to_status: ExecutionLifecycleStatus::AwaitingApproval,
            reason: Some(format!("parked approval gate {}", gate.gate_id)),
            actor: None,
            recorded_at_ms: cmd.now_ms,
        });
    }

    ParkApprovalGateDecision::Parked {
        execution: Box::new(exec),
        gate: Box::new(gate),
        transition,
    }
}

/// Resolve a pending approval gate (preventing double-resolve races) and validate
/// any attached `<= 16 KiB` guidance via [`validate_steering_guidance`].
#[must_use]
pub fn resolve_approval_gate(cmd: &ResolveApprovalGateCommand) -> ResolveApprovalGateDecision {
    let mut exec = cmd.execution.clone();
    let mut gate = cmd.gate.clone();

    if gate.execution_id != exec.execution_id {
        return ResolveApprovalGateDecision::Refused {
            code: "gate_execution_mismatch".to_owned(),
            reason: format!(
                "gate {} belongs to execution {}, not {}",
                gate.gate_id, gate.execution_id, exec.execution_id
            ),
        };
    }
    if gate.status != ApprovalGateStatus::Pending {
        return ResolveApprovalGateDecision::Refused {
            code: "gate_already_resolved".to_owned(),
            reason: format!(
                "approval gate {} already resolved ({:?})",
                gate.gate_id, gate.status
            ),
        };
    }
    if exec.status.is_terminal() {
        return ResolveApprovalGateDecision::Refused {
            code: "execution_terminal".to_owned(),
            reason: format!("execution {} is already terminal", exec.execution_id),
        };
    }

    let mut steering = None;
    let audit_detail;
    if cmd.approved {
        if let Some(ref guidance) = cmd.guidance {
            if let Err(reason) = validate_steering_guidance(guidance) {
                return ResolveApprovalGateDecision::Refused {
                    code: "invalid_guidance".to_owned(),
                    reason,
                };
            }
            let seq = cmd.current_max_steering_seq.saturating_add(1);
            let digest = steering_guidance_digest(guidance);
            let bytes = u64::try_from(guidance.len()).unwrap_or(u64::MAX);
            audit_detail =
                steering_audit_summary(SteeringKind::ApprovalGuidance, Some(seq), guidance);
            gate.guidance = Some(guidance.clone());
            gate.guidance_bytes = Some(bytes);
            gate.guidance_digest = Some(digest.clone());
            steering = Some(Box::new(SteeringRecord {
                execution_id: exec.execution_id.clone(),
                seq,
                kind: SteeringKind::ApprovalGuidance,
                assignment_id: Some(gate.assignment_id.clone()),
                guidance: guidance.clone(),
                guidance_bytes: bytes,
                guidance_digest: digest,
                principal: Some(cmd.principal.clone()),
                delivered_to_worker: None,
                recorded_at_ms: cmd.now_ms,
            }));
        } else {
            audit_detail = format!("approved gate {}", gate.gate_id);
        }
        gate.status = ApprovalGateStatus::Approved;
    } else {
        gate.status = ApprovalGateStatus::Rejected;
        audit_detail = format!("rejected gate {}", gate.gate_id);
    }

    gate.decided_at_ms = Some(cmd.now_ms);
    gate.decided_by = Some(cmd.principal.clone());

    let from = exec.status;
    let next_status = if cmd.approved {
        if exec.cancel_requested {
            ExecutionLifecycleStatus::Cancelled
        } else if exec.pause_requested {
            ExecutionLifecycleStatus::Paused
        } else {
            ExecutionLifecycleStatus::Running
        }
    } else {
        exec.error = Some(format!("approval gate {} rejected", gate.gate_id));
        exec.finished_at_ms = Some(cmd.now_ms);
        ExecutionLifecycleStatus::Failed
    };
    if next_status == ExecutionLifecycleStatus::Cancelled {
        exec.finished_at_ms = Some(cmd.now_ms);
    }
    exec.status = next_status;
    let seq = exec.next_transition_seq;
    exec.next_transition_seq = seq.saturating_add(1);
    let transition = Some(ExecutionTransition {
        execution_id: exec.execution_id.clone(),
        seq,
        from_status: from,
        to_status: next_status,
        reason: Some(audit_detail.clone()),
        actor: Some(cmd.principal.clone()),
        recorded_at_ms: cmd.now_ms,
    });

    ResolveApprovalGateDecision::Resolved {
        execution: Box::new(exec),
        gate: Box::new(gate),
        steering,
        audit_detail,
        transition,
    }
}

/// Validate and allocate a monotonic live steering instruction for an active agent attempt.
#[must_use]
pub fn record_live_steering(cmd: &RecordLiveSteeringCommand) -> RecordLiveSteeringDecision {
    if let Err(reason) = validate_steering_guidance(&cmd.guidance) {
        return RecordLiveSteeringDecision::Refused {
            code: "invalid_guidance".to_owned(),
            reason,
        };
    }
    if cmd.execution.status.is_terminal() {
        return RecordLiveSteeringDecision::Refused {
            code: "execution_terminal".to_owned(),
            reason: format!(
                "cannot steer terminal execution {}",
                cmd.execution.execution_id
            ),
        };
    }
    let Some(attempt_id) = cmd
        .active_attempt_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return RecordLiveSteeringDecision::Refused {
            code: STEER_NO_ACTIVE_ATTEMPT.to_owned(),
            reason: format!(
                "execution {} has no active interactive agent attempt",
                cmd.execution.execution_id
            ),
        };
    };

    let seq = cmd.current_max_steering_seq.saturating_add(1);
    let digest = steering_guidance_digest(&cmd.guidance);
    let bytes = u64::try_from(cmd.guidance.len()).unwrap_or(u64::MAX);
    let audit_detail = steering_audit_summary(SteeringKind::LiveTurn, Some(seq), &cmd.guidance);
    let delivered = cmd.active_worker_id.is_some();

    let record = SteeringRecord {
        execution_id: cmd.execution.execution_id.clone(),
        seq,
        kind: SteeringKind::LiveTurn,
        assignment_id: Some(attempt_id.to_owned()),
        guidance: cmd.guidance.clone(),
        guidance_bytes: bytes,
        guidance_digest: digest.clone(),
        principal: Some(cmd.principal.clone()),
        delivered_to_worker: cmd.active_worker_id.clone(),
        recorded_at_ms: cmd.now_ms,
    };

    let response = SteerExecutionResponse {
        status: "steered".to_owned(),
        execution_id: cmd.execution.execution_id.clone(),
        attempt_id: attempt_id.to_owned(),
        seq,
        guidance_bytes: bytes,
        guidance_digest: digest,
        delivered,
    };

    RecordLiveSteeringDecision::Recorded {
        response,
        record: Box::new(record),
        audit_detail,
    }
}

/// Apply a cancel / pause / resume latch transition deterministically.
#[must_use]
pub fn mutate_execution_latch(cmd: &MutateExecutionLatchCommand) -> MutateExecutionLatchDecision {
    let mut exec = cmd.execution.clone();
    if exec.status.is_terminal() {
        return MutateExecutionLatchDecision::Refused {
            code: "execution_terminal".to_owned(),
            reason: format!(
                "execution {} is already terminal ({})",
                exec.execution_id,
                exec.status.as_str()
            ),
        };
    }

    let from = exec.status;
    let mut transition = None;

    match cmd.latch_op {
        ExecutionLatchOp::Cancel => {
            exec.cancel_requested = true;
            if !cmd.has_active_attempts {
                exec.status = ExecutionLifecycleStatus::Cancelled;
                exec.finished_at_ms = Some(cmd.now_ms);
                let seq = exec.next_transition_seq;
                exec.next_transition_seq = seq.saturating_add(1);
                transition = Some(ExecutionTransition {
                    execution_id: exec.execution_id.clone(),
                    seq,
                    from_status: from,
                    to_status: ExecutionLifecycleStatus::Cancelled,
                    reason: cmd.reason.clone().or_else(|| Some("cancelled".to_owned())),
                    actor: Some(cmd.actor.clone()),
                    recorded_at_ms: cmd.now_ms,
                });
            }
        }
        ExecutionLatchOp::Pause => {
            if exec.cancel_requested {
                return MutateExecutionLatchDecision::Refused {
                    code: "execution_cancelling".to_owned(),
                    reason: format!("cannot pause cancelling execution {}", exec.execution_id),
                };
            }
            exec.pause_requested = true;
            if matches!(
                exec.status,
                ExecutionLifecycleStatus::Pending | ExecutionLifecycleStatus::Running
            ) {
                exec.status = ExecutionLifecycleStatus::Paused;
                let seq = exec.next_transition_seq;
                exec.next_transition_seq = seq.saturating_add(1);
                transition = Some(ExecutionTransition {
                    execution_id: exec.execution_id.clone(),
                    seq,
                    from_status: from,
                    to_status: ExecutionLifecycleStatus::Paused,
                    reason: cmd.reason.clone().or_else(|| Some("paused".to_owned())),
                    actor: Some(cmd.actor.clone()),
                    recorded_at_ms: cmd.now_ms,
                });
            }
        }
        ExecutionLatchOp::Resume => {
            if exec.cancel_requested {
                return MutateExecutionLatchDecision::Refused {
                    code: "execution_cancelling".to_owned(),
                    reason: format!("cannot resume cancelling execution {}", exec.execution_id),
                };
            }
            exec.pause_requested = false;
            if exec.status == ExecutionLifecycleStatus::Paused {
                exec.status = ExecutionLifecycleStatus::Running;
                let seq = exec.next_transition_seq;
                exec.next_transition_seq = seq.saturating_add(1);
                transition = Some(ExecutionTransition {
                    execution_id: exec.execution_id.clone(),
                    seq,
                    from_status: from,
                    to_status: ExecutionLifecycleStatus::Running,
                    reason: cmd.reason.clone().or_else(|| Some("resumed".to_owned())),
                    actor: Some(cmd.actor.clone()),
                    recorded_at_ms: cmd.now_ms,
                });
            }
        }
    }

    MutateExecutionLatchDecision::Updated {
        execution: Box::new(exec),
        transition,
    }
}

/// Build an A/B execution comparison response (`GET /api/v1/executions/compare`).
#[must_use]
pub fn compare_executions(cmd: &CompareExecutionsCommand) -> CompareExecutionsDecision {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for item in &cmd.executions {
        if !seen.insert(item.execution_id.as_str()) {
            return CompareExecutionsDecision::Refused {
                code: "duplicate_execution_id".to_owned(),
                reason: format!("duplicate execution_id {:?} in compare", item.execution_id),
            };
        }
    }
    if cmd.executions.len() < MIN_COMPARE_EXECUTIONS {
        return CompareExecutionsDecision::Refused {
            code: "too_few_executions".to_owned(),
            reason: format!(
                "compare requires at least {MIN_COMPARE_EXECUTIONS} unique executions, got {}",
                cmd.executions.len()
            ),
        };
    }
    if cmd.executions.len() > MAX_COMPARE_EXECUTIONS {
        return CompareExecutionsDecision::Refused {
            code: "too_many_executions".to_owned(),
            reason: format!(
                "compare accepts at most {MAX_COMPARE_EXECUTIONS} unique executions, got {}",
                cmd.executions.len()
            ),
        };
    }

    let items: Vec<ExecutionComparisonItem> = cmd
        .executions
        .iter()
        .map(|e| {
            let duration_ms = match (
                e.started_at_ms.or(Some(e.submitted_at_ms)),
                e.finished_at_ms,
            ) {
                (Some(s), Some(f)) => Some(f.saturating_sub(s)),
                _ => None,
            };
            let completed_stages = e.stages.iter().filter(|s| s.status == "completed").count();
            let failed_stages = e.stages.iter().filter(|s| s.status == "failed").count();
            let total_tokens = e.total_input_tokens.saturating_add(e.total_output_tokens);
            let stages = e
                .stages
                .iter()
                .map(|s| ExecutionComparisonStageSummary {
                    stage: s.stage_id.clone(),
                    status: s.status.clone(),
                    model_reported: s.model_reported.clone(),
                    cost_micro_usd: s.cost_micro_usd,
                    input_tokens: s.input_tokens,
                    output_tokens: s.output_tokens,
                })
                .collect();
            ExecutionComparisonItem {
                execution_id: e.execution_id.clone(),
                workflow_name: e.workflow_name.clone(),
                status: e.status.to_execution_status(),
                submitted_at_ms: e.submitted_at_ms,
                started_at_ms: e.started_at_ms,
                finished_at_ms: e.finished_at_ms,
                duration_ms,
                stage_count: e.stages.len(),
                completed_stages,
                failed_stages,
                cost_micro_usd: e.cost_micro_usd,
                gateway_settled_micro_usd: e.gateway_settled_micro_usd,
                total_input_tokens: e.total_input_tokens,
                total_output_tokens: e.total_output_tokens,
                total_cache_read_tokens: e.total_cache_read_tokens,
                total_cache_write_tokens: e.total_cache_write_tokens,
                total_tokens,
                steering_count: e.steering_count,
                error: e.error.clone(),
                outputs: e.outputs.clone(),
                stages,
            }
        })
        .collect();

    let baseline_execution_id = items[0].execution_id.clone();
    let all_same_status = items.iter().all(|i| i.status == items[0].status);

    let durations: Vec<(&str, u64)> = items
        .iter()
        .filter_map(|i| i.duration_ms.map(|d| (i.execution_id.as_str(), d)))
        .collect();
    let fastest = durations
        .iter()
        .min_by_key(|(id, d)| (*d, *id))
        .map(|(id, d)| ((*id).to_owned(), *d));
    let slowest = durations
        .iter()
        .max_by_key(|(id, d)| (*d, *id))
        .map(|(id, d)| ((*id).to_owned(), *d));
    let duration_spread_ms = match (&fastest, &slowest) {
        (Some((_, min_d)), Some((_, max_d))) => Some(max_d.saturating_sub(*min_d)),
        _ => None,
    };

    let lowest_cost = items
        .iter()
        .min_by_key(|i| (i.cost_micro_usd, i.execution_id.as_str()));
    let highest_cost = items
        .iter()
        .max_by_key(|i| (i.cost_micro_usd, i.execution_id.as_str()));
    let lowest_cost_execution_id = lowest_cost.map(|i| i.execution_id.clone());
    let highest_cost_execution_id = highest_cost.map(|i| i.execution_id.clone());
    let cost_spread_micro_usd = match (lowest_cost, highest_cost) {
        (Some(lo), Some(hi)) => hi.cost_micro_usd.saturating_sub(lo.cost_micro_usd),
        _ => 0,
    };
    let min_tok = items.iter().map(|i| i.total_tokens).min().unwrap_or(0);
    let max_tok = items.iter().map(|i| i.total_tokens).max().unwrap_or(0);
    let token_spread = max_tok.saturating_sub(min_tok);

    let mut stage_names: BTreeSet<String> = BTreeSet::new();
    for item in &items {
        if let Some(ref outs) = item.outputs {
            for k in outs.keys() {
                stage_names.insert(k.clone());
            }
        }
    }
    let mut output_diffs = Vec::new();
    let mut differing_output_stages = Vec::new();
    for stage in stage_names {
        let mut values: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        for item in &items {
            let val = item
                .outputs
                .as_ref()
                .and_then(|o| o.get(&stage))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            values.insert(item.execution_id.clone(), val);
        }
        let first_val = values.values().next();
        let identical = values.values().all(|v| Some(v) == first_val);
        if !identical {
            differing_output_stages.push(stage.clone());
        }
        output_diffs.push(ExecutionComparisonOutputDiff {
            stage,
            identical,
            values,
        });
    }

    CompareExecutionsDecision::Compared(ExecutionComparisonResponse {
        executions: items,
        delta: ExecutionComparisonDelta {
            baseline_execution_id,
            fastest_execution_id: fastest.map(|(id, _)| id),
            slowest_execution_id: slowest.map(|(id, _)| id),
            duration_spread_ms,
            lowest_cost_execution_id,
            highest_cost_execution_id,
            cost_spread_micro_usd,
            token_spread,
            all_same_status,
            differing_output_stages,
            output_diffs,
        },
    })
}

#[cfg(test)]
mod tests {
    use kata_types::steering::MAX_STEERING_GUIDANCE_BYTES;

    use super::*;

    #[test]
    fn approval_guidance_bounds_and_live_steering_monotonic_seq() {
        let exec = match admit_execution(&AdmitExecutionCommand {
            execution_id: "ex-1".to_owned(),
            workflow_name: "demo".to_owned(),
            submitted_by: Some("alice".to_owned()),
            repo: Some("org/kata".to_owned()),
            program_digest_hex: None,
            stage_ids: vec!["review".to_owned()],
            now_ms: 1_000,
        }) {
            AdmitExecutionDecision::Admitted { execution, .. } => *execution,
            AdmitExecutionDecision::Refused { reason, .. } => panic!("{reason}"),
        };

        let (exec, gate) = match park_approval_gate(&ParkApprovalGateCommand {
            execution: exec,
            gate_id: "gate-1".to_owned(),
            assignment_id: "att-1".to_owned(),
            stage_name: "review".to_owned(),
            reason: "review needed".to_owned(),
            existing_gate: None,
            now_ms: 1_100,
        }) {
            ParkApprovalGateDecision::Parked {
                execution, gate, ..
            } => (*execution, *gate),
            ParkApprovalGateDecision::Refused { reason, .. } => panic!("{reason}"),
        };
        assert_eq!(gate.awaiting_since_ms, Some(1_100));

        // Oversized guidance > 16 KiB refused.
        let oversized = resolve_approval_gate(&ResolveApprovalGateCommand {
            execution: exec.clone(),
            gate: gate.clone(),
            approved: true,
            principal: "op-1".to_owned(),
            guidance: Some("x".repeat(MAX_STEERING_GUIDANCE_BYTES + 1)),
            current_max_steering_seq: 0,
            now_ms: 1_200,
        });
        assert!(matches!(
            oversized,
            ResolveApprovalGateDecision::Refused { ref code, .. } if code == "invalid_guidance"
        ));

        // Valid guidance accepted; audit detail never leaks raw text.
        let (exec, resolved_gate, steer1, audit) =
            match resolve_approval_gate(&ResolveApprovalGateCommand {
                execution: exec,
                gate,
                approved: true,
                principal: "op-1".to_owned(),
                guidance: Some("secret-strategy-focus-on-unit-tests".to_owned()),
                current_max_steering_seq: 0,
                now_ms: 1_200,
            }) {
                ResolveApprovalGateDecision::Resolved {
                    execution,
                    gate,
                    steering,
                    audit_detail,
                    ..
                } => (*execution, *gate, *steering.unwrap(), audit_detail),
                ResolveApprovalGateDecision::Refused { reason, .. } => panic!("{reason}"),
            };
        assert_eq!(steer1.seq, 1);
        assert!(!audit.contains("secret-strategy"));
        assert!(audit.contains("blake3="));

        // Double approval race refused.
        let double = resolve_approval_gate(&ResolveApprovalGateCommand {
            execution: exec.clone(),
            gate: resolved_gate,
            approved: true,
            principal: "op-2".to_owned(),
            guidance: None,
            current_max_steering_seq: 1,
            now_ms: 1_201,
        });
        assert!(matches!(
            double,
            ResolveApprovalGateDecision::Refused { ref code, .. } if code == "gate_already_resolved"
        ));

        // Live steering allocates seq=2 when attempt active, refuses when absent.
        let no_att = record_live_steering(&RecordLiveSteeringCommand {
            execution: exec.clone(),
            active_attempt_id: None,
            active_worker_id: None,
            guidance: "steer now".to_owned(),
            principal: "op-1".to_owned(),
            current_max_steering_seq: 1,
            now_ms: 1_300,
        });
        assert!(matches!(
            no_att,
            RecordLiveSteeringDecision::Refused { ref code, .. } if code == STEER_NO_ACTIVE_ATTEMPT
        ));

        let live = record_live_steering(&RecordLiveSteeringCommand {
            execution: exec,
            active_attempt_id: Some("att-2".to_owned()),
            active_worker_id: Some("node-1".to_owned()),
            guidance: "keep tests deterministic".to_owned(),
            principal: "op-1".to_owned(),
            current_max_steering_seq: 1,
            now_ms: 1_301,
        });
        match live {
            RecordLiveSteeringDecision::Recorded {
                response,
                record,
                audit_detail,
            } => {
                assert_eq!(response.seq, 2);
                assert_eq!(record.seq, 2);
                assert!(response.delivered);
                assert!(!audit_detail.contains("deterministic"));
            }
            RecordLiveSteeringDecision::Refused { reason, .. } => panic!("{reason}"),
        }
    }
}
