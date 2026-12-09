//! Deterministic, serializable state, event, effect, and command types for the
//! sans-IO DAG stepper (ADR 0009 Wave 2).
//!
//! All associative collections use [`BTreeMap`] / [`BTreeSet`] exclusively —
//! zero `HashMap` / `HashSet` iteration — guaranteeing byte-identical JSON
//! output across native Linux and `wasm32-wasip1`.

use std::collections::{BTreeMap, BTreeSet};

use kata_program_ir::execution_program::ExecutionProgram;
use kata_program_ir::execution_program::expansion::ExpansionRecord;
use kata_program_ir::execution_program::input_wait::InputWaitRecord;
use kata_program_ir::execution_program::select::SelectRecord;
use kata_program_ir::invocation_plan::InvocationRoleKind;
use kata_types::effect::ProviderFailureClass;
use kata_types::execution::{CandidateTreePin, ExecutionValidationEvidence};
use kata_types::params::InvocationParam;
use kata_types::workflow::WorkspaceEffectOp;
use serde::{Deserialize, Serialize};
use smol_str::SmolStr;

use crate::dag::{
    ApprovalGateState, ExecutionLifecycleStatus, ExecutionTransition, SteeringRecord,
};

/// Runtime lifecycle of one stage in [`DagSnapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageRunStatus {
    Pending,
    AwaitingContext,
    AwaitingMemory,
    AwaitingInput,
    AwaitingApproval,
    AwaitingTimer,
    Running,
    AwaitingWorkApply,
    AwaitingWorkMerge,
    AwaitingChild,
    AwaitingFanout,
    Completed,
    Failed,
    Skipped,
    Cancelled,
}

impl StageRunStatus {
    /// True iff the stage is in a terminal state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Skipped | Self::Cancelled
        )
    }

    /// True iff the stage currently occupies a concurrency slot or awaits an
    /// active host-side mutation/merge.
    #[must_use]
    pub const fn is_in_flight(self) -> bool {
        matches!(
            self,
            Self::Running
                | Self::AwaitingWorkApply
                | Self::AwaitingWorkMerge
                | Self::AwaitingChild
                | Self::AwaitingFanout
        )
    }
}

/// Serializable `PanelWalk` failure-retry state for a stage attempt chain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanelWalkState {
    pub member: usize,
    pub transient_reruns: u32,
    pub offline_loss_reruns: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused_labels: Vec<SmolStr>,
}

/// Per-stage runtime tracking inside [`DagSnapshot`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StageRuntimeState {
    pub stage_id: SmolStr,
    pub status: StageRunStatus,
    pub active_runtime_stage: SmolStr,
    pub attempt_ordinal: u32,
    pub iteration: u32,
    pub validate_attempt: u32,
    #[serde(default)]
    pub panel_walk: PanelWalkState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rendered_prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_envelope: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub approval_granted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_gate_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_guidance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_coordinate: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undeclared_outputs: Vec<SmolStr>,
}

impl StageRuntimeState {
    #[must_use]
    pub fn new(stage_id: SmolStr) -> Self {
        Self {
            active_runtime_stage: stage_id.clone(),
            stage_id,
            status: StageRunStatus::Pending,
            attempt_ordinal: 0,
            iteration: 0,
            validate_attempt: 0,
            panel_walk: PanelWalkState::default(),
            last_rendered_prompt: None,
            pending_envelope: None,
            output: None,
            error: None,
            approval_granted: false,
            approval_gate_id: None,
            approval_guidance: None,
            work_coordinate: None,
            undeclared_outputs: Vec::new(),
        }
    }
}

/// Recorded `/work` head state at one `WorkTreeHeadCoordinate`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkHeadState {
    pub coordinate: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_commit_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_commit_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_delta_artifact_id: Option<String>,
    #[serde(default)]
    pub apply_count: u32,
}

/// Lazy workspace/target/candidate context supplied by the host via
/// [`StepEvent::TemplateContextProvided`].
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TemplateContextData {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_candidate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_tree_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_branch: Option<String>,
}

/// Serializable `LoopSpend` mirror for deterministic snapshots.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopSpendSnapshot {
    pub micro_usd: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_unknown: Option<String>,
    pub tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_unknown: Option<String>,
}

impl LoopSpendSnapshot {
    #[must_use]
    pub fn to_ir(&self) -> kata_program_ir::loops::LoopSpend {
        kata_program_ir::loops::LoopSpend {
            micro_usd: self.micro_usd,
            cost_unknown: self.cost_unknown.clone(),
            tokens: self.tokens,
            tokens_unknown: self.tokens_unknown.clone(),
        }
    }

    pub fn charge(&mut self, stage: &str, record: &serde_json::Value) {
        let mut ir = self.to_ir();
        ir.charge(stage, record);
        self.micro_usd = ir.micro_usd;
        self.cost_unknown = ir.cost_unknown;
        self.tokens = ir.tokens;
        self.tokens_unknown = ir.tokens_unknown;
    }
}

/// Runtime state of one `review_loops[idx]` expansion.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LoopRuntimeState {
    pub loop_index: usize,
    pub iteration: u32,
    pub body_cursor: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    #[serde(default)]
    pub spend: LoopSpendSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_worker_output: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_feedback: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<kata_program_ir::execution_program::expansion::ExpansionMember>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verdicts: Vec<kata_program_ir::execution_program::expansion::ExpansionVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<ExpansionRecord>,
    #[serde(default)]
    pub awaiting_escalation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_reason: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub rollover_persisted_gens: BTreeSet<u32>,
}

/// Runtime state of a static `topology(..)` child member.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TopologyMemberState {
    pub child_stage: SmolStr,
    pub role: SmolStr,
    pub kind: InvocationRoleKind,
    pub agent: Option<SmolStr>,
    pub required: bool,
    pub status: StageRunStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owned_paths: Vec<SmolStr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
}

/// Runtime state of a static `topology(..)` or `dynamic_fanout` stage expansion.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TopologyRuntimeState {
    pub parent_stage: SmolStr,
    pub dynamic_fanout: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_output: Option<serde_json::Value>,
    #[serde(default)]
    pub children: BTreeMap<SmolStr, TopologyMemberState>,
    #[serde(default)]
    pub work_merged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum_unmet_reason: Option<String>,
    #[serde(default)]
    pub settled: bool,
}

/// Runtime state of an `Invoke` (`subworkflow`) stage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SubworkflowRuntimeState {
    pub parent_stage: SmolStr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_execution_id: Option<String>,
    pub child_program_hash: String,
    pub status: ExecutionLifecycleStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Runtime state of a blocking `human_request_queue` input wait.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputWaitRuntimeState {
    pub request_id: SmolStr,
    pub target_stage: SmolStr,
    pub parked_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved: Option<InputWaitRecord>,
}

/// Kind of parked timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimerKind {
    DurableSleep,
    TransientRetryBackoff,
}

/// Runtime state of a parked timer (`Wait(For|Until)` or transient retry backoff).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimerRuntimeState {
    pub timer_id: String,
    pub stage_name: SmolStr,
    pub kind: TimerKind,
    pub wake_at_ms: u64,
    pub fired: bool,
}

/// Workflow- and stage-scoped cost/token budget tracking.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetRuntimeState {
    pub workflow_micro_usd: u64,
    pub workflow_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_unknown_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens_unknown_stage: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub stage_micro_usd: BTreeMap<SmolStr, u64>,
    #[serde(default)]
    pub workflow_warn_emitted: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub stage_warn_emitted: BTreeSet<SmolStr>,
}

/// Terminal closeout summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseoutState {
    pub terminal_status: ExecutionLifecycleStatus,
    pub finished_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default)]
    pub parked_unjudged_candidate: bool,
}

/// Complete deterministic DAG execution snapshot persisted across `step_dag` calls.
/// Serde helper for `BTreeMap<usize, V>` that survives internally-tagged enum
/// buffering (`#[serde(tag = "op")]` on `ControlCoreCommand`). Serde's
/// `ContentDeserializer` passes JSON object keys as `Content::String("0")` rather
/// than delegating string-to-integer parsing like `serde_json` does directly.
mod serde_usize_map {
    use std::collections::BTreeMap;
    use std::fmt;

    use serde::de::{self, Deserializer, MapAccess, Visitor};
    use serde::ser::{SerializeMap, Serializer};
    use serde::{Deserialize, Serialize};

    struct UsizeKey(usize);

    impl<'de> Deserialize<'de> for UsizeKey {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            struct KeyVisitor;

            impl Visitor<'_> for KeyVisitor {
                type Value = UsizeKey;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a non-negative integer or base-10 stringified usize key")
                }

                fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
                where
                    E: de::Error,
                {
                    usize::try_from(v).map(UsizeKey).map_err(E::custom)
                }

                fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
                where
                    E: de::Error,
                {
                    usize::try_from(v).map(UsizeKey).map_err(E::custom)
                }

                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
                where
                    E: de::Error,
                {
                    v.parse::<usize>().map(UsizeKey).map_err(E::custom)
                }
            }

            deserializer.deserialize_any(KeyVisitor)
        }
    }

    pub fn serialize<S, V>(map: &BTreeMap<usize, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        V: Serialize,
    {
        let mut ser = serializer.serialize_map(Some(map.len()))?;
        for (k, v) in map {
            ser.serialize_entry(&k.to_string(), v)?;
        }
        ser.end()
    }

    pub fn deserialize<'de, D, V>(deserializer: D) -> Result<BTreeMap<usize, V>, D::Error>
    where
        D: Deserializer<'de>,
        V: Deserialize<'de>,
    {
        struct MapVisitor<V>(std::marker::PhantomData<V>);

        impl<'de, V: Deserialize<'de>> Visitor<'de> for MapVisitor<V> {
            type Value = BTreeMap<usize, V>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map keyed by usize or stringified usize")
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut out = BTreeMap::new();
                while let Some((UsizeKey(k), v)) = access.next_entry::<UsizeKey, V>()? {
                    out.insert(k, v);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_map(MapVisitor(std::marker::PhantomData))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DagSnapshot {
    pub execution_id: String,
    pub workflow_name: SmolStr,
    pub program_hash: String,
    pub status: ExecutionLifecycleStatus,
    pub submitted_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    #[serde(default)]
    pub cancel_requested: bool,
    #[serde(default)]
    pub pause_requested: bool,
    #[serde(default)]
    pub walked_away: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub walk_away_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invocation_params: Vec<InvocationParam>,
    pub stages: BTreeMap<SmolStr, StageRuntimeState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub outputs: BTreeMap<SmolStr, serde_json::Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub work_heads: BTreeMap<String, WorkHeadState>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "serde_usize_map"
    )]
    pub select_records: BTreeMap<usize, SelectRecord>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "serde_usize_map"
    )]
    pub loops: BTreeMap<usize, LoopRuntimeState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub topologies: BTreeMap<SmolStr, TopologyRuntimeState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub subworkflows: BTreeMap<SmolStr, SubworkflowRuntimeState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub approval_gates: BTreeMap<String, ApprovalGateState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub input_waits: BTreeMap<SmolStr, InputWaitRuntimeState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub external_inputs: BTreeMap<SmolStr, Vec<serde_json::Value>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub memory_snapshots: BTreeMap<SmolStr, serde_json::Value>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pending_memory_queries: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub template_contexts: BTreeMap<SmolStr, TemplateContextData>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub timers: BTreeMap<String, TimerRuntimeState>,
    #[serde(default)]
    pub budget: BudgetRuntimeState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub validation_reports: Vec<ExecutionValidationEvidence>,
    #[serde(default)]
    pub steering_seq: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steering_records: Vec<SteeringRecord>,
    pub next_transition_seq: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transitions: Vec<ExecutionTransition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closeout: Option<CloseoutState>,
}

/// One external fact fed into [`crate::stepper::step_dag`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum StepEvent {
    /// Host provided lazy workspace/target/candidate context for a stage.
    TemplateContextProvided {
        stage_id: SmolStr,
        context: TemplateContextData,
    },
    /// A dispatched command or agent attempt completed on a worker.
    StageCompleted {
        runtime_stage: SmolStr,
        envelope: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        work_delta_artifact_id: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        observed_changed_files: Vec<SmolStr>,
        #[serde(default)]
        enforce_output_closure: bool,
    },
    /// A dispatched command or agent attempt failed on a worker or settled lost.
    StageFailed {
        runtime_stage: SmolStr,
        error: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider_failure: Option<ProviderFailureClass>,
        #[serde(default)]
        offline_node_loss: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        terminal_charge: Option<serde_json::Value>,
    },
    /// Host finished applying a stage's `/work` delta to its coordinate head.
    WorkDeltaApplied {
        runtime_stage: SmolStr,
        work_coordinate: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_candidate_commit_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_tree_id: Option<String>,
    },
    /// Host finished merging parallel/fanout branch `/work` heads at a join/settle.
    WorkFanInMerged {
        join_stage: SmolStr,
        target_coordinate: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_candidate_commit_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_tree_id: Option<String>,
        /// Non-empty when branches contested the same path (`work_fanin_conflict`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        contested_paths: Vec<SmolStr>,
    },
    /// Operator approved or rejected a parked approval gate with optional `<= 16 KiB` guidance.
    ApprovalDecided {
        gate_id: String,
        approved: bool,
        principal: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        guidance: Option<String>,
    },
    /// Host finished an in-graph `workspace_effect` operation.
    WorkspaceEffectCompleted {
        runtime_stage: SmolStr,
        op: WorkspaceEffectOp,
        output: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_candidate_commit_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_committed_commit_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_tree_id: Option<String>,
    },
    /// Host failed an in-graph `workspace_effect` operation.
    WorkspaceEffectFailed {
        runtime_stage: SmolStr,
        op: WorkspaceEffectOp,
        error: String,
    },
    /// A spawned child subworkflow execution registered its `child_execution_id`.
    ChildExecutionSpawned {
        parent_stage: SmolStr,
        child_execution_id: String,
    },
    /// A spawned child subworkflow execution reached a terminal state.
    ChildExecutionTerminal {
        parent_stage: SmolStr,
        child_execution_id: String,
        status: ExecutionLifecycleStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// An operator answered a blocking human request.
    HumanInputAnswered {
        request_id: SmolStr,
        answer: String,
        principal: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        steering_id: Option<u64>,
    },
    /// A blocking human request timed out and resolves to its `default_assumption`.
    HumanInputTimedOut { request_id: SmolStr },
    /// A parked timer (durable sleep or transient retry backoff) fired at `now_ms`.
    TimerFired { timer_id: String },
    /// Host answered a `QueryMemorySnapshot` effect.
    MemorySnapshotResolved {
        query_id: String,
        stage_name: SmolStr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expose_as: Option<SmolStr>,
        snapshot: serde_json::Value,
    },
    /// Side-channel external input delivered to an execution channel.
    ExternalInputReceived {
        channel_id: SmolStr,
        payload: serde_json::Value,
    },
    /// Operator recorded live steering guidance.
    LiveSteeringRecorded {
        principal: String,
        guidance: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        assignment_id: Option<String>,
    },
    /// Execution cancel requested.
    CancelRequested {
        actor: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Execution pause requested.
    PauseRequested {
        actor: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Execution resume requested.
    ResumeRequested { actor: String },
}

/// Explicit host-side effect emitted by [`crate::stepper::init_dag`] /
/// [`crate::stepper::step_dag`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum StepEffect {
    DispatchCommand {
        runtime_stage: SmolStr,
        base_stage: SmolStr,
        command: String,
        work_coordinate: String,
        cacheable: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        produces_files: Vec<SmolStr>,
        timeout_ms: u64,
        attempt_ordinal: u32,
        iteration: u32,
    },
    DispatchAgent {
        runtime_stage: SmolStr,
        base_stage: SmolStr,
        agent_label: SmolStr,
        prompt: String,
        work_coordinate: String,
        cacheable: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output_schema: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        produces_files: Vec<SmolStr>,
        timeout_ms: u64,
        attempt_ordinal: u32,
        iteration: u32,
        panel_member_index: usize,
    },
    RequestTemplateContext {
        runtime_stage: SmolStr,
        base_stage: SmolStr,
        needs_workspace: bool,
        needs_target: bool,
        needs_workspace_effect_candidate: bool,
    },
    ApplyWorkDelta {
        runtime_stage: SmolStr,
        base_stage: SmolStr,
        work_coordinate: String,
        delta_artifact_id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        observed_changed_files: Vec<SmolStr>,
    },
    MergeWorkFanIn {
        join_stage: SmolStr,
        target_coordinate: String,
        branch_coordinates: Vec<String>,
    },
    ParkApprovalGate {
        gate_id: String,
        stage_name: SmolStr,
        runtime_stage: SmolStr,
        reason: String,
        awaiting_since_ms: u64,
        kind: String,
    },
    ExecuteWorkspaceEffect {
        runtime_stage: SmolStr,
        base_stage: SmolStr,
        op: WorkspaceEffectOp,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        target: String,
        expected_candidate: String,
        delivered_commit: String,
        candidate_tree_id: String,
        pin: CandidateTreePin,
    },
    SpawnChildExecution {
        parent_stage: SmolStr,
        child_pack: SmolStr,
        child_program_hash: String,
        #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
        params: serde_json::Map<String, serde_json::Value>,
        bound_child_program: Box<ExecutionProgram>,
    },
    CancelChildExecutions {
        child_execution_ids: Vec<String>,
        reason: String,
    },
    ParkInputWait {
        request_id: SmolStr,
        target_stage: SmolStr,
        question: String,
        default_assumption: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_at_ms: Option<u64>,
    },
    ParkTimer {
        timer_id: String,
        stage_name: SmolStr,
        kind: TimerKind,
        wake_at_ms: u64,
        reason: String,
    },
    QueryMemorySnapshot {
        query_id: String,
        stage_name: SmolStr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expose_as: Option<SmolStr>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        kinds: Vec<SmolStr>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        statuses: Vec<SmolStr>,
        max_objects: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        query: Option<String>,
        memory_scope: kata_types::memory::MemoryScope,
    },
    PersistMemoryWriteback {
        writeback_id: SmolStr,
        stage_name: SmolStr,
        field: SmolStr,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        kinds: Vec<SmolStr>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        statuses: Vec<SmolStr>,
        max_objects: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope_tier: Option<SmolStr>,
        payload: serde_json::Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rollover_memory_key: Option<String>,
    },
    RecordBudgetWarn {
        scope: String,
        observed_micro_usd: u64,
        limit_micro_usd: u64,
    },
    RecordWalkAwayHalt {
        synthetic_stage: SmolStr,
        bound_kind: String,
        reason: String,
    },
    RecordSelectDecision {
        route_index: usize,
        record: SelectRecord,
    },
    RecordExpansionOutcome {
        stage_name: SmolStr,
        record: ExpansionRecord,
    },
    RecordOutputClosureViolation {
        runtime_stage: SmolStr,
        undeclared_paths: Vec<SmolStr>,
    },
    ParkUnjudgedCandidate {
        execution_id: String,
        loop_worker_stage: SmolStr,
        reason: String,
    },
    RecordExecutionTerminal {
        execution_id: String,
        status: ExecutionLifecycleStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        finished_at_ms: u64,
    },
}

/// Command to initialize a new deterministic DAG execution from a checked
/// [`ExecutionProgram`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InitDagCommand {
    pub execution_id: String,
    pub program: ExecutionProgram,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invocation_params: Vec<InvocationParam>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_work_head: Option<WorkHeadState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted_by: Option<String>,
    pub now_ms: u64,
}

/// Output of [`crate::stepper::init_dag`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InitDagDecision {
    pub snapshot: Box<DagSnapshot>,
    pub effects: Vec<StepEffect>,
}

/// Command to advance a [`DagSnapshot`] by one [`StepEvent`] at `now_ms`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StepDagCommand {
    pub program: ExecutionProgram,
    pub snapshot: DagSnapshot,
    pub event: StepEvent,
    pub now_ms: u64,
}

/// Output of [`crate::stepper::step_dag`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StepDagDecision {
    pub snapshot: Box<DagSnapshot>,
    pub effects: Vec<StepEffect>,
}

/// One timestamped event in a [`ReplayDagCommand`] log.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimestampedStepEvent {
    pub event: StepEvent,
    pub now_ms: u64,
}

/// Command to deterministically fold `(init, events)` into a final [`DagSnapshot`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReplayDagCommand {
    pub init: InitDagCommand,
    pub events: Vec<TimestampedStepEvent>,
}

/// Output of [`crate::stepper::replay_dag`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReplayDagDecision {
    pub snapshot: Box<DagSnapshot>,
    pub all_effects: Vec<StepEffect>,
    pub events_applied: usize,
}
