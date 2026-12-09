//! Workflow submission executor — backs `POST /api/v1/executions`.
//!
//! The HTTP API layer accepts executable workflows only after Starlark native
//! graph construction has produced a checked definition and compiled it into
//! the canonical `ExecutionProgram` IR. Dedicated programmatic API sources also
//! compile directly to that IR. `WorkflowExecutor` persists the exact program,
//! registers it with the dispatcher, spawns `WorkflowRunner::new_from_program`
//! in the background, and reports results through the execution registry.
//!
//! ## Concurrency model
//!
//! Each submission runs on its own tokio task. Execution reads project current
//! durable lifecycle, checked-program and assignment authority plus retained
//! evidence. Reading historical executions does not populate program/name caches
//! or register executable authority with the dispatcher.
//!
//! ## Worker selection
//!
//! A submission fails immediately with `ExecutorError::NoWorkers`
//! when no live worker is registered at the moment of submission.
//! The API handler surfaces that as `503 Service Unavailable` —
//! differentiating it from bad input (`400`) so clients can retry
//! later on a known-transient condition. If a more patient behaviour
//! is desired (wait up to N seconds for a worker to appear), wrap
//! the call in `tokio::time::timeout` before invoking
//! `WorkflowExecutor::submit_execution_program`.
//!
//! ## Module map
//!
//! `WorkflowExecutor` is one type whose inherent methods are split by concern;
//! this file holds the type, its construction, the compile/check faces and the
//! durable-program decode door (`execution_program_from_json`).
//!
//! - `admission` — admission gate, residency budget, fatal signal, task tracking.
//! - `submit`, `submitted_run` — the submit pipeline and the run it spawns.
//! - `agent_run` — one-shot BYO agent runs.
//! - `children` — sub-workflow child spawning and cancellation fan-out.
//! - `recovery`, `resume` — boot recovery planning/activation and resumed runs.
//! - `closeout` — closeout parking and `Terminalizing` repair.
//! - `chain` — authority-chain witnesses and the workflow-level failure.
//! - `read_model`, `observation` — execution reads and live observation.
//! - `approval`, `cancel`, `park_promote` — the operator doors.
//! - `controller_application`, `controller_reconcile` — controller decisions.

use std::collections::BTreeMap;
use std::collections::HashSet;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use dashmap::DashMap;
use futures::FutureExt as _;
use kata_core::operational::InvokeChildOutcome;
use kata_core::operational::projection::NucleusMismatch;
use kata_core::store::{SqliteNativeMemoryStore, SqliteWorkflowStore};
use kata_effects_contract::{
    ExecutionWorkspaceHandle, ExecutionWorkspaceKey, ExecutionWorkspaceProvider, ParkedWorkspace,
    PromotedWorkspace,
};
use kata_program::execution_program::{
    DURABLE_EXECUTION_CLASS_REFUSAL_RECOURSE, EXECUTION_PROGRAM_SCHEMA_VERSION, ExecutionProgram,
    rederive_program_hash,
};
use kata_program::preflight::WorkflowCompiledArtifact;
use kata_transport::WorkerPoolSupervisor;
use kata_types::agent_run::{
    AgentRunAgentCapability, AgentRunCapabilities, AgentRunFeatureFlags, AgentRunId,
    AgentRunLocalCapacity, AgentRunOutput, AgentRunRequest, AgentRunResult, AgentRunStatus,
    SUPPORTED_AGENT_RUN_LABELS,
};
use kata_types::cache::TokenUsage;
use kata_types::error::{KataError, KataResult};
use kata_types::execution_contract::EARLIER_SCHEMA_RECOURSE;
use kata_types::review_loop::{ControllerApplicationAction, ControllerDecision};
use kata_types::target::{ExecutionTarget, TargetRefusal, TargetSpec};
use kata_types::worker::WorkerInventory;
use kata_types::workflow::{StageId, WorkflowSourceFormat};
use kata_types::workspace_awareness::{
    ExecutionWorkspacePromotion, ExecutionWorkspaceSnapshot, WORKSPACE_AWARENESS_SCHEMA_VERSION,
    WorkspaceAwarenessSnapshot,
};
use kata_workflow::dispatcher::{Dispatcher, StartupRecoveryGuard};
use kata_workflow::execution_lifecycle::{CleanupDisposition, ExecutionLifecycleFace};
use kata_workflow::execution_program_store::{
    ExecutionInvocation, ExecutionLifecycleRecord, ExecutionLifecycleState,
    ExecutionTerminalReason, execution_program_metadata,
};
use kata_workflow::runner::{ChildInvocation, ChildInvoker, WorkflowRunner};
use smol_str::SmolStr;
use tracing::{error, info, warn};
use ulid::Ulid;

// `ExecutionStatus`, `ExecutionRecord`, and `PendingApproval` live in
// `kata-types` so the SDK and the server share one canonical Rust
// definition. Re-exports keep the `kata_api::executor` public surface:
// `kata_api::executor::ExecutionRecord` and friends still resolve from the api crate. The
// `execution_record_from_assignments_with_program_and_evidence` constructor stays in this
// crate (`record.rs`) because it depends on
// `kata_workflow::attempt_delivery::ChainAssignmentState`, which `kata-types` cannot depend
// on without dragging the operational store and dispatcher in.
pub use kata_types::approval::PendingApproval;
pub use kata_types::execution::{
    CHECK_ARTIFACT_EVIDENCE_SCHEMA_VERSION, CHECKED_DISPATCH_GUARD_ID,
    CHECKED_DISPATCH_POLICY_FIELDS, CONTROLLER_APPLICATION_EVIDENCE_SCHEMA_VERSION,
    CONTROLLER_DECISION_EVIDENCE_SCHEMA_VERSION, CandidateTreePin,
    EXTERNAL_INPUT_EVIDENCE_SCHEMA_VERSION, EXTERNAL_INPUT_TEXT_MAX_CHARS,
    ExecutionCheckArtifactEvidence, ExecutionCheckedRuntimeAuthorityEvidence,
    ExecutionCloseoutEvidence, ExecutionControllerApplicationContext,
    ExecutionControllerApplicationEvidence, ExecutionControllerApplicationRecoveryEvidence,
    ExecutionControllerApplicationSideEffectEvidence, ExecutionControllerApplyFinalizeRequest,
    ExecutionControllerApplyRequest, ExecutionControllerApplyResponse,
    ExecutionControllerCompletionEvidence, ExecutionControllerDecisionEvidence,
    ExecutionControllerDecisionScopeEvidence, ExecutionControllerMemoryPolicyApplicationEvidence,
    ExecutionControllerMemoryPolicyEvidence, ExecutionControllerMemoryProposalEvidence,
    ExecutionControllerRuntimePolicyEvidence, ExecutionEvidence,
    ExecutionExternalInputAppendRequest, ExecutionExternalInputAppendResponse,
    ExecutionExternalInputEvidence, ExecutionHumanRequestAnswerRequest,
    ExecutionHumanRequestAnswerResponse, ExecutionHumanRequestEvidence,
    ExecutionMemorySelectorEvidence, ExecutionMemoryWritebackEvidence, ExecutionProgramIdentity,
    ExecutionRecord, ExecutionStatus, ExecutionValidationCandidateEvidence,
    ExecutionValidationCriterionEvidence, ExecutionValidationCriterionStatus,
    ExecutionValidationEvidence, HUMAN_REQUEST_ANSWER_SUMMARY_MAX_CHARS,
    HUMAN_REQUEST_EVIDENCE_SCHEMA_VERSION, MEMORY_WRITEBACK_EVIDENCE_SCHEMA_VERSION,
    VALIDATION_CRITERION_EVIDENCE_SCHEMA_VERSION,
};

/// Sentinel `stage_name` for the synthetic `Failed` stage the executor
/// records on the authority chain when `WorkflowRunner::run()` errors before
/// any real stage assignment lands. These errors are durable, not held
/// process-locally, so they survive a main restart —
/// `execution_record_from_assignments_with_program_and_evidence` reads them back as the
/// execution-level error string.
///
/// The name says the failure is workflow-level (no stage executed); the
/// double-underscore prefix marks it as a kata-reserved sentinel that
/// no operator-authored workflow would collide with. SSE consumers
/// see the literal stage name in `LedgerEvent.stage_name`,
/// so a self-describing token reads better than a one-off acronym.
pub const WORKFLOW_LEVEL_STAGE_NAME: &str = "__workflow__";

/// Stage name used for one-shot BYO agent runs submitted through
/// `POST /api/v1/agents/run`.
///
/// This is defined by the checked IR compiler so the API projection cannot
/// drift from the stage name used to build the retained `ExecutionProgram`.
pub use kata_program::execution_program::AGENT_RUN_STAGE_NAME;

mod admission;
mod agent_run;
mod approval;
mod cancel;
#[cfg(test)]
mod cancel_latch_tests;
mod chain;
mod children;
mod closeout;
mod controller_application;
mod controller_reconcile;
mod error;
mod evidence_merge;
#[cfg(test)]
mod frozen_landing_branch_tests;
mod input_await;
mod input_wait_answers;
mod invocation_graph;
mod loop_candidate;
mod memory_writeback;
mod observation;
mod park_promote;
mod persist;
mod projections;
mod promotion;
mod read_model;
mod record;
mod recovery;
mod resume;
mod stop_discharge;
mod submit;
mod submitted_run;
mod validation_gate;
mod worker_selection;

pub use admission::{AcceptFn, Acceptance};
use admission::{
    ActiveExecutionResidency, AdmissionGate, AuthoritativeDriveGuard, ExecutorFatalSignal,
    PendingResidencyReservation, release_terminal_target_pins,
};
pub use cancel::CancelOutcome;
use cancel::adopt_a_latched_cancel;
pub use chain::persist_workflow_level_failure_for_program;
use chain::{
    ChainTerminalWitness, chain_terminal_witness, deciding_plane_assignment,
    execution_chain_history_is_empty, execution_has_real_stage_that_ended_without_completing,
    execution_has_stage_that_ended_without_completing, repair_workflow_level_failure_if_present,
    terminal_lifecycle_for_run,
};
use children::cancel_invoked_children_at_terminal_intent;
use closeout::{CloseoutPark, recorded_closeout_park_refusal};
pub(crate) use error::approval_door_error;
pub use error::{ApprovalFailure, ExecutorError, WorktreeFailure};
pub use park_promote::persist_parked_candidate_evidence;
use park_promote::{parked_ref_name_for_label, recorded_parked_candidate_binds};
pub use recovery::{ExecutionRecoveryOutcome, ExecutionRecoveryPlan};
use resume::detached_for_restart_recovery;
pub use submit::SubmissionPrincipal;
use submit::{
    AdmittingWorkspaceReadiness, SubmitWorkspaceSetupFailure, external_input_claim_key,
    external_input_effectively_matches, external_input_evidence_from_request,
    external_input_for_key,
};

use evidence_merge::execution_evidence_from_records;
use memory_writeback::WorkflowIterationWriteback;
pub use memory_writeback::persist_workflow_memory_writebacks;
use persist::persist_human_request_answer_evidence;
pub use persist::{persist_controller_application_evidence, persist_execution_admission_evidence};
use projections::{
    answered_human_request_projection, bounded_human_request_answer_summary,
    checked_external_input_text, execution_human_request_evidence_for_program,
    execution_workspace_worktree_snapshot, external_input_projection,
    workspace_awareness_snapshot_from_records,
};
use promotion::{
    execution_workspace_parking_summary, execution_workspace_promotion_summary,
    promotion_with_promoted_workspace,
};
pub use record::{
    CHECKED_PROGRAM_UNREADABLE_WARNING_PREFIX, WALKAWAY_HALT_WARNING_PREFIX,
    execution_record_from_assignments_with_program_and_evidence,
};
pub(crate) use stop_discharge::StopDischargeAssertion;
use validation_gate::{ValidationCriteriaGate, validation_criteria_gate};
use worker_selection::{
    agent_run_execution_program, agent_run_result_from_latched_intent,
    agent_run_result_from_stage_scope,
};

const AGENT_RUN_TIMEOUT_ERROR_PREFIX: &str = "agent run exceeded timeout_ms=";
// The answered-status string is owned by `kata-types` so the four crates that
// test against it cannot drift apart; this crate keeps the short local name.
use kata_types::execution::HUMAN_REQUEST_ANSWER_STATUS;

const fn terminal_reason_code(outcome: ExecutionLifecycleState) -> &'static str {
    match outcome {
        ExecutionLifecycleState::Completed => "completed",
        ExecutionLifecycleState::Failed => "failed",
        ExecutionLifecycleState::Cancelled => "cancelled",
        ExecutionLifecycleState::TimedOut => "timed_out",
        ExecutionLifecycleState::Admitting
        | ExecutionLifecycleState::Running
        | ExecutionLifecycleState::Terminalizing => "invalid_nonterminal_outcome",
    }
}

/// Result of a per-stage output query from [`WorkflowExecutor::get_stage_output`].
///
/// Distinct variants let the HTTP handler return the exact status code
/// without string-matching or a secondary lookup.
#[derive(Debug)]
pub enum StageOutputResult {
    /// Execution id was not found in the ledger or workflow name index.
    ExecutionNotFound,
    /// The execution is known but no assignment for `stage_name` has
    /// appeared in the ledger. Either the stage name is wrong or the
    /// stage has not yet been dispatched.
    StageNotFound,
    /// The stage has at least one ledger assignment but none have
    /// reached `Completed` status yet.
    NotYetComplete,
    /// The stage completed. Carries its output value
    /// (`serde_json::Value::Null` when the stage emitted no output).
    Completed(serde_json::Value),
}

/// Summary counts from a boot-time controller-application reconcile sweep.
///
/// Returned by
/// [`WorkflowExecutor::reconcile_claimed_controller_applications_at_boot`] for
/// logging + tests. Every `apply_claimed` controller-application claim found in
/// the durable ledger lands in exactly one of `reconciled` / `left_claimed` /
/// `errored`; `scanned` counts all claims considered. The sweep is reconcile-
/// only and fail-closed — a claim whose side effect is not yet observable stays
/// `apply_claimed` (counted in `left_claimed`), never marked applied.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BootControllerApplicationReconcileSummary {
    /// `apply_claimed` claims whose side effect was already visible and are now
    /// reconciled-applied (`recovery.mode = "reconcile_observed"`).
    pub reconciled: u64,
    /// `apply_claimed` claims whose side effect is not yet observable; left
    /// `apply_claimed` for a later operator-driven retry (fail-closed).
    pub left_claimed: u64,
    /// Claims whose per-claim reconcile attempt returned an error; logged and
    /// skipped so boot continues.
    pub errored: u64,
    /// Total `apply_claimed` claims considered across all executions.
    pub scanned: u64,
}

/// Handle the API handler threads through `AppState`.
///
/// Clone-cheap: all fields are `Arc`. Holding an `Arc<WorkflowExecutor>`
/// in `AppState` lets every axum handler reach the same registry and
/// share the same `WorkerPoolSupervisor` as the rest of the process.
#[derive(Clone)]
pub struct WorkflowExecutor {
    supervisor: Arc<WorkerPoolSupervisor>,
    dispatcher: Arc<Dispatcher>,
    /// Confined one-shot evaluation child used for compiling submitted
    /// `SourceBundle`s and rendering stage/feedback templates (ADR 0003 A3).
    eval_child_program: Option<kata_eval_child::EvalChildProgram>,
    /// Server's deployment-facts snapshot handed to confined `SourceBundle`
    /// compilation and preflight checks.
    deployment_facts: Option<Arc<kata_types::deployment_facts::DeploymentFacts>>,
    /// Optional per-stage cache store. When set, every
    /// `WorkflowRunner` built by `submit` is threaded a clone so
    /// cacheable stages can skip dispatch on a hit. `None` keeps
    /// the pre-cache behaviour.
    cache_store: Option<Arc<SqliteWorkflowStore>>,
    /// Native memory store used by runners to materialize checked
    /// `memory_selectors` into stage context packets.
    memory_store: Option<Arc<SqliteNativeMemoryStore>>,
    /// Per-execution checked-program store. `submit_execution_program` writes the
    /// checked `ExecutionProgram` keyed by execution_id before spawning the
    /// runner; restart resume reconstructs runner state from the same program
    /// after a main restart. Tests and process-local nodes use an
    /// in-memory store, but executable submissions always have this authority
    /// channel available.
    execution_lifecycle: ExecutionLifecycleFace,
    /// Kata execution-workspace provider: boot installs the configured
    /// [`kata_vcs::JjBackend`], the one production implementation. With
    /// `None`, an isolated-workspace submission is refused at admission.
    workspace_provider: Option<Arc<dyn ExecutionWorkspaceProvider>>,
    /// The `[node]`-configured `/work` INPUT ceiling, handed to the provider's committed-base-tree
    /// conversion at admission for `oci` + `worktree_isolated` executions.
    work_tree_input_bounds: kata_types::tree_artifact::WorkTreeInputBounds,
    /// The `[git_view]`-configured history bounds, handed to the provider's committed-base
    /// git-history conversion at admission for `oci` + `worktree_isolated` executions whose program
    /// carries an agent stage.
    git_view: kata_types::config::GitViewConfig,
    /// The `oci` `workspace_effect` `forge_export`'s PR door — `GhCliForge` at
    /// boot, a recording double in tests. `None` fails `forge_export` closed.
    forge: Option<Arc<dyn kata_effects_contract::Forge>>,
    /// Per-main guard for one-shot controller decision application.
    ///
    /// The durable ledger is the source of truth for retry detection; this
    /// lock closes the in-process race between "check existing application"
    /// and workspace side effects within the one installed main.
    controller_application_locks: Arc<DashMap<String, Arc<Mutex<()>>>>,
    /// A `Weak` self-reference installed post-Arc-wrap by
    /// [`WorkflowExecutor::install_child_spawning`]. When set, every runner
    /// `submit` builds is handed an [`ExecutorChildInvoker`](children::ExecutorChildInvoker) that upgrades this
    /// `Weak` to launch a subworkflow stage's CHILD workflow execution. The
    /// `Weak` (never an `Arc`) breaks what would otherwise be an
    /// executor → runner → invoker → executor reference cycle.
    child_spawner_self: Arc<OnceLock<Weak<WorkflowExecutor>>>,
    /// Handles for the detached background tasks that run each
    /// submitted workflow to its terminal (`run_submitted_workflow_task`). The
    /// terminal handling of a run — including the Failed-arm park/teardown of
    /// its execution workspace — executes INSIDE that task. A `tokio::spawn`
    /// alone is fully detached: when the runtime is dropped at process
    /// shutdown, an in-flight task is aborted mid-teardown and the completed
    /// run leaks its workspace. Retaining the
    /// handles lets [`Self::drain_in_flight_workflow_tasks`] await terminal
    /// teardown before the runtime tears down, so normal-path teardown
    /// reliably completes; the boot reaper is only the backstop for the crash
    /// path that never reaches drain. Finished handles are pruned on each
    /// registration so the vec stays bounded.
    in_flight_workflow_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    /// Identity binding for the linear startup recovery plan. Executor clones
    /// share it; an unrelated executor cannot activate this instance's plan.
    recovery_activation_owner: Arc<()>,
    admission: Arc<AdmissionGate>,
    active_residency: Arc<ActiveExecutionResidency>,
    /// First fatal loss of live workflow authority. The owning engine observes
    /// this monotonic signal and exits so restart recovery can drive the retained
    /// Running lifecycle.
    fatal: Arc<ExecutorFatalSignal>,
}

impl WorkflowExecutor {
    /// Build a new executor over the given dispatcher and supervisor.
    ///
    /// The **dispatcher** is where runs actually execute: the executor accepts
    /// a checked `ExecutionProgram`, then hands that
    /// program to `WorkflowRunner` which drives the dispatcher's ledger. The
    /// **supervisor** is kept for the up-front "are there any live workers?"
    /// check that surfaces `NoWorkers` as HTTP 503 — the dispatcher itself
    /// would also orphan such a submission, but doing the check here lets the
    /// executor return the nicer error without having to spin up and tear down
    /// a runner.
    #[must_use]
    pub fn new(dispatcher: Arc<Dispatcher>, supervisor: Arc<WorkerPoolSupervisor>) -> Self {
        let execution_lifecycle = dispatcher.execution_lifecycle();
        Self {
            supervisor,
            dispatcher,
            eval_child_program: None,
            deployment_facts: None,
            cache_store: None,
            memory_store: None,
            execution_lifecycle,
            workspace_provider: None,
            forge: None,
            work_tree_input_bounds: kata_types::tree_artifact::WorkTreeInputBounds::default(),
            git_view: kata_types::config::GitViewConfig::default(),
            controller_application_locks: Arc::new(DashMap::new()),
            child_spawner_self: Arc::new(OnceLock::new()),
            in_flight_workflow_tasks: Arc::new(Mutex::new(Vec::new())),
            recovery_activation_owner: Arc::new(()),
            admission: Arc::new(AdmissionGate::new()),
            active_residency: Arc::new(ActiveExecutionResidency::empty(
                kata_types::config::DEFAULT_MAX_ACTIVE_EXECUTIONS,
                kata_types::config::DEFAULT_MAX_ACTIVE_EXECUTION_BYTES,
            )),
            fatal: Arc::new(ExecutorFatalSignal::default()),
        }
    }

    /// Configure and reconstruct the active canonical admission residency budget.
    pub fn with_active_execution_budget(
        mut self,
        max_count: usize,
        max_bytes: u64,
    ) -> Result<Self, ExecutorError> {
        let residency = Arc::new(ActiveExecutionResidency::empty(max_count, max_bytes));
        let rows = self
            .execution_lifecycle
            .view()
            .active_admission_byte_lengths()
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "reconstruct active execution residency: {error}"
                ))
            })?;
        residency.reconstruct(rows)?;
        self.active_residency = residency;
        Ok(self)
    }

    /// Attach a per-stage cache store. All submissions after this
    /// call thread the store into the runner via
    /// [`WorkflowRunner::with_cache_store`]. Builder-style so
    /// callers that do not want caching stay unchanged.
    #[must_use]
    pub fn with_cache_store(mut self, store: Arc<SqliteWorkflowStore>) -> Self {
        self.cache_store = Some(store);
        self
    }

    /// The `[node]`-configured `/work` INPUT ceiling, enforced by the committed-base-tree
    /// conversion an isolated `oci` admission runs. `bin/kata` boot reads it from
    /// `[node] work_tree_max_bytes`/`work_tree_max_entries`; the default is the shipped
    /// 1 GiB / 100 000-entry class.
    #[must_use]
    pub fn with_work_tree_input_bounds(
        mut self,
        bounds: kata_types::tree_artifact::WorkTreeInputBounds,
    ) -> Self {
        self.work_tree_input_bounds = bounds;
        self
    }

    /// The `[git_view]`-configured history bounds, enforced by the committed-base git-history
    /// conversion an isolated `oci` admission runs when the program contains an agent stage.
    /// `bin/kata` boot reads it from `[git_view]`; the default is unbounded depth under a 1 GiB
    /// member ceiling.
    #[must_use]
    pub fn with_git_view_config(mut self, config: kata_types::config::GitViewConfig) -> Self {
        self.git_view = config;
        self
    }

    /// Attach the native memory store. Runners use this to materialize checked
    /// memory selectors into prompt/context packets at dispatch time.
    #[must_use]
    pub fn with_memory_store(mut self, store: Arc<SqliteNativeMemoryStore>) -> Self {
        self.memory_store = Some(store);
        self
    }

    /// Attach the checked-program store used as runtime authority. Durable
    /// boot paths pass an on-disk store; tests and process-local nodes may use
    /// an in-memory store, but executable submissions must always have one.
    #[must_use]
    pub fn with_execution_lifecycle(mut self, face: ExecutionLifecycleFace) -> Self {
        self.dispatcher.install_execution_lifecycle(face.clone());
        self.execution_lifecycle = face;
        self
    }

    /// Exposes the configured checked-program store.
    #[must_use]
    pub fn execution_lifecycle(&self) -> &ExecutionLifecycleFace {
        &self.execution_lifecycle
    }

    /// Attach an execution-workspace provider. Boot attaches the configured
    /// [`kata_vcs::JjBackend`] here.
    #[must_use]
    pub fn with_workspace_provider(
        mut self,
        provider: Arc<dyn ExecutionWorkspaceProvider>,
    ) -> Self {
        self.workspace_provider = Some(provider);
        self
    }

    /// Attach the `forge_export` PR door the `oci` `workspace_effect` verbs
    /// use. `None` fails `forge_export` closed at PR time.
    #[must_use]
    pub fn with_forge(mut self, forge: Option<Arc<dyn kata_effects_contract::Forge>>) -> Self {
        self.forge = forge;
        self
    }

    /// Accessor for the configured execution-workspace provider.
    #[must_use]
    pub fn workspace_provider(&self) -> Option<&Arc<dyn ExecutionWorkspaceProvider>> {
        self.workspace_provider.as_ref()
    }

    /// Attach the confined evaluation child program used to compile submitted
    /// `SourceBundle`s and render runtime prompt/feedback templates.
    #[must_use]
    pub fn with_eval_child_program(mut self, program: kata_eval_child::EvalChildProgram) -> Self {
        self.eval_child_program = Some(program);
        self
    }

    /// Attach the node's deployment facts snapshot used by confined
    /// `SourceBundle` compilation and preflight checks.
    #[must_use]
    pub fn with_deployment_facts(
        mut self,
        facts: kata_types::deployment_facts::DeploymentFacts,
    ) -> Self {
        self.deployment_facts = Some(Arc::new(facts));
        self
    }

    /// Configured confined evaluation child program, if wired.
    #[must_use]
    pub fn eval_child_program(&self) -> Option<&kata_eval_child::EvalChildProgram> {
        self.eval_child_program.as_ref()
    }

    /// Configured deployment facts snapshot, if wired.
    #[must_use]
    pub fn deployment_facts(&self) -> Option<&Arc<kata_types::deployment_facts::DeploymentFacts>> {
        self.deployment_facts.as_ref()
    }

    /// Subscribe to a reliable, ordered, deduplicated `(seq, LedgerEvent)` stream.
    ///
    /// Delegates to [`kata_core::InFlightLedger::subscribe_ledger_reliable`].
    /// On broadcast lag the relay task re-syncs from the durable event log
    /// so no transitions are silently dropped.
    ///
    /// `since = None` starts from the first event; `since = Some(s)` starts
    /// from `s + 1` for resumable clients.
    #[must_use]
    pub fn subscribe_events_reliable(&self, since: Option<u64>) -> kata_core::ReliableLedgerStream {
        self.dispatcher.ledger().subscribe_ledger_reliable(since)
    }

    /// The DELIVERY plane's head: `MAX(sequence)` on `ledger_events.db`, served
    /// by [`DeliveryProjector`](kata_core::operational::delivery::DeliveryProjector).
    ///
    /// The bound the SSE handler rejects `?since=` beyond (HTTP 416), and the
    /// `event_head` field of the workspace-awareness snapshot.
    ///
    /// # Not the ALLOCATION counter
    ///
    /// `InFlightLedger::event_head`, the reserved `AtomicU64`, is bumped BEFORE
    /// the durable commit, so an aborted transition burns a permanent hole and
    /// leaves it one above a sequence no row exists at — a `?since=` at that
    /// value would be admitted and then answered with nothing, forever. `MAX(sequence)` is the
    /// highest value a client can actually have been handed; the projector states the rule as *the
    /// high water governs ALLOCATION; the head governs RESUMPTION*.
    ///
    /// # Failure
    ///
    /// PROPAGATES. Surfaced as a head of `0`, an unreadable delivery plane
    /// would 416 every resuming client and report `event_head: 0` on the
    /// awareness snapshot, i.e. exactly the shape of a plane with nothing in
    /// it. Empty and unreadable are different answers.
    pub fn delivery_head(&self) -> Result<u64, ExecutorError> {
        self.dispatcher
            .ledger()
            .delivery_head()
            .map_err(|error| ExecutorError::DurabilityFailed(error.to_string()))
    }

    /// Compile a self-verifying [`SourceBundle`](kata_types::bundle::SourceBundle)
    /// inside a fresh confined evaluation child (`kata-eval-child`) with zero
    /// server-side filesystem reads.
    pub fn compile_source_bundle(
        &self,
        bundle: &kata_types::bundle::SourceBundle,
    ) -> Result<ExecutionProgram, ExecutorError> {
        bundle
            .verify()
            .map_err(|e| ExecutorError::InvalidDefinition(e.to_string()))?;
        let Some(eval_child) = self.eval_child_program.as_ref() else {
            return Err(ExecutorError::EvalChildNotWired);
        };
        kata_eval_child::compile_source_bundle_confined(
            eval_child,
            kata_eval_child::EvalChildLimits::default(),
            bundle,
            self.deployment_facts.as_deref(),
        )
        .map_err(|e| match e {
            KataError::Validation(msg) => ExecutorError::InvalidDefinition(msg),
            other => ExecutorError::RunnerBuildFailed(other.to_string()),
        })
    }

    /// Check and preflight a self-verifying
    /// [`SourceBundle`](kata_types::bundle::SourceBundle) inside a fresh
    /// confined evaluation child (`kata-eval-child`).
    pub fn check_source_bundle(
        &self,
        bundle: &kata_types::bundle::SourceBundle,
    ) -> Result<WorkflowCompiledArtifact, ExecutorError> {
        bundle
            .verify()
            .map_err(|e| ExecutorError::InvalidDefinition(e.to_string()))?;
        let Some(eval_child) = self.eval_child_program.as_ref() else {
            return Err(ExecutorError::EvalChildNotWired);
        };
        kata_eval_child::check_source_bundle_confined(
            eval_child,
            kata_eval_child::EvalChildLimits::default(),
            bundle,
            self.deployment_facts.as_deref(),
        )
        .map_err(|e| match e {
            KataError::Validation(msg) => ExecutorError::InvalidDefinition(msg),
            other => ExecutorError::RunnerBuildFailed(other.to_string()),
        })
    }
}

fn execution_program_from_json(
    execution_id: Ulid,
    bytes: &[u8],
) -> Result<ExecutionProgram, ExecutorError> {
    let metadata = execution_program_metadata(bytes, Some(execution_id))
        .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?;
    let Some(version) = metadata.schema_version else {
        return Err(ExecutorError::RunnerBuildFailed(format!(
            "checked execution-program for execution {execution_id} has no integer schema_version"
        )));
    };
    let current = u64::from(EXECUTION_PROGRAM_SCHEMA_VERSION);
    if version < current {
        return Err(ExecutorError::PolicyDenied(format!(
            "checked execution-program for execution {execution_id} uses unsupported schema {version}; \
             schema {current} is required for dispatch. {EARLIER_SCHEMA_RECOURSE}"
        )));
    }
    if version > current {
        return Err(ExecutorError::PolicyDenied(format!(
            "checked execution-program for execution {execution_id} uses future schema {version}; \
             this binary supports schema {current} and refuses forward-version dispatch"
        )));
    }
    let program: ExecutionProgram = serde_json::from_slice(bytes).map_err(|e| {
        ExecutorError::RunnerBuildFailed(format!(
            "deserialize checked execution-program for execution {execution_id}: {e}"
        ))
    })?;
    if program.schema_version != EXECUTION_PROGRAM_SCHEMA_VERSION {
        return Err(ExecutorError::PolicyDenied(format!(
            "checked execution-program schema changed during decode for execution {execution_id}"
        )));
    }
    // The READ half of program-hash self-verification.
    //
    // `ExecutionProgram::program_hash` is a plain `Deserialize` field, so on bytes
    // that came back off disk it is a CLAIM about the body, not a fact about it.
    // `checked_admission` re-derives on the WRITE path, but restart never goes
    // through admission: it decodes here and hands the typed program straight to
    // the runner, and `execution_program_identity` below then COPIES this header
    // into the published evidence identity. Without this check a
    // `programs.program_json` whose body was edited while its header hash was
    // left alone would be accepted, driven, and reported under the hash of bytes
    // no compiler produced — self-verification that lapses at exactly the moment
    // it exists for.
    //
    // Re-derive from THIS body. The hash is a pure function of the program, so the
    // check is total: every path that turns durable bytes into a typed program
    // passes through this one decoder.
    let derived = rederive_program_hash(&program);
    if derived != program.program_hash {
        return Err(ExecutorError::PolicyDenied(format!(
            "durable checked execution-program for execution {execution_id} does not bind its own \
             body: re-deriving the whole-program hash over the stored bytes yields {derived}, but \
             they carry {}. Refusing to dispatch a program whose header describes different bytes",
            program.program_hash
        )));
    }
    // ADR-0001 proof 3, READ side — DECODE DOOR 1 of 2 (the other is
    // `ScheduleFace::revalidated_pin`).
    //
    // Everything above this line establishes that the bytes are COHERENT: current
    // schema, decodable, and binding their own body. None of it asks whether the
    // seven-axis tuple they record is a combination this binary can honour. The
    // schema gate catches version SKEW, but the hole it cannot see is a schema-3
    // blob carrying a tuple that is invalid under today's matrix — written by an
    // earlier schema-3 binary whose derivation or matrix differed, or corrupted in
    // a way that still re-hashes. Without this check such a program would pass
    // every check here and enter execution unchecked, with the runtime obeying its carried axes for
    // cache eligibility, containment, and orphan re-execution.
    //
    // LAST, deliberately: an incoherent blob should be diagnosed as incoherent, not
    // as a class refusal over axes that were never really written.
    //
    // `PolicyDenied` rather than `RunnerBuildFailed` — reading it worked; what is
    // refused is dispatching it, exactly like the schema refusals above.
    program
        .validate_carried_stage_execution_classes()
        .map_err(|invalid| {
            ExecutorError::PolicyDenied(format!(
                "refusing to dispatch durable checked execution-program for execution \
                 {execution_id} — {invalid} {DURABLE_EXECUTION_CLASS_REFUSAL_RECOURSE}"
            ))
        })?;
    // Program admissibility is deliberately NOT checked here. This decoder is PURE —
    // every read surface (`workflow_name_for_execution`, the BYO-agent probe, the
    // runtime-authority reads) and recovery's barrier 1 go through it, and a refusal
    // here made each of them treat a perfectly coherent program as undecodable.
    // Recovery asks the program question itself, per execution
    // (`refuse_program_at_check_or_recovery`, a refused stored program fails the
    // recovery batch rather than resuming).
    Ok(program)
}

#[cfg(test)]
mod execution_program_compatibility_tests {
    use super::*;

    #[test]
    fn future_execution_program_schema_is_refused_before_decode() {
        let id = Ulid::new();
        let json = br#"{"schema_version":999,"workflow_name":"future"}"#;
        let error = execution_program_from_json(id, json)
            .unwrap_err()
            .to_string();
        assert!(error.contains("future schema 999"), "error={error}");
        assert!(
            error.contains("refuses forward-version dispatch"),
            "error={error}"
        );
    }

    /// A program at an earlier schema is refused at dispatch by its schema alone,
    /// before any decode, whatever sandbox spelling its profiles carry: the error
    /// names the version and the read-only recourse, never the spelling.
    #[test]
    fn a_legacy_program_is_refused_at_dispatch_by_its_schema_alone() {
        for (version, json) in [
            (
                1,
                &br#"{"schema_version":1,"workflow_name":"earlier","sandbox_profiles":{"old":{"exec":{"kind":"exec-alpha"},"fs":{"kind":"host"},"net":{"kind":"host"}}}}"#[..],
            ),
            (
                2,
                br#"{"schema_version":2,"workflow_name":"v2-elsewhere","sandbox_profiles":{"far":{"exec":{"kind":"exec-gamma","data":{"worker":"build-box"}},"fs":{"kind":"workspace_rw"},"net":{"kind":"host"}}}}"#,
            ),
        ] {
            let error = execution_program_from_json(Ulid::new(), json)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(&format!("unsupported schema {version};")),
                "error={error}"
            );
            assert!(error.contains("read-only evidence"), "error={error}");
            for spelling in ["exec-alpha", "exec-gamma", "build-box", "retired"] {
                assert!(!error.contains(spelling), "names {spelling:?}: {error}");
            }
        }
    }

    /// METADATA-FIRST: a schema-2 program (whose stages LACK the
    /// now-required `execution_class` field) is refused on the SCHEMA gate BEFORE
    /// serde — the operator sees the typed unsupported-schema diagnostic, never a raw
    /// `missing field execution_class` serde error.
    #[test]
    fn legacy_v2_program_refused_before_serde_never_missing_field() {
        let id = Ulid::new();
        // A well-formed-looking schema-2 program whose stage has NO execution_class.
        let json = br#"{"schema_version":2,"workflow_name":"v2","stages":{"s":{"stage_id":"s","op":{"kind":"stage","agent":"shell"}}}}"#;
        let error = execution_program_from_json(id, json)
            .unwrap_err()
            .to_string();
        assert!(error.contains("unsupported schema 2"), "error={error}");
        assert!(error.contains("read-only evidence"), "error={error}");
        // A directory this binary dispatches from holds no earlier binary's program:
        // every program schema bump moved the operational stamp, which refuses the
        // earlier directory at open. So the recourse is never an earlier binary, and
        // dispatch says so in the preview's own sentence rather than a second one.
        assert!(
            error.contains(EARLIER_SCHEMA_RECOURSE),
            "dispatch must end in the shared earlier-schema recourse: {error}"
        );
        let lowered = error.to_lowercase();
        assert!(
            !lowered.contains("finish") && !lowered.contains("cancel"),
            "no binary that opens this directory can finish it: {error}"
        );
        assert!(
            !error.contains("missing field") && !error.contains("execution_class"),
            "the schema gate must fire before serde — no raw missing-field error: {error}"
        );
    }

    /// ADR-0001 proof 3, READ side — DECODE DOOR 1 of 2.
    ///
    /// A CURRENT-schema program that binds its own body, and whose only defect is
    /// a seven-axis tuple this binary's closed-world matrix refuses. Every gate
    /// above the class check passes it: the schema is 3, it decodes, and
    /// re-deriving the whole-program hash reproduces the header. Without the class
    /// check it would be dispatched, and the runtime would obey the carried axes.
    ///
    /// The tuple is not hand-authored. The fixture takes a pack this binary
    /// compiles, rewrites its sandbox profile's exec brand to `host` — an
    /// authorable declaration that today's compiler REFUSES — and stores the class
    /// the production derivation computes for that declaration, re-stamping both
    /// hashes. It is the blob a binary without today's refusal would have written.
    /// See `crates/workflow/tests/durable_execution_class_revalidation.rs`.
    #[test]
    fn current_schema_program_carrying_an_invalid_tuple_is_refused_before_dispatch() {
        use kata_program::execution_program::{
            compile_starlark_execution_program, derive_execution_class,
        };
        use kata_types::sandbox::ExecBackend;

        let mut program = compile_starlark_execution_program(
            "only = stage(id = \"only\", agent = \"shell\", run = \"true\", sandbox = \"ro\")\n\
             workflow(\"pinned\", root = [only], sandbox_profiles = {\n\
                \"ro\": sandbox_profile(net = \"host\"),\n\
             })\n",
            "pinned.star",
            &[],
        )
        .expect("the confined form compiles");
        program
            .sandbox_profiles
            .get_mut("ro")
            .expect("the profile is declared")
            .exec = ExecBackend::Host;
        let stage_id = program.stages.keys().next().expect("one stage").clone();
        let derived = derive_execution_class(&program.stages[&stage_id], &program.sandbox_profiles)
            .expect("a compiled process stage always carries a sandbox");
        let stage = program.stages.get_mut(&stage_id).expect("one stage");
        stage.execution_class = derived.class;
        stage.restamp_contract_hash_for_tests();
        program.program_hash = rederive_program_hash(&program);

        let id = Ulid::new();
        let json = serde_json::to_vec(&program).expect("serialize the durable form");
        let error = execution_program_from_json(id, &json)
            .expect_err("a tuple this binary cannot honour must not be dispatched")
            .to_string();
        assert!(
            error.contains("invalid checked execution class") && error.contains("[R6]"),
            "the refusal must be the class refusal with its stable rule code: {error}"
        );
        assert!(
            error.contains("containment=host_unconfined") && error.contains("workspace=read_only"),
            "the refusal must name the axes, which exist nowhere else for a decoded \
             program: {error}"
        );
        assert!(
            error.contains(&format!("execution {id}")),
            "and the execution it refused: {error}"
        );
    }
}

fn execution_program_identity(program: &ExecutionProgram) -> ExecutionProgramIdentity {
    ExecutionProgramIdentity {
        schema_version: program.schema_version,
        program_hash: program.program_hash,
        workflow_class: program.workflow_class.clone(),
    }
}

fn execution_program_is_byo_agent_run(program: &ExecutionProgram) -> bool {
    program.source.format == WorkflowSourceFormat::Api
        && program.workflow_name.as_str() == "api.agent_run"
        && program.source.compiler.compiler.as_str() == "kata-workflow"
        && program.source.compiler.evaluator.as_str() == "agent-run"
}

fn execution_program_evidence(program: &ExecutionProgram) -> ExecutionEvidence {
    ExecutionEvidence {
        execution_program: Some(execution_program_identity(program)),
        checked_runtime_authority: Some(execution_program_runtime_authority(program)),
        human_requests: execution_human_request_evidence_for_program(program),
        ..ExecutionEvidence::default()
    }
}

fn execution_program_runtime_authority(
    program: &ExecutionProgram,
) -> ExecutionCheckedRuntimeAuthorityEvidence {
    ExecutionCheckedRuntimeAuthorityEvidence {
        schema_version: kata_types::execution::CHECKED_RUNTIME_AUTHORITY_EVIDENCE_SCHEMA_VERSION,
        program_hash: program.program_hash,
        workflow_class: program.workflow_class.clone(),
        runtime_authority_source: format!("execution_program:{}", program.program_hash),
        trusted_cost_limit_micro_usd: factory_runtime_cost_limit_micro_usd(program),
        trusted_deadline_at_ms: None,
    }
}

fn execution_program_identity_from_ledger(
    ledger: &kata_core::InFlightLedger,
    execution_id: Ulid,
) -> Option<ExecutionProgramIdentity> {
    let typed_records = ledger.execution_evidence_records(execution_id);
    execution_evidence_from_records(&typed_records).execution_program
}

fn factory_runtime_cost_limit_micro_usd(program: &ExecutionProgram) -> Option<u64> {
    match program.workflow_budget {
        kata_types::BudgetPolicy::Halt { limit_micro_usd } => Some(limit_micro_usd),
        kata_types::BudgetPolicy::Unlimited | kata_types::BudgetPolicy::Warn { .. } => None,
    }
}

use kata_types::time::now_ms;

fn persist_execution_evidence(
    ledger: &kata_core::InFlightLedger,
    execution_id: Ulid,
    evidence: &ExecutionEvidence,
) -> kata_types::error::KataResult<()> {
    if evidence.is_empty() {
        return Ok(());
    }
    ledger.append_execution_evidence(execution_id, evidence.clone())?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
impl WorkflowExecutor {
    /// Test-only accessor — the dispatcher is otherwise an opaque
    /// implementation detail of `WorkflowExecutor`. Used by this crate's
    /// integration tests to reach the underlying ledger and authority chain
    /// for synthetic-failure assertions.
    #[doc(hidden)]
    pub fn dispatcher_for_test(&self) -> &Arc<Dispatcher> {
        &self.dispatcher
    }

    /// Test-only accessor — the node CAS the rig wired at boot, reached by
    /// capsule-artifact seed fixtures that hold only the executor.
    #[doc(hidden)]
    pub fn cache_store_for_test(&self) -> Option<&Arc<SqliteWorkflowStore>> {
        self.cache_store.as_ref()
    }

    /// Test-only mutator — seeds the durable checked execution-program store
    /// without submitting a background runner.
    #[doc(hidden)]
    pub fn insert_execution_program_for_test(&self, id: Ulid, program: ExecutionProgram) {
        self.execution_lifecycle
            .admit_current_execution(id, &program, &ExecutionInvocation::workflow(Vec::new()))
            .expect("test execution admission must persist");
        self.execution_lifecycle
            .mark_running_after_admission(id)
            .expect("test execution admission must become Running");
    }
}

#[doc(hidden)]
pub mod testing {
    //! Test-only re-exports of private items in [`super`]. Visible to
    //! integration tests under `tests/` so they can exercise internals
    //! without bare-promoting them to `pub`. `#[doc(hidden)]` keeps the
    //! rustdoc surface clean.
    pub use super::persist_controller_application_evidence;
    pub use super::persist_parked_candidate_evidence;
    pub use super::persist_workflow_level_failure_for_program;
    pub use super::persist_workflow_memory_writebacks;
}
