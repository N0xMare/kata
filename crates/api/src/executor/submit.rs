//! The submit pipeline: every submit face (ordinary submit, schedule fire, child
//! spawn) resolves its target, is admitted under one acceptance decision, and has
//! its execution workspace made ready before a runner is spawned.

#[allow(clippy::wildcard_imports)]
use super::*;

/// The `Err` half of [`WorkflowExecutor::create_execution_workspace_for_submit`]:
/// `error` plus whether the workspace had already been created when it struck —
/// the flag `terminalize_submit_setup_failure`'s workspace-cleanup arm needs.
/// The `oci` admission repository census refuses AFTER
/// `create_workspace` succeeded, and that workspace must be torn down through
/// the durable-failure-then-cleanup ordering, not left for the reaper.
pub(super) struct SubmitWorkspaceSetupFailure {
    pub(super) created_execution_workspace: bool,
    pub(super) error: ExecutorError,
}

/// The `Ok` half of [`WorkflowExecutor::ensure_admitting_workspace`]: whether
/// the recovered `Admitting` execution may proceed to `Running` authorization.
/// A workspace is PRESENT either way — the question the census answers is
/// whether the repository behind it may serve this node's `oci` profile at
/// all, and an `AdmissionRefused` execution is closed out like a submit-time
/// refusal rather than resumed or left to fail the recovery batch.
pub(super) enum AdmittingWorkspaceReadiness {
    /// Non-`oci`, or `oci` with the execution's `/work` head recorded — the
    /// committed-base head for an isolated execution whose workspace the
    /// census admits, the scratch seed for a non-isolated one.
    Ready,
    /// The admission door refused — the admission census's repository refusal
    /// or a `/work` head publication refusal (the committed base, or a
    /// divergent scratch seed) — carrying the durable refusal
    /// message, for the `submit_setup_failed` terminal reason.
    AdmissionRefused(String),
}

/// Authenticated submitting principal persisted on `execution_lifecycle` at
/// execution admission so gateway slice minting can attach an enclosing
/// `principal:<submitted_by>` spend-cap budget scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmissionPrincipal {
    pub submitted_by: String,
    pub spend_cap_micros: Option<u64>,
}

impl WorkflowExecutor {
    /// Submit an already-compiled checked execution program.
    ///
    /// Starlark native graph construction is the sole executable workflow
    /// frontend. Dedicated programmatic API sources must likewise compile to an
    /// `ExecutionProgram` before this public execution boundary.
    pub fn submit_execution_program(
        &self,
        execution_program: ExecutionProgram,
    ) -> Result<String, ExecutorError> {
        self.submit_execution_program_with_initial_external_inputs(execution_program, Vec::new())
    }

    /// Submit an already-compiled checked execution program and seed checked
    /// external-input rows before the runner starts.
    pub fn submit_execution_program_with_initial_external_inputs(
        &self,
        execution_program: ExecutionProgram,
        initial_external_inputs: Vec<ExecutionExternalInputAppendRequest>,
    ) -> Result<String, ExecutorError> {
        self.submit_compiled_with_initial_external_inputs_as(
            Ulid::new(),
            execution_program,
            initial_external_inputs,
            serde_json::Map::new(),
            // No params on this surface -> no provenance rows are ever
            // recorded; the face value is inert here.
            kata_types::params::ParamProvenance::Rest,
            None,
            None,
        )
    }

    pub fn submit_execution_program_with_inputs(
        &self,
        execution_program: ExecutionProgram,
        initial_external_inputs: Vec<ExecutionExternalInputAppendRequest>,
        supplied_params: serde_json::Map<String, serde_json::Value>,
        source_face: kata_types::params::ParamProvenance,
        target: Option<TargetSpec>,
    ) -> Result<String, ExecutorError> {
        self.submit_execution_program_with_inputs_and_principal(
            execution_program,
            initial_external_inputs,
            supplied_params,
            source_face,
            target,
            None,
        )
    }

    /// Submit a compiled checked program with optional authenticated submission
    /// principal (`submitted_by`, `spend_cap_micros`) persisted durably on
    /// `execution_lifecycle` before the workflow runner starts.
    pub fn submit_execution_program_with_inputs_and_principal(
        &self,
        execution_program: ExecutionProgram,
        initial_external_inputs: Vec<ExecutionExternalInputAppendRequest>,
        supplied_params: serde_json::Map<String, serde_json::Value>,
        source_face: kata_types::params::ParamProvenance,
        target: Option<TargetSpec>,
        principal: Option<SubmissionPrincipal>,
    ) -> Result<String, ExecutorError> {
        self.submit_compiled_with_initial_external_inputs_as(
            Ulid::new(),
            execution_program,
            initial_external_inputs,
            supplied_params,
            source_face,
            target.as_ref(),
            principal,
        )
    }

    /// Submit a PINNED schedule program whose acceptance commit is the
    /// caller's, so the firing claim, the cursor advance, and the execution all
    /// commit in ONE transaction.
    ///
    /// # Invariant
    ///
    /// There is exactly ONE submit pipeline. `accept` PARAMETERIZES the acceptance
    /// commit inside it; it does not fork it. A hand-rolled "resolver -> admit ->
    /// evidence -> terminalize" sequence can bypass a chokepoint while every test
    /// still passes, so schedules get no second pipeline. Every pre-acceptance validation (the
    /// shutdown fence, live-worker requirements, worktree-isolation,
    /// `WorkflowRunner::new_from_program`) runs AHEAD of the claim, so a failure there leaves no
    /// claim and no cursor movement and the occurrence is simply retried on the next sweep.
    ///
    /// # Failure
    ///
    /// `Ok(None)` means the acceptance short-circuited — the firing instant was
    /// already claimed, so nothing was submitted and nothing is wrong. Every other
    /// failure is a typed [`ExecutorError`].
    pub fn submit_pinned_schedule_execution(
        &self,
        execution_program: ExecutionProgram,
        supplied_params: serde_json::Map<String, serde_json::Value>,
        accept: AcceptFn<'_>,
    ) -> Result<Option<String>, ExecutorError> {
        self.submit_targeted_as(
            Ulid::new(),
            execution_program,
            Vec::new(),
            supplied_params,
            kata_types::params::ParamProvenance::Schedule,
            None,
            accept,
        )
    }

    /// Whether `lifecycle` is a CANCEL LATCH (`terminalizing`, outcome `cancelled`) whose
    /// authority chain still holds a non-terminal **worker** (or corrupt) attempt — the
    /// one `terminalizing` shape recovery RESUMES rather than repairs (see
    /// `resume_in_flight_runs`' barrier 1).
    ///
    /// Abandoned main-owned `WorkApply`, `WorkspaceEffect`, and `Expansion` attempts
    /// without live worker authority do NOT route to `Resume` (whose `pending_work_applies`
    /// and `pending_workspace_effects` ignore `terminalizing` rows): they route to
    /// `RepairTerminalizing`, where `reconcile_abandoned_main_work_for_terminalizing`
    /// classifies or cancels them cleanly before closeout parking.
    pub(super) fn is_cancel_latched_with_live_work(
        &self,
        execution_id: Ulid,
        lifecycle: &ExecutionLifecycleRecord,
    ) -> Result<bool, ExecutorError> {
        if lifecycle.state != ExecutionLifecycleState::Terminalizing
            || lifecycle.terminal_outcome != Some(ExecutionLifecycleState::Cancelled)
        {
            return Ok(false);
        }
        self.dispatcher
            .has_non_terminal_worker_or_corrupt_attempt(execution_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read the authority chain of terminalizing execution {execution_id}: {error}"
                ))
            })
    }

    pub(super) fn is_non_cancel_terminalizing_with_deferred_remote_work(
        &self,
        execution_id: Ulid,
        lifecycle: &ExecutionLifecycleRecord,
    ) -> Result<bool, ExecutorError> {
        if lifecycle.state != ExecutionLifecycleState::Terminalizing
            || lifecycle.terminal_outcome == Some(ExecutionLifecycleState::Cancelled)
            || !self.dispatcher.is_remote_lease_hold_active()
        {
            return Ok(false);
        }
        self.dispatcher
            .has_non_terminal_worker_or_corrupt_attempt(execution_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read the authority chain of deferred terminalizing execution {execution_id}: {error}"
                ))
            })
    }

    /// `Some` when `execution_id` holds a CANCEL LATCH (terminal intent `cancelled`,
    /// latched by another party before its runner started): the latched intent is closed
    /// out now through the recovery repair, and the answer is whether that finished.
    /// `None` for any other lifecycle, which the caller handles as it did.
    fn close_out_a_cancel_latched_before_running(
        &self,
        execution_id: Ulid,
        execution_program: &ExecutionProgram,
    ) -> Option<bool> {
        let lifecycle = self.execution_lifecycle.lifecycle(execution_id).ok()??;
        if lifecycle.state != ExecutionLifecycleState::Terminalizing
            || lifecycle.terminal_outcome != Some(ExecutionLifecycleState::Cancelled)
        {
            return None;
        }
        match self.repair_terminalizing_execution(execution_id, execution_program, &lifecycle) {
            Ok(()) => {
                self.active_residency.release(execution_id);
                info!(
                    %execution_id,
                    "an execution cancelled before its runner started was closed out without \
                     running"
                );
                Some(true)
            }
            Err(error) => {
                let _ = self
                    .execution_lifecycle
                    .defer_cleanup(execution_id, &error.to_string());
                warn!(
                    %execution_id,
                    %error,
                    "an execution cancelled before its runner started could not be closed out; its \
                     latched intent stands for restart recovery"
                );
                Some(false)
            }
        }
    }

    /// Close out an ACCEPTED submit whose setup failed before its runner started — its
    /// admission evidence, its workspace, or its authorization — and answer whether the
    /// execution's terminal is published.
    ///
    /// An execution CANCELLED in that window (an operator cancel of it, or its parent's
    /// cancel walk, latched it — `OperationalDb::latch_execution_cancel`) is closed out as a
    /// restart would close it out, `cancelled`, whatever the setup failure was: the latch
    /// refuses the `failed` intent a setup failure would latch, and nothing is claimed after
    /// it. Any other execution is terminalized `failed` (`submit_setup_failed`).
    pub(super) fn close_out_a_failed_submit_setup(
        &self,
        execution_id: Ulid,
        execution_program: &ExecutionProgram,
        created_execution_workspace: bool,
        error: ExecutorError,
    ) -> bool {
        if let Some(closed) =
            self.close_out_a_cancel_latched_before_running(execution_id, execution_program)
        {
            return closed;
        }
        self.terminalize_submit_setup_failure(
            execution_id,
            execution_program,
            created_execution_workspace,
            error,
        )
    }

    pub(super) fn terminalize_submit_setup_failure(
        &self,
        execution_id: Ulid,
        execution_program: &ExecutionProgram,
        created_execution_workspace: bool,
        error: ExecutorError,
    ) -> bool {
        if self
            .execution_lifecycle
            .begin_terminalization_with_cleanup(
                execution_id,
                ExecutionLifecycleState::Failed,
                &ExecutionTerminalReason::new("submit_setup_failed", error.to_string()),
                CleanupDisposition::RemoveSubmitSetupWorkspace,
            )
            .is_err()
        {
            return false;
        }
        if let Err(evidence_error) = persist_workflow_level_failure_for_program(
            &self.dispatcher,
            execution_id,
            execution_program,
            &error.to_string(),
        ) {
            warn!(
                %execution_id,
                %evidence_error,
                "failed to persist submit setup failure evidence; terminal intent and isolated workspace remain for recovery"
            );
            self.report_fatal(format!(
                "accepted execution {execution_id} setup is durably Failed but failure evidence could not be published: {evidence_error}"
            ));
            return false;
        }

        // Destructive cleanup is safe only after both the workflow-level
        // failure and terminal intent are durable. If either write above fails,
        // restart needs the live candidate to repair the accepted execution.
        if created_execution_workspace && let Some(provider) = self.workspace_provider.as_ref() {
            let key = ExecutionWorkspaceKey::execution(execution_id);
            match provider.remove_workspace(&key) {
                Ok(()) => {
                    warn!(
                        %execution_id,
                        error = %error,
                        "workspace_provider: removed isolated workspace after submit setup failed"
                    );
                }
                Err(cleanup_error) => {
                    let _ = self
                        .execution_lifecycle
                        .defer_cleanup(execution_id, &cleanup_error.to_string());
                    warn!(
                        %execution_id,
                        error = %error,
                        cleanup_error = %cleanup_error,
                        "workspace_provider: failed to remove terminal isolated workspace after submit setup failure"
                    );
                    self.report_fatal(format!(
                        "accepted execution {execution_id} is durably Failed but its isolated workspace cleanup failed: {cleanup_error}"
                    ));
                    return false;
                }
            }
        }
        self.finish_terminalization_or_fatal(execution_id, "submit setup failed")
            .is_ok()
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_compiled_with_initial_external_inputs_as(
        &self,
        execution_id: Ulid,
        execution_program: ExecutionProgram,
        initial_external_inputs: Vec<ExecutionExternalInputAppendRequest>,
        supplied_params: serde_json::Map<String, serde_json::Value>,
        source_face: kata_types::params::ParamProvenance,
        target: Option<&TargetSpec>,
        principal: Option<SubmissionPrincipal>,
    ) -> Result<String, ExecutorError> {
        // The ORDINARY acceptance commit: program + invocation + `admitting`
        // lifecycle + the `submitted` transition, in one FULL transaction. It
        // CONVERGES on a re-presented identity rather than short-circuiting, so this
        // path never yields `None`.
        let store = self.execution_lifecycle.clone();
        let accept =
            move |id: Ulid, program: &ExecutionProgram, invocation: &ExecutionInvocation| {
                store
                    .admit_current_execution(id, program, invocation)
                    .map_err(|e| {
                        ExecutorError::DurabilityFailed(format!(
                            "admit checked execution program and invocation for execution {id}: {e}"
                        ))
                    })?;
                if let Some(ref p) = principal {
                    store
                        .db()
                        .set_execution_submission_principal(id, &p.submitted_by, p.spend_cap_micros)
                        .map_err(|e| {
                            ExecutorError::DurabilityFailed(format!(
                                "record submission principal for execution {id}: {e}"
                            ))
                        })?;
                }
                Ok(Acceptance::Accepted)
            };
        match self.submit_targeted_as(
            execution_id,
            execution_program,
            initial_external_inputs,
            supplied_params,
            source_face,
            target,
            &accept,
        )? {
            Some(id) => Ok(id),
            // Unreachable: `admit_current_execution` converges. Surfaced as a typed
            // error rather than a panic so a future acceptance closure that DOES
            // short-circuit on this path fails loudly instead of silently.
            None => Err(ExecutorError::DurabilityFailed(format!(
                "the ordinary acceptance commit short-circuited for execution \
                 {execution_id}; only a schedule firing claim may do that"
            ))),
        }
    }

    /// Resolve `execution_id`'s target, then run the ONE submit pipeline with
    /// it frozen into the invocation. Every submit face — the ordinary submit,
    /// a schedule fire, a child spawn — comes through here.
    ///
    /// The target's pins are written before acceptance; when the pipeline
    /// admits nothing (a refusal, a spent schedule instant), they are released
    /// here, and only when no `programs` row names the execution — a pin under
    /// an admitted execution belongs to that execution's cleanup.
    #[allow(clippy::too_many_arguments)] // The submit pipeline's inputs, plus the target.
    pub(super) fn submit_targeted_as(
        &self,
        execution_id: Ulid,
        execution_program: ExecutionProgram,
        initial_external_inputs: Vec<ExecutionExternalInputAppendRequest>,
        supplied_params: serde_json::Map<String, serde_json::Value>,
        source_face: kata_types::params::ParamProvenance,
        target: Option<&TargetSpec>,
        accept: AcceptFn<'_>,
    ) -> Result<Option<String>, ExecutorError> {
        let target = self.resolve_admission_target(execution_id, &execution_program, target)?;
        let pinned = target.is_some();
        if let Some(frozen) = &target {
            info!(%execution_id, target = %frozen.summary(), "execution target resolved and pinned");
        }
        // The pins are durable and nothing is accepted yet: a crash here leaves
        // refs no execution owns, which the boot sweep collects.
        kata_core::fault_inject::operational_crash_point("after_target_pinned_before_acceptance");
        let outcome = self.submit_accepted_as(
            execution_id,
            execution_program,
            initial_external_inputs,
            supplied_params,
            source_face,
            target,
            accept,
        );
        if pinned && matches!(outcome, Err(_) | Ok(None)) {
            self.release_unadmitted_target_pins(execution_id);
        }
        outcome
    }

    /// Release the pins of a target whose execution was never admitted. Best
    /// effort: a pin this leaves is collected by the boot sweep.
    fn release_unadmitted_target_pins(&self, execution_id: Ulid) {
        let Some(provider) = self.workspace_provider.as_ref() else {
            return;
        };
        match self.execution_lifecycle.program_json(execution_id) {
            Ok(None) => {
                if let Err(error) = provider.release_target_pins(execution_id) {
                    warn!(
                        %execution_id,
                        %error,
                        "target pins of an unadmitted execution were not released; the boot \
                         sweep collects them"
                    );
                }
            }
            Ok(Some(_)) => {}
            Err(error) => warn!(
                %execution_id,
                %error,
                "could not tell whether the execution was admitted; its target pins stay for \
                 the boot sweep"
            ),
        }
    }

    /// The target an admission freezes, resolved BEFORE the admission permit.
    ///
    /// `submit_accepted_as` holds the permit that shutdown's quiescence drain
    /// waits on, and a resolution can read the repository (and, for a
    /// pull-request target, the forge) for as long as a forge timeout. Resolved
    /// here, a slow resolution holds no permit; the shutdown fence is checked
    /// first so a closed node starts none.
    ///
    /// `None` for a program that forks no isolated workspace. `spec` `None` is
    /// the default trunk target, resolved and frozen like any other, so every
    /// isolated run's fork base is bound by its admission digest.
    ///
    /// # Errors
    ///
    /// [`ExecutorError::InvalidTarget`] for the pre-resolution refusals
    /// ([`kata_workflow::admission::refuse_target_spec`]),
    /// [`ExecutorError::AdmissionClosed`] on a closed fence,
    /// [`ExecutorError::WorktreeIsolation`] without a provider, and
    /// [`ExecutorError::TargetUnresolved`] for the provider's refusals.
    fn resolve_admission_target(
        &self,
        execution_id: Ulid,
        execution_program: &ExecutionProgram,
        spec: Option<&TargetSpec>,
    ) -> Result<Option<ExecutionTarget>, ExecutorError> {
        kata_workflow::admission::refuse_target_spec(execution_program, spec)
            .map_err(ExecutorError::InvalidTarget)?;
        if !execution_program.summary.worktree_isolated {
            return Ok(None);
        }
        drop(self.enter_admission()?);
        let provider = self.workspace_provider.as_ref().ok_or_else(|| {
            ExecutorError::worktree(WorktreeFailure::Unavailable,
                "workflow requires an isolated execution workspace but no workspace provider is configured; submission was not accepted"
                    .to_string(),
            )
        })?;
        let spec = spec.cloned().unwrap_or(TargetSpec::Trunk);
        provider
            .resolve_target(execution_id, &spec, self.forge.as_deref())
            .map(Some)
            .map_err(|error| match error {
                KataError::Validation(message) => ExecutorError::TargetUnresolved(message),
                other => ExecutorError::worktree(
                    WorktreeFailure::Internal,
                    format!("resolve target `{spec}` for execution {execution_id}: {other}"),
                ),
            })
    }

    #[allow(clippy::too_many_lines)] // Shared submit body plus the worktree-isolation block.
    #[allow(clippy::too_many_arguments)] // The submit pipeline's inputs, plus the frozen target.
    fn submit_accepted_as(
        &self,
        execution_id: Ulid,
        execution_program: ExecutionProgram,
        initial_external_inputs: Vec<ExecutionExternalInputAppendRequest>,
        supplied_params: serde_json::Map<String, serde_json::Value>,
        source_face: kata_types::params::ParamProvenance,
        target: Option<ExecutionTarget>,
        accept: AcceptFn<'_>,
    ) -> Result<Option<String>, ExecutorError> {
        let _admission = self.enter_admission()?;
        // Up-front capacity check so the HTTP handler can return 503
        // rather than 202 + an orphaned or immediately-stalled run. The
        // dispatcher would catch this too, but the pre-check surfaces
        // missing checked-program worker requirements before the program
        // is persisted and before a runner task is spawned.
        self.require_live_workers_for_execution_program(&execution_program)?;
        if execution_program.summary.worktree_isolated && self.workspace_provider.is_none() {
            return Err(ExecutorError::worktree(WorktreeFailure::Unavailable,
                "workflow requires an isolated execution workspace but no workspace provider is configured; submission was not accepted"
                    .to_string(),
            ));
        }

        // The executor owns the execution_id and passes it to the
        // runner so the ledger grouping key matches the HTTP API's
        // returned id.
        let id = execution_id.to_string();
        let workflow_name = execution_program.workflow_name.to_string();
        let initial_external_input_evidence = initial_external_input_evidence_rows(
            execution_id,
            &execution_program,
            initial_external_inputs,
        )?;
        // Resolve + strictly validate the caller-supplied typed params
        // against the program's declared contract, default-filling and producing
        // the canonical rows that ride inside the immutable invocation. Every
        // face funnels through here, so the resolved map — and therefore the
        // admission digest — is identical no matter which face submitted. A
        // refusal carries the STABLE `param.*` code the face surfaces verbatim.
        let resolved_params = kata_types::params::resolve_and_validate_params(
            &execution_program.params,
            &supplied_params,
        )
        .map_err(|error| ExecutorError::InvalidParams {
            code: error.code(),
            message: error.to_string(),
        })?;
        // MAJOR-3: per-param provenance ({name, source_face, secret} — never the
        // value) is recorded BESIDE the digest in admission evidence, from the
        // face argument each submit surface passes. Not hashed: identical inputs
        // from two faces converge to one admission digest while each admission's
        // evidence names its own face.
        let param_provenance = kata_types::params::param_provenance_evidence(
            &resolved_params,
            &execution_program.params,
            source_face,
        );
        let invocation = ExecutionInvocation::workflow_with_params(
            initial_external_input_evidence,
            resolved_params,
        )
        .with_target(target);
        // The structural target check — the SAME function the admission
        // chokepoint re-runs on every recovered and child invocation — answered
        // here first so a refusal reaches the face under its `target_*` code.
        kata_workflow::admission::check_invocation_target(
            &execution_program,
            invocation.kind,
            invocation.target.as_ref(),
        )
        .map_err(ExecutorError::InvalidTarget)?;
        tracing::Span::current().record("execution_id", tracing::field::display(&id));

        let checked = kata_workflow::admission::checked_admission(&execution_program, &invocation)
            .map_err(|error| ExecutorError::RunnerBuildFailed(error.to_string()))?;
        let canonical_bytes = u64::try_from(checked.program_json().len())
            .ok()
            .and_then(|program| {
                u64::try_from(checked.invocation_json().len())
                    .ok()
                    .and_then(|invocation| program.checked_add(invocation))
            })
            .ok_or_else(|| {
                ExecutorError::ActiveExecutionCapacity(
                    "canonical admission byte length overflow".to_string(),
                )
            })?;
        let acquired = self
            .active_residency
            .reserve(execution_id, canonical_bytes)?;
        let mut residency_reservation = PendingResidencyReservation {
            residency: Arc::clone(&self.active_residency),
            execution_id,
            acquired,
            committed: false,
        };

        // Deterministic runner construction is pre-acceptance validation. Once
        // program+Running commits below, every subsequent failure is an outcome
        // of the accepted execution and the caller receives this execution id.
        let runner = WorkflowRunner::new_from_program(
            execution_program.clone(),
            Arc::clone(&self.dispatcher),
            execution_id,
        )
        .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?
        .with_invocation_params(&invocation.params)
        .with_invocation_target(invocation.target.as_ref());

        // Acceptance is one FULL transaction over the exact checked program,
        // normalized invocation, and explicit Admitting lifecycle. The ledger
        // is a repairable projection; dispatch remains prohibited until that
        // projection and any isolated workspace are ready below.
        //
        // This ONE commit is parameterized rather than the pipeline forked: a
        // schedule fire passes an acceptance that ALSO claims the firing instant and
        // advances the durable cursor in the same transaction, so there is no
        // submit/cursor half-commit. Everything above is pre-acceptance validation
        // and everything below is the post-acceptance tail that boot recovery
        // replays.
        let store = &self.execution_lifecycle;
        match accept(execution_id, &execution_program, &invocation)? {
            Acceptance::Accepted => {
                residency_reservation.committed = true;
            }
            // The instant was already claimed. Nothing was submitted, and nothing is
            // wrong: this is exactly the idempotent redelivery the firing primary key
            // exists to absorb.
            Acceptance::ClaimAlreadySpent => return Ok(None),
        }
        let mut drive_guard = AuthoritativeDriveGuard::new(
            execution_id,
            "accepted workflow submit setup",
            Arc::clone(&self.fatal),
        );

        if let Err(e) = persist_execution_admission_evidence(
            self.dispatcher.ledger(),
            execution_id,
            &execution_program,
            &invocation,
            &param_provenance,
        ) {
            if self.close_out_a_failed_submit_setup(
                execution_id,
                &execution_program,
                false,
                ExecutorError::DurabilityFailed(format!(
                    "persist checked admission evidence for execution {execution_id}: {e}"
                )),
            ) {
                drive_guard.disarm();
            }
            return Ok(Some(id));
        }

        // Materialize the workspace only after the full admission projection
        // is durable. Admitting recovery can replay the exact invocation and
        // recreate this pre-dispatch candidate losslessly.
        let (created_execution_workspace, working_tree_backend, working_tree) = match self
            .create_execution_workspace_for_submit(
                execution_id,
                &execution_program,
                &id,
                invocation.target.as_ref(),
            ) {
            Ok(workspace) => workspace,
            Err(failure) => {
                // `failure.created_execution_workspace` is TRUE for the
                // admission census refusal: the workspace exists and
                // `terminalize_submit_setup_failure` must remove it AFTER the
                // durable failure intent lands, so a restart never recreates
                // an admitted execution over a refused repository.
                if self.close_out_a_failed_submit_setup(
                    execution_id,
                    &execution_program,
                    failure.created_execution_workspace,
                    failure.error,
                ) {
                    drive_guard.disarm();
                }
                return Ok(Some(id));
            }
        };
        let runner = self.attach_stores_to_submit_runner(
            runner,
            execution_id,
            &execution_program,
            working_tree,
            working_tree_backend,
        );
        if let Err(e) = store.mark_running_after_admission(execution_id) {
            // An execution cancel-latched since its admission refuses this authorization;
            // `close_out_a_failed_submit_setup` closes that latch out as the cancel it is.
            if self.close_out_a_failed_submit_setup(
                execution_id,
                &execution_program,
                created_execution_workspace,
                ExecutorError::DurabilityFailed(format!(
                    "authorize Running lifecycle after admission for execution {execution_id}: {e}"
                )),
            ) {
                drive_guard.disarm();
            }
            return Ok(Some(id));
        }

        let bg_id = id.clone();
        let dispatcher_for_task = Arc::clone(&self.dispatcher);
        // Clone the manager handle so the Failed-arm of
        // the runner's terminal can tear down the worktree without
        // crossing the Arc<WorkflowExecutor> ownership boundary.
        // `Completed` deliberately leaves the worktree in place so
        // `kata run promote` can fast-forward main from it.
        let workspace_provider_for_task = self.workspace_provider.clone();
        let memory_store_for_task = self.memory_store.clone();
        let execution_program_for_memory = execution_program.clone();
        let execution_lifecycle_for_task = self.execution_lifecycle.clone();
        let active_residency_for_task = Arc::clone(&self.active_residency);
        // `.in_current_span()` captures `workflow.submit` at spawn
        // time so the runner + dispatcher spans emitted by the
        // background task attach to the right parent. Without this,
        // tokio::spawn orphans the child task's span context and
        // the exported trace tree comes out disjoint.
        use tracing::Instrument as _;
        let task = Self::run_submitted_workflow_task(
            runner,
            execution_id,
            bg_id,
            workflow_name,
            dispatcher_for_task,
            memory_store_for_task,
            execution_program_for_memory,
            workspace_provider_for_task,
            execution_lifecycle_for_task,
            active_residency_for_task,
            self.child_spawner_self.get().cloned(),
        )
        .in_current_span();
        // Retain the handle so shutdown can await this run's terminal
        // teardown (see `in_flight_workflow_tasks`).
        self.spawn_authoritative_workflow_task(execution_id, task);
        drive_guard.disarm();

        Ok(Some(id))
    }

    /// Repair an `Admitting` execution's pre-dispatch workspace and then ask
    /// it the census question a crash could have skipped: the submit path
    /// runs the `oci` repository census between `create_workspace` and `Running`
    /// authorization, so an execution that lost the race between the two is
    /// recovered `Admitting` with a live (or recreated) workspace and no census
    /// behind it. Re-running the census here — immediately after the workspace
    /// is known present, before authorization — refuses the same repository at
    /// the recovery door that submit refuses.
    /// `AdmittingWorkspaceReadiness::AdmissionRefused` carries the durable
    /// refusal; the caller terminalizes the execution rather than resuming it.
    pub(super) fn ensure_admitting_workspace(
        &self,
        execution_id: Ulid,
        execution_program: &ExecutionProgram,
        invocation: &ExecutionInvocation,
    ) -> Result<AdmittingWorkspaceReadiness, ExecutorError> {
        if !execution_program.summary.worktree_isolated {
            // The non-isolated recovery half: under `oci`
            // the canonical-empty seed IS this execution's /work head, and a
            // crash inside `publish_scratch_seed_head`'s
            // `after_scratch_seed_published_before_head_recorded` window leaves
            // the seed durable with no row recorded — the same re-admission
            // `publish_committed_base_head` drives for the isolated arm: CAS
            // dedups the bytes and `record_work_tree_head` converges on an
            // identical row or refuses a divergent one by name.
            match self.publish_scratch_seed_head(execution_id) {
                Ok(()) => {}
                Err(error @ KataError::Validation(_)) => {
                    return Ok(AdmittingWorkspaceReadiness::AdmissionRefused(
                        error.to_string(),
                    ));
                }
                Err(error) => {
                    return Err(ExecutorError::DurabilityFailed(format!(
                        "seed the scratch /work head for recovered Admitting \
                         execution {execution_id}: {error}"
                    )));
                }
            }
            return Ok(AdmittingWorkspaceReadiness::Ready);
        }
        let provider = self.workspace_provider.as_ref().ok_or_else(|| {
            ExecutorError::worktree(WorktreeFailure::Unavailable, format!(
                "Admitting isolated execution {execution_id} cannot recover: no workspace provider is configured"
            ))
        })?;
        // The STORED target: recovery re-creates the workspace from the head
        // admission froze, never from trunk as it stands now. The recovery
        // re-admission already ran the structural check, so it is present.
        let Some(target) = invocation.target.as_ref() else {
            return Ok(AdmittingWorkspaceReadiness::AdmissionRefused(format!(
                "Admitting isolated execution {execution_id} carries no frozen target to fork its \
                 workspace from"
            )));
        };
        let key = ExecutionWorkspaceKey::execution(execution_id);
        let handle =
            if let Some(handle) = provider.lookup_workspace(&key).map_err(|error| {
                ExecutorError::worktree(
                    WorktreeFailure::Internal,
                    format!(
                        "inspect workspace for Admitting isolated execution {execution_id}: {error}"
                    ),
                )
            })? {
                handle
            } else {
                let handle = provider.create_workspace(&key, target).map_err(|error| {
                ExecutorError::worktree(WorktreeFailure::Internal, format!(
                    "create workspace for Admitting isolated execution {execution_id}: {error}"
                ))
            })?;
                info!(
                    %execution_id,
                    worktree = %handle.path.display(),
                    backend = %provider.backend().as_str(),
                    "workspace_provider: repaired recoverable pre-dispatch workspace"
                );
                handle
            };
        // The census runs whether the workspace was found or just made — a
        // crash between create and census at submit leaves exactly the found
        // case, and only the refusal, not the provenance, matters here.
        {
            if let Err(error) = provider.refuse_unsupported_repository_features(&handle) {
                return Ok(AdmittingWorkspaceReadiness::AdmissionRefused(
                    error.to_string(),
                ));
            }
            // The committed-base recovery half: the
            // `after_base_tree_published_before_head_recorded` window leaves the
            // base tree durable with no head recorded, so this drive IS the
            // recovery — re-driving `publish_base_tree_head` dedups the CAS
            // content and `record_work_tree_head` converges or refuses a
            // divergent restatement. A `Validation` refusal is the admission's
            // own answer (closed out like the census's); any other error is a
            // plane problem that must leave the execution `Admitting` for the
            // next recovery drive, not a durable failure.
            match self.publish_committed_base_head(execution_id, provider, &handle, target) {
                Ok(()) => {}
                Err(error @ KataError::Validation(_)) => {
                    return Ok(AdmittingWorkspaceReadiness::AdmissionRefused(
                        error.to_string(),
                    ));
                }
                Err(error) => {
                    return Err(ExecutorError::DurabilityFailed(format!(
                        "publish the committed base /work head for recovered Admitting \
                         execution {execution_id}: {error}"
                    )));
                }
            }
            // The git-view recovery half, the same re-admission discipline one
            // plane over: the
            // `after_git_view_published_before_recorded` window leaves the
            // history artifact durable with no view row recorded, so this
            // drive IS the recovery — the producer re-packs the same base
            // commit's reachable set, CAS dedup makes the members
            // content-identical, and `record_execution_git_view` converges
            // or refuses a divergent restatement by name.
            if Self::program_has_agent_stage(execution_program) {
                match self.publish_execution_git_view(execution_id, provider, &handle, target) {
                    Ok(()) => {}
                    Err(error @ KataError::Validation(_)) => {
                        return Ok(AdmittingWorkspaceReadiness::AdmissionRefused(
                            error.to_string(),
                        ));
                    }
                    Err(error) => {
                        return Err(ExecutorError::DurabilityFailed(format!(
                            "publish the git history artifact for recovered Admitting \
                             execution {execution_id}: {error}"
                        )));
                    }
                }
            }
        }
        Ok(AdmittingWorkspaceReadiness::Ready)
    }
}

fn initial_external_input_evidence_rows(
    execution_id: Ulid,
    program: &ExecutionProgram,
    requests: Vec<ExecutionExternalInputAppendRequest>,
) -> Result<Vec<ExecutionExternalInputEvidence>, ExecutorError> {
    let mut rows = Vec::new();
    for request in requests {
        let row = external_input_evidence_from_request(execution_id, program, &rows, request)?;
        rows.push(row);
    }
    Ok(rows)
}

pub(super) fn external_input_evidence_from_request(
    execution_id: Ulid,
    program: &ExecutionProgram,
    existing_inputs: &[ExecutionExternalInputEvidence],
    request: ExecutionExternalInputAppendRequest,
) -> Result<ExecutionExternalInputEvidence, ExecutorError> {
    let channel_id = request.channel.trim().to_string();
    if channel_id.is_empty() {
        return Err(ExecutorError::InvalidDefinition(
            "external input append requires non-empty channel".to_string(),
        ));
    }
    let text = checked_external_input_text(&request.text)?;
    if text.is_empty() {
        return Err(ExecutorError::InvalidDefinition(
            "external input append requires non-empty text".to_string(),
        ));
    }
    let channel = program
        .external_input_channels
        .channels
        .iter()
        .find(|channel| channel.id.as_str() == channel_id)
        .cloned()
        .ok_or_else(|| ExecutorError::ExternalInputChannelNotFound {
            execution_id: execution_id.to_string(),
            channel: channel_id.clone(),
        })?;
    let target_stage = request
        .target_stage
        .as_deref()
        .map(str::trim)
        .filter(|target| !target.is_empty())
        .map(|target| {
            let checked_target =
                checked_stage_id_for_runtime_stage(program, target).ok_or_else(|| {
                    ExecutorError::InvalidDefinition(format!(
                        "external input channel {:?} targets non-existent stage {:?}",
                        channel_id, target
                    ))
                })?;
            if let Some(declared) = channel.stage.as_ref()
                && declared != &checked_target
            {
                return Err(ExecutorError::InvalidDefinition(format!(
                    "external input channel {:?} is scoped to stage {:?}, not {:?}",
                    channel_id, declared.0, target
                )));
            }
            Ok(target.to_string())
        })
        .transpose()?
        .or_else(|| channel.stage.as_ref().map(|stage| stage.0.to_string()));
    let requested_input_id = request
        .input_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string);
    let existing_count = existing_inputs
        .iter()
        .filter(|input| input.channel == channel_id)
        .count();
    if existing_count >= channel.max_items as usize
        && requested_input_id.as_ref().is_none_or(|input_id| {
            !existing_inputs
                .iter()
                .any(|input| input.channel == channel_id && input.id == *input_id)
        })
    {
        return Err(ExecutorError::InvalidDefinition(format!(
            "external input channel {:?} is full: {} item(s), max_items={}",
            channel_id, existing_count, channel.max_items
        )));
    }
    let input_id = requested_input_id.unwrap_or_else(|| Ulid::new().to_string());
    let source = request.source.filter(|source| !source.trim().is_empty());
    Ok(ExecutionExternalInputEvidence {
        schema_version: EXTERNAL_INPUT_EVIDENCE_SCHEMA_VERSION,
        id: input_id,
        channel: channel_id.clone(),
        source,
        target_stage,
        text: text.clone(),
        payload: request.payload,
        projection: external_input_projection(&channel_id, &text),
        appended_at_ms: now_ms(),
    })
}

pub(super) fn external_input_claim_key(channel: &str, input_id: &str) -> String {
    format!("external_input:{}:{channel}:{input_id}", channel.len())
}

pub(super) fn external_input_for_key<'a>(
    inputs: &'a [ExecutionExternalInputEvidence],
    channel: &str,
    input_id: &str,
) -> Option<&'a ExecutionExternalInputEvidence> {
    inputs
        .iter()
        .find(|input| input.channel == channel && input.id == input_id)
}

pub(super) fn external_input_effectively_matches(
    appended: &ExecutionExternalInputEvidence,
    existing: &ExecutionExternalInputEvidence,
) -> bool {
    appended.schema_version == existing.schema_version
        && appended.id == existing.id
        && appended.channel == existing.channel
        && appended.source == existing.source
        && appended.target_stage == existing.target_stage
        && appended.text == existing.text
        && appended.payload == existing.payload
        && appended.projection == existing.projection
}

/// The one resolver lives on the program itself
/// ([`ExecutionProgram::checked_stage_id_for_runtime_stage`]) because the
/// in-graph promotion gate in `kata-workflow` needs the same answer this route
/// does; this free function keeps this module's call sites short.
fn checked_stage_id_for_runtime_stage(
    program: &ExecutionProgram,
    runtime_stage_name: &str,
) -> Option<StageId> {
    program.checked_stage_id_for_runtime_stage(runtime_stage_name)
}
