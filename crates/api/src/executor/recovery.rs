//! Boot recovery of in-flight executions.
//!
//! Recovery is planned before it is activated: the plan is built from durable
//! lifecycle, checked-program and authority-chain state (and refused outright on
//! a nucleus integrity mismatch or a dangling authoritative CAS root), and only
//! then are resumed runners spawned.

#[allow(clippy::wildcard_imports)]
use super::*;

/// Authoritative installed-main recovery result. `protected_execution_ids`
/// is the complete set of executions recovery owns, while the
/// narrower lists distinguish runner work from closeout-only reconciliation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecutionRecoveryOutcome {
    pub protected_execution_ids: Vec<Ulid>,
    pub resumed_execution_ids: Vec<Ulid>,
    pub terminalized_execution_ids: Vec<Ulid>,
}

struct PreparedRecoveryResume {
    runner: WorkflowRunner,
    execution_id: Ulid,
    workflow_name: String,
    dispatcher: Arc<Dispatcher>,
    memory_store: Option<Arc<SqliteNativeMemoryStore>>,
    execution_program: ExecutionProgram,
    execution_lifecycle: ExecutionLifecycleFace,
    workspace_provider: Option<Arc<dyn ExecutionWorkspaceProvider>>,
    recovered_workflow_failure: bool,
}

struct PreparedDeferredTerminalize {
    execution_id: Ulid,
    execution_program: ExecutionProgram,
    lifecycle: ExecutionLifecycleRecord,
}

/// Linear installed-main recovery plan. Preparing this value performs only
/// durable reconciliation; it does not poll a runner. Boot must finish claimed
/// side-effect reconciliation before consuming
/// the plan through [`WorkflowExecutor::activate_recovered_runs`].
#[doc(hidden)]
pub struct ExecutionRecoveryPlan {
    owner: Arc<()>,
    dispatcher: Arc<Dispatcher>,
    startup_guard: Option<StartupRecoveryGuard>,
    outcome: ExecutionRecoveryOutcome,
    prepared: Vec<PreparedRecoveryResume>,
    deferred_terminalize: Vec<PreparedDeferredTerminalize>,
}

impl std::fmt::Debug for ExecutionRecoveryPlan {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExecutionRecoveryPlan")
            .field("outcome", &self.outcome)
            .field("prepared_count", &self.prepared.len())
            .finish_non_exhaustive()
    }
}

impl ExecutionRecoveryPlan {
    #[must_use]
    pub const fn outcome(&self) -> &ExecutionRecoveryOutcome {
        &self.outcome
    }
}

impl WorkflowExecutor {
    pub(super) fn load_durable_execution_program(
        &self,
        execution_id: Ulid,
    ) -> Result<Option<ExecutionProgram>, ExecutorError> {
        let Some(bytes) = self
            .execution_lifecycle
            .program_json(execution_id)
            .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?
        else {
            return Ok(None);
        };
        let program = execution_program_from_json(execution_id, &bytes)?;
        Ok(Some(program))
    }

    /// Test-support projection returning every execution the installed-main
    /// recovery plan protects. Production boot must use
    /// [`Self::recover_in_flight_runs`] with a construction-time fence.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn resume_in_flight_runs(&self) -> Result<Vec<Ulid>, ExecutorError> {
        let plan = self.prepare_in_flight_recovery()?;
        let protected = plan.outcome.protected_execution_ids.clone();
        self.activate_recovery_plan(plan)?;
        Ok(protected)
    }

    /// Reconcile durable executions while the installed main is still behind
    /// its one-way construction-time startup fence. The returned plan has not
    /// polled any runner and must be activated only after boot reconciliation.
    pub fn recover_in_flight_runs(
        &self,
        guard: StartupRecoveryGuard,
    ) -> Result<ExecutionRecoveryPlan, ExecutorError> {
        if !self.dispatcher.startup_recovery_is_authorized_by(&guard) {
            return Err(ExecutorError::DurabilityFailed(
                "durable execution recovery requires the dispatcher-bound closed-before-ready startup guard"
                    .to_string(),
            ));
        }
        let mut plan = self.prepare_in_flight_recovery()?;
        plan.startup_guard = Some(guard);
        Ok(plan)
    }

    /// Async counterpart to [`Self::recover_in_flight_runs`] used by
    /// `kata-control` boot: closes Model Gateway slices concurrently up to `G`
    /// before committing restart capsule settlements (ADR 0003 §5).
    pub async fn recover_in_flight_runs_async(
        &self,
        guard: StartupRecoveryGuard,
    ) -> Result<ExecutionRecoveryPlan, ExecutorError> {
        if !self.dispatcher.startup_recovery_is_authorized_by(&guard) {
            return Err(ExecutorError::DurabilityFailed(
                "durable execution recovery requires the dispatcher-bound closed-before-ready startup guard"
                    .to_string(),
            ));
        }
        self.prepare_in_flight_recovery_pre_capsule()?;
        self.dispatcher
            .settle_capsule_attempts_after_restart_async()
            .await
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "settle capsule attempts the previous main left live: {error}"
                ))
            })?;
        let mut plan = self.prepare_in_flight_recovery_post_capsule()?;
        plan.startup_guard = Some(guard);
        Ok(plan)
    }

    fn prepare_in_flight_recovery_pre_capsule(&self) -> Result<(), ExecutorError> {
        self.execution_lifecycle
            .db()
            .require_imports_reconciled()
            .map_err(|error| ExecutorError::DurabilityFailed(error.to_string()))?;
        self.refuse_on_nucleus_integrity_mismatch()?;
        self.dispatcher
            .settle_abandoned_invocations()
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "settle subworkflow invocations the previous main's closeouts abandoned: \
                     {error}"
                ))
            })?;
        Ok(())
    }

    /// Reconcile every non-terminal lifecycle before installed-main readiness.
    ///
    /// Recovery is deliberately split into three barriers:
    ///
    /// 1. load and validate every candidate;
    /// 2. repair admission projections, workspaces, and latched terminal
    ///    closeout without polling a runner; then
    /// 3. spawn only the executions whose durable phase authorizes dispatch.
    ///
    /// A corrupt later candidate therefore cannot let an earlier candidate call
    /// a model or tool during a startup that will refuse readiness. `Admitting`
    /// repairs the exact immutable invocation before becoming `Running`;
    /// `Terminalizing` completes its already-decided outcome and is never
    /// re-executed. An `Admitting`, `Running` or `Terminalizing` lifecycle with
    /// no immutable invocation envelope is refused, never resumed.
    #[tracing::instrument(name = "workflow.recover_in_flight_runs", skip_all)]
    fn prepare_in_flight_recovery(&self) -> Result<ExecutionRecoveryPlan, ExecutorError> {
        self.prepare_in_flight_recovery_pre_capsule()?;
        self.dispatcher
            .settle_capsule_attempts_after_restart()
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "settle capsule attempts the previous main left live: {error}"
                ))
            })?;
        self.prepare_in_flight_recovery_post_capsule()
    }

    #[allow(clippy::too_many_lines)]
    fn prepare_in_flight_recovery_post_capsule(
        &self,
    ) -> Result<ExecutionRecoveryPlan, ExecutorError> {
        enum ValidatedRecoveryAction {
            Resume {
                runner: Box<WorkflowRunner>,
                phase: ExecutionLifecycleState,
                invocation: ExecutionInvocation,
            },
            RepairTerminalizing {
                lifecycle: ExecutionLifecycleRecord,
                invocation: ExecutionInvocation,
            },
            DeferredRepairTerminalizing {
                lifecycle: ExecutionLifecycleRecord,
                invocation: ExecutionInvocation,
            },
        }

        struct ValidatedRecovery {
            execution_id: Ulid,
            workflow_name: String,
            execution_program: ExecutionProgram,
            action: ValidatedRecoveryAction,
        }

        // The same for a MAIN-RESOLVED wait whose execution latched
        // its outcome before the previous main died: the repair below reads the closeout
        // witness first, which refuses a non-terminal attempt, and the deadline tick that
        // would settle it does not run until recovery opens — so it is settled here, before
        // the census, or its execution stays `terminalizing` on every boot.
        self.dispatcher
            .settle_abandoned_main_attempts()
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "settle main-resolved waits the previous main's closeouts abandoned: {error}"
                ))
            })?;
        let candidates = self.resume_candidate_execution_ids()?;
        if candidates.is_empty() {
            info!("resume_in_flight_runs: no recoverable executions to reconcile");
            return Ok(ExecutionRecoveryPlan {
                owner: Arc::clone(&self.recovery_activation_owner),
                dispatcher: Arc::clone(&self.dispatcher),
                startup_guard: None,
                outcome: ExecutionRecoveryOutcome::default(),
                prepared: Vec::new(),
                deferred_terminalize: Vec::new(),
            });
        }
        info!(
            candidate_count = candidates.len(),
            "resume_in_flight_runs: candidate executions identified"
        );

        // Barrier 1 performs no durable writes and never polls a runner. Runner
        // construction does register checked program authority in the fenced
        // dispatcher's process-local cache; if a later candidate rejects, boot
        // must restart and that cache disappears with the failed process.
        let mut validated = Vec::with_capacity(candidates.len());
        for execution_id in candidates.iter().copied() {
            let execution_program = match self.load_durable_execution_program(execution_id) {
                Ok(Some(program)) => program,
                Ok(None) => {
                    return Err(ExecutorError::DurabilityFailed(format!(
                        "recoverable execution {execution_id} has no durable checked program"
                    )));
                }
                Err(e) => {
                    return Err(ExecutorError::DurabilityFailed(format!(
                        "load durable checked program for recoverable execution {execution_id}: {e}"
                    )));
                }
            };
            let workflow_name = execution_program.workflow_name.to_string();
            if let Some(ledger_identity) =
                execution_program_identity_from_ledger(self.dispatcher.ledger(), execution_id)
            {
                let loaded_identity = execution_program_identity(&execution_program);
                if ledger_identity != loaded_identity {
                    return Err(ExecutorError::DurabilityFailed(format!(
                        "recoverable execution {execution_id} checked program identity mismatch: ledger={} durable={}",
                        ledger_identity.program_hash, loaded_identity.program_hash
                    )));
                }
            }

            let lifecycle = self
                .execution_lifecycle
                .lifecycle(execution_id)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "read lifecycle for recoverable execution {execution_id}: {error}"
                    ))
                })?;
            let invocation = self
                .execution_lifecycle
                .invocation(execution_id)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "read immutable invocation for recoverable execution {execution_id}: {error}"
                    ))
                })?;
            // RE-RUN the params admission fixed point on the READ side, in barrier
            // 1, before any runner is built or any durable write happens.
            //
            // The re-resolution exists so that "a RECOVERED invocation whose params
            // drift from a valid resolved set of the program's contract is
            // refused", and *recovered* is this path.
            // `ExecutionLifecycleFace::invocation` checks size, typed decode, and
            // schema/kind column agreement; the core view checks canonical JSON and
            // `blake3(bytes) == admission_digest`. Every one of those still holds for
            // a drifted params set whose digest was recomputed over its own bytes.
            // An admission that is self-verifying only at write time is not
            // self-verifying across a restart — which is the one moment it exists
            // for.
            //
            // This calls the SINGLE chokepoint rather than re-implementing any of
            // it, so the fixed point stays in exactly one file
            // (`the_reresolution_fixed_point_lives_in_exactly_one_place`).
            if let Some(record) = invocation.as_ref() {
                let rechecked = kata_workflow::admission::checked_admission(
                    &execution_program,
                    &record.invocation,
                )
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "recoverable execution {execution_id} invocation does not re-admit against \
                         its durable checked program: {error}"
                    ))
                })?;
                if rechecked.admission_digest().0.into_array() != record.admission_hash {
                    return Err(ExecutorError::DurabilityFailed(format!(
                        "recoverable execution {execution_id} invocation re-derives a different \
                         admission digest than the one stored beside it; refusing to resume an \
                         execution whose durable admission identity is not reproducible"
                    )));
                }
            }

            // The `params.*` and `target.*` namespaces come from the invocation
            // just re-admitted above, so a resumed stage renders the facts its
            // first dispatch rendered (`target.diff`'s hunk boundaries are this
            // build's jj-lib line diff's — see `target_namespace`).
            let admitted_params = invocation
                .as_ref()
                .map(|record| record.invocation.params.clone())
                .unwrap_or_default();
            let admitted_target = invocation
                .as_ref()
                .and_then(|record| record.invocation.target.clone());
            let build_runner = || {
                WorkflowRunner::new_from_program(
                    execution_program.clone(),
                    Arc::clone(&self.dispatcher),
                    execution_id,
                )
                .map(|runner| {
                    runner
                        .with_invocation_params(&admitted_params)
                        .with_invocation_target(admitted_target.as_ref())
                        .with_optional_eval_child_program(self.eval_child_program.clone())
                })
                .map(Box::new)
                .map_err(|error| {
                    ExecutorError::RunnerBuildFailed(format!(
                        "rebuild recoverable execution {execution_id}: {error}"
                    ))
                })
            };

            let action = match lifecycle {
                // `resume_candidate_execution_ids` enumerates the
                // operational `execution_lifecycle` table ONLY, and that table has
                // a FOREIGN KEY to `programs` written in the same commit. A
                // candidate with no lifecycle row is therefore unreachable, so this
                // is an invariant violation to refuse.
                None => {
                    return Err(ExecutorError::DurabilityFailed(format!(
                        "recoverable execution {execution_id} has no durable lifecycle row; the \
                         operational candidate scan cannot produce one, so the nucleus is \
                         inconsistent — refusing to advance"
                    )));
                }
                // A CANCEL-LATCHED execution whose chain still holds LIVE work is RESUMED,
                // not repaired: the closeout witness refuses it while that work is live, and
                // that refusal would fail the whole batch on every boot. A `running`
                // execution's capsule attempts reach here live — the restart legs above
                // settle only a `terminalizing` execution's capsule attempts, main-resolved
                // waits and `Invoke`s. The resumed
                // runner waits for that work's own terminal as a running one does, claims
                // nothing (`claim_after_terminal_intent`), and its task adopts the latched
                // `cancelled` and publishes it.
                Some(lifecycle)
                    if matches!(
                        lifecycle.state,
                        ExecutionLifecycleState::Admitting | ExecutionLifecycleState::Running
                    ) || self.is_cancel_latched_with_live_work(execution_id, &lifecycle)? =>
                {
                    if let Some(invocation) = invocation.map(|record| record.invocation) {
                        if execution_program.summary.worktree_isolated
                            && self.workspace_provider.is_none()
                        {
                            return Err(ExecutorError::worktree(
                                WorktreeFailure::Unavailable,
                                format!(
                                    "recoverable isolated execution {execution_id} cannot be validated: no workspace provider is configured"
                                ),
                            ));
                        }
                        // THE PROGRAM QUESTION, per execution: the same function the
                        // compiler's door runs, so the two cannot disagree about which
                        // stages this node admits. A stored program it now refuses —
                        // one checked under different `[node]` ceilings — is refused
                        // like every other invalid candidate: the batch fails rather
                        // than resuming a program this binary does not admit.
                        if let Err(refusal) =
                            kata_program::execution_program::refuse_program_at_check_or_recovery(
                                &execution_program,
                                &mut std::collections::BTreeSet::new(),
                            )
                        {
                            return Err(ExecutorError::DurabilityFailed(format!(
                                "recoverable execution {execution_id}'s stored program is refused at recovery: {refusal}"
                            )));
                        }
                        // The AUTHORITY chain, not the ledger projection. This refusal is the whole
                        // content of the "dispatch before authorization" invariant, and consulting
                        // a plane that was never written would answer empty — so the refusal would
                        // simply stop refusing, silently.
                        if lifecycle.state == ExecutionLifecycleState::Admitting
                            && !execution_chain_history_is_empty(&self.dispatcher, execution_id)
                                .map_err(|error| {
                                    ExecutorError::DurabilityFailed(format!(
                                        "read the authority chain's stage history for Admitting execution {execution_id}: {error}"
                                    ))
                                })?
                        {
                            return Err(ExecutorError::DurabilityFailed(format!(
                                "Admitting execution {execution_id} already has assignment history; dispatch occurred before Running authorization"
                            )));
                        }
                        ValidatedRecoveryAction::Resume {
                            runner: build_runner()?,
                            phase: lifecycle.state,
                            invocation,
                        }
                    } else {
                        return Err(ExecutorError::DurabilityFailed(format!(
                            "{:?} execution {execution_id} has no immutable invocation envelope",
                            lifecycle.state
                        )));
                    }
                }
                Some(lifecycle) if lifecycle.state == ExecutionLifecycleState::Terminalizing => {
                    if lifecycle.terminal_outcome.is_none() || lifecycle.terminal_reason.is_none() {
                        return Err(ExecutorError::DurabilityFailed(format!(
                            "Terminalizing execution {execution_id} has incomplete terminal intent"
                        )));
                    }
                    let invocation = invocation.map(|record| record.invocation).ok_or_else(|| {
                        ExecutorError::DurabilityFailed(format!(
                            "Terminalizing execution {execution_id} has no immutable invocation envelope"
                        ))
                    })?;
                    // `Cancelled` shares this preflight because it shares the
                    // repair. `repair_terminalizing_execution`'s
                    // `closes_out_a_run_that_started` block parks the candidate
                    // and writes its evidence for BOTH outcomes, and both need a
                    // provider to do it; naming only `Failed` here would let a
                    // cancelled isolated execution past barrier 1 and into a repair
                    // that fails on the absent provider mid-write, which is the
                    // whole point of validating first.
                    if matches!(
                        lifecycle.terminal_outcome,
                        Some(ExecutionLifecycleState::Failed | ExecutionLifecycleState::Cancelled)
                    ) && execution_program.summary.worktree_isolated
                        && self.workspace_provider.is_none()
                    {
                        return Err(ExecutorError::worktree(
                            WorktreeFailure::Unavailable,
                            format!(
                                "Terminalizing isolated execution {execution_id} cannot be validated: no workspace provider is configured"
                            ),
                        ));
                    }
                    if self.is_non_cancel_terminalizing_with_deferred_remote_work(
                        execution_id,
                        &lifecycle,
                    )? {
                        ValidatedRecoveryAction::DeferredRepairTerminalizing {
                            lifecycle,
                            invocation,
                        }
                    } else {
                        ValidatedRecoveryAction::RepairTerminalizing {
                            lifecycle,
                            invocation,
                        }
                    }
                }
                Some(lifecycle) => {
                    return Err(ExecutorError::DurabilityFailed(format!(
                        "terminal execution {execution_id} unexpectedly appeared in the recoverable scan as {:?}",
                        lifecycle.state
                    )));
                }
            };

            validated.push(ValidatedRecovery {
                execution_id,
                workflow_name,
                execution_program,
                action,
            });
        }

        // Barrier 2: every candidate above is structurally valid. Repairs are
        // idempotent and may now write durable state, but runners remain
        // unpolled until the complete batch has reconciled successfully.
        let mut prepared = Vec::new();
        let mut deferred_terminalize = Vec::new();
        let mut terminalized = Vec::new();
        for recovery in validated {
            let ValidatedRecovery {
                execution_id,
                workflow_name,
                execution_program,
                action,
            } = recovery;
            match action {
                ValidatedRecoveryAction::Resume {
                    runner,
                    phase,
                    invocation,
                } => {
                    persist_execution_admission_evidence(
                        self.dispatcher.ledger(),
                        execution_id,
                        &execution_program,
                        &invocation,
                        // Recovery republish records `resume`; if the original
                        // evidence row exists its face wins (claim short-circuit).
                        &kata_types::params::param_provenance_evidence(
                            &invocation.params,
                            &execution_program.params,
                            kata_types::params::ParamProvenance::Resume,
                        ),
                    )
                    .map_err(|error| {
                        ExecutorError::DurabilityFailed(format!(
                            "repair immutable admission evidence for execution {execution_id}: {error}"
                        ))
                    })?;
                    if phase == ExecutionLifecycleState::Admitting {
                        match self.ensure_admitting_workspace(
                            execution_id,
                            &execution_program,
                            &invocation,
                        )? {
                            AdmittingWorkspaceReadiness::Ready => {}
                            // The workspace exists and admission refuses it —
                            // the admission census's repository refusal or the
                            // base-tree publication's — the SAME
                            // refusal the submit path makes, so the SAME closeout
                            // applies: durable `failed` plus workspace teardown,
                            // while the rest of the recovery batch resumes. The
                            // execution is NEVER resumed either way: on a
                            // closeout failure the durable intent stands for
                            // the next restart.
                            AdmittingWorkspaceReadiness::AdmissionRefused(refusal) => {
                                if self.close_out_a_failed_submit_setup(
                                    execution_id,
                                    &execution_program,
                                    true,
                                    ExecutorError::worktree(WorktreeFailure::Internal, refusal),
                                ) {
                                    terminalized.push(execution_id);
                                }
                                continue;
                            }
                        }
                        self.execution_lifecycle
                            .mark_running_after_admission(execution_id)
                            .map_err(|error| {
                                ExecutorError::DurabilityFailed(format!(
                                    "authorize recovered Admitting execution {execution_id}: {error}"
                                ))
                            })?;
                    }

                    let recovered_workflow_failure =
                        repair_workflow_level_failure_if_present(
                            &self.dispatcher,
                            execution_id,
                            &execution_program,
                        )
                        .map_err(|error| {
                            ExecutorError::DurabilityFailed(format!(
                                "repair workflow-level failure evidence for Running execution {execution_id}: {error}"
                            ))
                        })?;
                    let runner = self.attach_stores_to_resumed_runner(
                        *runner,
                        execution_id,
                        &execution_program,
                        execution_program.summary.worktree_isolated,
                    )?;
                    let mut outputs: BTreeMap<SmolStr, serde_json::Value> = BTreeMap::new();
                    if let Err(error) = runner.resume_via_replay(&mut outputs) {
                        return Err(ExecutorError::DurabilityFailed(format!(
                            "replay Running execution {execution_id}: {error}"
                        )));
                    }
                    prepared.push(PreparedRecoveryResume {
                        runner,
                        execution_id,
                        workflow_name,
                        dispatcher: Arc::clone(&self.dispatcher),
                        memory_store: self.memory_store.clone(),
                        execution_program,
                        execution_lifecycle: self.execution_lifecycle.clone(),
                        workspace_provider: self.workspace_provider.clone(),
                        recovered_workflow_failure,
                    });
                }
                ValidatedRecoveryAction::RepairTerminalizing {
                    lifecycle,
                    invocation,
                } => {
                    persist_execution_admission_evidence(
                        self.dispatcher.ledger(),
                        execution_id,
                        &execution_program,
                        &invocation,
                        // Recovery republish records `resume` (see above).
                        &kata_types::params::param_provenance_evidence(
                            &invocation.params,
                            &execution_program.params,
                            kata_types::params::ParamProvenance::Resume,
                        ),
                    )
                    .map_err(|error| {
                        ExecutorError::DurabilityFailed(format!(
                            "repair admission evidence for Terminalizing execution {execution_id}: {error}"
                        ))
                    })?;
                    self.repair_terminalizing_execution(
                        execution_id,
                        &execution_program,
                        &lifecycle,
                    )
                    .inspect_err(|error| {
                        let _ = self
                            .execution_lifecycle
                            .defer_cleanup(execution_id, &error.to_string());
                    })?;
                    terminalized.push(execution_id);
                }
                ValidatedRecoveryAction::DeferredRepairTerminalizing {
                    lifecycle,
                    invocation,
                } => {
                    persist_execution_admission_evidence(
                        self.dispatcher.ledger(),
                        execution_id,
                        &execution_program,
                        &invocation,
                        &kata_types::params::param_provenance_evidence(
                            &invocation.params,
                            &execution_program.params,
                            kata_types::params::ParamProvenance::Resume,
                        ),
                    )
                    .map_err(|error| {
                        ExecutorError::DurabilityFailed(format!(
                            "repair admission evidence for deferred Terminalizing execution {execution_id}: {error}"
                        ))
                    })?;
                    deferred_terminalize.push(PreparedDeferredTerminalize {
                        execution_id,
                        execution_program,
                        lifecycle,
                    });
                }
            }
        }

        let resumed = prepared.iter().map(|resume| resume.execution_id).collect();
        info!(
            prepared_count = prepared.len(),
            deferred_terminalize_count = deferred_terminalize.len(),
            reconciled_count = candidates.len(),
            "resume_in_flight_runs: reconciled recovery batch without polling runnable executions"
        );
        Ok(ExecutionRecoveryPlan {
            owner: Arc::clone(&self.recovery_activation_owner),
            dispatcher: Arc::clone(&self.dispatcher),
            startup_guard: None,
            outcome: ExecutionRecoveryOutcome {
                protected_execution_ids: candidates.into_iter().collect(),
                resumed_execution_ids: resumed,
                terminalized_execution_ids: terminalized,
            },
            prepared,
            deferred_terminalize,
        })
    }

    fn activate_recovery_plan(&self, plan: ExecutionRecoveryPlan) -> Result<(), ExecutorError> {
        if !Arc::ptr_eq(&plan.owner, &self.recovery_activation_owner)
            || !Arc::ptr_eq(&plan.dispatcher, &self.dispatcher)
        {
            return Err(ExecutorError::DurabilityFailed(
                "recovery plan belongs to a different workflow executor".to_string(),
            ));
        }
        let resumed_count = plan.prepared.len();
        for resume in plan.prepared {
            let bg_id = resume.execution_id.to_string();
            use tracing::Instrument as _;
            let task = Self::run_resumed_workflow_task(
                resume.runner,
                resume.execution_id,
                bg_id,
                resume.workflow_name,
                resume.dispatcher,
                resume.memory_store,
                resume.execution_program,
                resume.execution_lifecycle,
                Arc::clone(&self.active_residency),
                resume.workspace_provider,
                resume.recovered_workflow_failure,
                self.child_spawner_self.get().cloned(),
            )
            .in_current_span();
            // Resumed runners are the same owned workflow authority as freshly
            // submitted runners. Retain their handles so a second graceful
            // shutdown cannot take a drain snapshot that omits recovery work.
            self.spawn_authoritative_workflow_task(resume.execution_id, task);
        }
        for deferred in plan.deferred_terminalize {
            let executor = self.clone();
            let execution_id = deferred.execution_id;
            let execution_program = deferred.execution_program;
            let lifecycle = deferred.lifecycle;
            use tracing::Instrument as _;
            let task = async move {
                let mut wake = executor.dispatcher.chain_liveness();
                loop {
                    match executor
                        .dispatcher
                        .has_non_terminal_worker_or_corrupt_attempt(execution_id)
                    {
                        Ok(false) => break,
                        Ok(true) => {
                            let _ = wake.wait(Duration::from_millis(200)).await;
                        }
                        Err(err) => {
                            warn!(
                                %execution_id,
                                error = %err,
                                "deferred terminalizing repair failed checking live attempts"
                            );
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                }
                if let Err(error) = executor.repair_terminalizing_execution(
                    execution_id,
                    &execution_program,
                    &lifecycle,
                ) {
                    let _ = executor
                        .execution_lifecycle
                        .defer_cleanup(execution_id, &error.to_string());
                    warn!(
                        %execution_id,
                        %error,
                        "deferred terminalizing repair failed after remote attempts settled"
                    );
                    Err(error.to_string())
                } else {
                    info!(
                        %execution_id,
                        "completed deferred terminalizing repair after remote attempts settled"
                    );
                    Ok(())
                }
            }
            .in_current_span();
            self.spawn_authoritative_workflow_task(execution_id, task);
        }
        info!(
            resumed_count,
            "resume_in_flight_runs: activated reconciled runnable executions"
        );
        Ok(())
    }

    /// Consume a prepared startup plan only while the same dispatcher-bound
    /// guard is still held. Boot calls this after claim/orphan reconciliation.
    #[doc(hidden)]
    pub fn activate_recovered_runs(
        &self,
        mut plan: ExecutionRecoveryPlan,
    ) -> Result<StartupRecoveryGuard, ExecutorError> {
        let guard = plan.startup_guard.take().ok_or_else(|| {
            ExecutorError::DurabilityFailed(
                "production recovery plan has no embedded startup guard".to_string(),
            )
        })?;
        if !self.dispatcher.startup_recovery_is_authorized_by(&guard) {
            return Err(ExecutorError::DurabilityFailed(
                "recovered runners may activate only behind their closed startup recovery guard"
                    .to_string(),
            ));
        }
        self.activate_recovery_plan(plan)?;
        Ok(guard)
    }

    /// The nucleus agreement invariant, live half: before recovery advances an
    /// IN-FLIGHT execution, assert the THREE-way agreement —
    /// `execution_lifecycle.state` == `execution_projection.state` == the rebuild
    /// from the transition chain — plus, on every boot, the global watermark
    /// (`OperationalDb::verify_global_watermark`: the projection watermark and
    /// the transition sequence both equal `max(transitions.seq)`).
    ///
    /// The candidates are the executions whose lifecycle row OR projection is
    /// `admitting`, `running` or `terminalizing`; a settled execution — both
    /// columns terminal — is never classified. The boot orphan pass
    /// (`Dispatcher::orphan_in_flight_runs`) still advances a settled
    /// execution's live attempts, so an attempt projection there that disagrees
    /// with its chain is not refused here with a `NucleusMismatch` class and its
    /// repair recourse: boot fails later, on that orphan write's chain refusal.
    ///
    /// # Failure mode
    ///
    /// A mismatch REFUSES state-machine advancement rather than self-repairing
    /// implicitly, and every dispatch / promotion / parking gate reads
    /// the LIFECYCLE row. Advancing on a nucleus whose own representations disagree
    /// would dispatch work no transition justifies.
    ///
    /// # Enforcement
    ///
    /// Two things this check must NOT do:
    ///
    /// - **Draw its candidate set from the column under test.** Iterating
    ///   `resume_candidate_execution_ids`, selected by `execution_lifecycle.state`,
    ///   would miss a lifecycle row corrupted in the in-flight -> terminal
    ///   direction: it removes itself from that set and is never examined — the
    ///   corruption that silently abandons live work. The set comes from
    ///   [`ExecutionLifecycleView::integrity_candidate_ids`], which asks two
    ///   independent columns and is bounded to O(number of executions) primary-key
    ///   probes with no `transitions` access.
    /// - **Skip the global watermark on a steady-state boot.** With no in-flight
    ///   work the per-execution loop is empty, so `verify_global_watermark` runs
    ///   unconditionally, once, at a cost of one `MAX(seq)` index lookup.
    ///
    /// Distinguishable from the other two boot refusals by construction: a
    /// forward-version stamp refuses before SQLite is opened at all, an unwritable
    /// nucleus surfaces a `Storage` error, and this is a `Validation` mismatch.
    ///
    /// [`ExecutionLifecycleView::integrity_candidate_ids`]: kata_core::operational::ExecutionLifecycleView::integrity_candidate_ids
    fn refuse_on_nucleus_integrity_mismatch(&self) -> Result<(), ExecutorError> {
        let candidates = self
            .execution_lifecycle
            .view()
            .integrity_candidate_ids()
            .map_err(|error| {
                error!(%error, "boot refused: nucleus integrity candidate scan failed closed");
                ExecutorError::DurabilityFailed(format!(
                    "scan operational nucleus integrity candidates: {error}"
                ))
            })?;
        for execution_id in candidates {
            let mismatch = self
                .execution_lifecycle
                .db()
                .classify_nucleus_mismatch(execution_id)
                .map_err(|error| {
                    error!(%execution_id, %error, "boot refused: nucleus integrity check failed closed");
                    ExecutorError::DurabilityFailed(format!(
                        "classify operational nucleus integrity for execution {execution_id}: {error}"
                    ))
                })?;
            if let Some(mismatch) = mismatch {
                error!(
                    %execution_id,
                    class = mismatch.class.as_str(),
                    detail = %mismatch.detail,
                    "boot refused: operational nucleus integrity mismatch"
                );
                return Err(ExecutorError::DurabilityFailed(format!(
                    "operational nucleus integrity check failed for execution {execution_id} \
                     [{}]: {}. Refusing to advance any state machine on a nucleus whose \
                     lifecycle row, latest-state projection, and transition chain disagree. {}",
                    mismatch.class.as_str(),
                    mismatch.detail,
                    mismatch.class.recourse()
                )));
            }
        }
        // The global watermark must hold for every state, so it is checked on
        // EVERY boot — not only when there is in-flight work.
        // One `MAX(seq)` index lookup plus two single-row reads.
        let watermark_ok = self
            .execution_lifecycle
            .db()
            .verify_global_watermark()
            .map_err(|error| {
                error!(%error, "boot refused: nucleus global watermark check failed closed");
                ExecutorError::DurabilityFailed(format!(
                    "read operational nucleus global watermark: {error}"
                ))
            })?;
        if !watermark_ok {
            error!("boot refused: operational nucleus global watermark mismatch");
            return Err(ExecutorError::DurabilityFailed(format!(
                "operational nucleus global watermark check failed: \
                 projection_watermark.applied_through_seq and transition_sequence.value must \
                 both equal max(transitions.seq). Refusing to advance any state machine on a \
                 nucleus whose transition chain and fold cursor disagree. {}",
                NucleusMismatch::Watermark.recourse()
            )));
        }
        self.refuse_on_dangling_authoritative_cas_root()
    }

    /// Refuse boot when a LIVE authoritative CAS root names an object that does
    /// not resolve.
    ///
    /// # Failure mode
    ///
    /// The asymmetry is deliberate: an orphan OBJECT is safe (it costs
    /// disk), a dangling REFERENCE is not (the system acts on it). The realistic
    /// producer is a restored data dir that carries `cas.db` without its `cas/`
    /// blob tree — every `storage = 'file'` row survives with its bytes gone — and
    /// without this the first read of such an object fails deep inside a stage,
    /// with no connection to the restore that caused it.
    ///
    /// Scans the stored root inventory, not the CAS. Generic unreleased
    /// authoritative roots require object presence; operational-output roots
    /// additionally require bounded, verified bytes even after release, while
    /// their execution history remains retained.
    ///
    /// Skipped, not failed, when no cache store is configured: an in-memory or
    /// cache-less deployment has no CAS to dangle into, and refusing boot for the
    /// absence of a store the operator did not ask for would be a new failure, not
    /// a caught one.
    fn refuse_on_dangling_authoritative_cas_root(&self) -> Result<(), ExecutorError> {
        let Some(store) = self.cache_store.as_ref() else {
            return Ok(());
        };
        kata_core::operational::cas_liveness::verify_authoritative_roots_resolve(
            self.execution_lifecycle.db(),
            store.cas(),
        )
        .map_err(|error| {
            error!(%error, "boot refused: authoritative CAS root liveness check failed closed");
            ExecutorError::DurabilityFailed(format!(
                "operational authoritative CAS root liveness check failed: {error}. Refusing to \
                 advance any state machine on a plane whose authoritative references do not \
                 resolve; restore from a recovery generation whose cas/ blob tree accompanied \
                 its cas.db rather than repairing the roots by hand"
            ))
        })?;
        Ok(())
    }
}
