//! Resumed runs: re-attaching stores to a runner rebuilt from durable state after
//! a restart, and the background task that drives it to a terminal outcome.

#[allow(clippy::wildcard_imports)]
use super::*;

impl WorkflowExecutor {
    pub(super) fn resume_candidate_execution_ids(
        &self,
    ) -> Result<std::collections::BTreeSet<Ulid>, ExecutorError> {
        let recoverable = self
            .execution_lifecycle
            .recoverable_execution_ids()
            .map_err(|error| {
                error!(%error, "resume_in_flight_runs: lifecycle candidate scan failed closed");
                ExecutorError::DurabilityFailed(format!(
                    "scan durable recoverable execution lifecycles: {error}"
                ))
            })?;
        // The "current program without a lifecycle row" class is
        // STRUCTURALLY IMPOSSIBLE in `operational.db` — `execution_lifecycle` has
        // a FOREIGN KEY to `programs` and the submit transaction inserts program +
        // invocation + lifecycle unconditionally, in one commit. The class is
        // rejected at the durable format and integrity boundaries. Ledger projection
        // rows cannot add executions to this authoritative recovery census.
        Ok(recoverable.into_iter().collect())
    }

    pub(super) fn attach_stores_to_resumed_runner(
        &self,
        mut runner: WorkflowRunner,
        execution_id: Ulid,
        execution_program: &ExecutionProgram,
        worktree_isolated: bool,
    ) -> Result<WorkflowRunner, ExecutorError> {
        if let Some(store) = self.cache_store.as_ref() {
            runner = runner.with_cache_store(Arc::clone(store));
        }
        if let Some(store) = self.memory_store.as_ref() {
            runner = runner.with_memory_store(Arc::clone(store));
            // Thread this execution's entitled memory scope into the read
            // visibility window. `Global` (every shipped pack) yields the `[Global]` window, whose
            // read set is identical to a flat unscoped read since every object is `Global`-scoped.
            runner = runner.with_memory_scope(execution_program.memory_scope.clone());
            // Re-attach the close-the-loop hook on resume too, so
            // a resumed loop keeps landing per-iteration writebacks.
            if !execution_program.memory_writebacks.writebacks.is_empty() {
                runner =
                    runner.with_iteration_writeback_hook(Arc::new(WorkflowIterationWriteback {
                        store: Arc::clone(store),
                        execution_id,
                        program: execution_program.clone(),
                        dispatcher: Arc::clone(&self.dispatcher),
                    }));
            }
        }
        // An isolated execution resumes on its live workspace, or on none when
        // a recorded fact accounts for the workspace being gone
        // (`missing_workspace_proof`). A missing workspace nothing accounts for
        // fails closed: the run's work would have no isolated candidate.
        if worktree_isolated {
            let provider = self.workspace_provider.as_ref().ok_or_else(|| {
                ExecutorError::worktree(WorktreeFailure::Unavailable, format!(
                    "Running isolated execution {execution_id} cannot resume: no workspace provider is configured"
                ))
            })?;
            let key = ExecutionWorkspaceKey::execution(execution_id);
            let live = provider.lookup_workspace(&key).map_err(|error| {
                ExecutorError::worktree(
                    WorktreeFailure::Internal,
                    format!(
                        "inspect workspace for Running isolated execution {execution_id}: {error}"
                    ),
                )
            })?;
            if let Some(handle) = live {
                info!(
                    %execution_id,
                    worktree = %handle.path.display(),
                    backend = %provider.backend().as_str(),
                    "workspace_provider: resume using isolated workspace"
                );
                runner = runner.with_working_tree(handle.path);
            } else {
                let proof = self
                    .missing_workspace_proof(execution_id, provider, &key)?
                    .ok_or_else(|| {
                        ExecutorError::worktree(WorktreeFailure::Internal, format!(
                            "Running isolated execution {execution_id} has durable history but no live workspace, and nothing it recorded accounts for that: no park or promote of its own removed it and no stage that ended without completing left its parked candidate; refusing to dispatch outside the isolated candidate"
                        ))
                    })?;
                match &proof {
                    MissingWorkspaceProof::Teardown(teardown) => info!(
                        %execution_id,
                        ?teardown,
                        "workspace_provider: resume without the workspace the run's own park/promote removed"
                    ),
                    MissingWorkspaceProof::ParkedAfterFailure { ref_name } => info!(
                        %execution_id,
                        %ref_name,
                        "workspace_provider: resume recognized post-park pre-terminal crash window"
                    ),
                }
                // The effect sweep, the closeout and a `forge_export` read the
                // repository, never a working copy: the run resumes on the
                // provider and the forge, its working tree the removed one.
                runner = runner.with_working_tree_removed();
            }
            runner = runner
                .with_candidate_binding_backend(provider.backend().as_str())
                .with_workspace_provider(Arc::clone(provider))
                .with_forge(self.forge.clone());
        }
        // A resumed run that reaches a subworkflow stage for the first time
        // (the crash landed before it dispatched) needs the spawner too. Attach
        // it on the same terms as the primary submit path; the `oci` divert's
        // `Invoke` arm starts a subworkflow child through this seam.
        if let Some(invoker) = self.child_invoker() {
            runner = runner.with_child_invoker(invoker);
        }
        runner = runner.with_optional_eval_child_program(self.eval_child_program.clone());
        // Same operator surface as the submit path — a resumed live run
        // honors `KATA_RERUN_REPEATABILITY=1` too. Unset leaves resume
        // byte-identical.
        runner = runner.with_rerun_repeatability_from_env();
        Ok(runner)
    }

    /// What accounts for Running isolated execution `execution_id`'s missing
    /// workspace, or `None` when nothing it recorded does. Asked only once the
    /// provider reports no live workspace. Accepted, and only these:
    ///
    /// * [`MissingWorkspaceProof::Teardown`] — one of the run's own
    ///   `park`/`promote` effects removed it
    ///   ([`kata_workflow::dispatcher::Dispatcher::workspace_teardown`] states
    ///   which attempt states count);
    /// * [`MissingWorkspaceProof::ParkedAfterFailure`] — a stage ended without
    ///   completing and the deterministic `parked/<exec>` ref exists: the
    ///   failure's park (or a landing's revalidation park) landed before the
    ///   terminal latch.
    ///
    /// Everything else is refused by the caller — among it a workspace gone
    /// beside only `commit`/`forge_export` attempts, beside a pending
    /// `park`/`promote` the repository shows never published, and beside a
    /// failed stage with no parked ref. A read that errs — a pending
    /// `park`/`promote` the repository cannot classify, its frozen trunk
    /// renamed away — refuses the restart naming the error, and boot records
    /// nothing on the attempt.
    fn missing_workspace_proof(
        &self,
        execution_id: Ulid,
        provider: &Arc<dyn ExecutionWorkspaceProvider>,
        key: &ExecutionWorkspaceKey,
    ) -> Result<Option<MissingWorkspaceProof>, ExecutorError> {
        if let Some(teardown) = self
            .dispatcher
            .workspace_teardown(execution_id, provider)
            .map_err(|error| {
                ExecutorError::worktree(WorktreeFailure::Internal, format!(
                    "read the workspace effects of Running isolated execution {execution_id}: {error}"
                ))
            })?
        {
            return Ok(Some(MissingWorkspaceProof::Teardown(teardown)));
        }
        let ended_without_completing =
            execution_has_stage_that_ended_without_completing(&self.dispatcher, execution_id)
                .map_err(|error| {
                    ExecutorError::worktree(WorktreeFailure::Internal, format!(
                        "read the authority chain's failure history for Running isolated execution {execution_id}: {error}"
                    ))
                })?;
        if !ended_without_completing {
            return Ok(None);
        }
        let ref_name = parked_ref_name_for_label(execution_id, None);
        let parked = provider
            .lookup_parked_workspace(key, &ref_name)
            .map_err(|error| {
                ExecutorError::worktree(WorktreeFailure::Internal, format!(
                    "inspect deterministic parked candidate for Running isolated execution {execution_id}: {error}"
                ))
            })?;
        Ok(parked.map(|_| MissingWorkspaceProof::ParkedAfterFailure { ref_name }))
    }

    pub(super) async fn run_resumed_workflow_task(
        runner: WorkflowRunner,
        execution_id: Ulid,
        bg_id: String,
        workflow_name: String,
        // The DISPATCHER, not the bare ledger. Its `ledger()` is the ledger, and
        // it additionally reaches the
        // operational nucleus the workflow-level failure sentinel must record its
        // stage-scope counterpart in.
        dispatcher: Arc<Dispatcher>,
        memory_store_for_task: Option<Arc<SqliteNativeMemoryStore>>,
        execution_program_for_memory: ExecutionProgram,
        execution_lifecycle: ExecutionLifecycleFace,
        active_residency: Arc<ActiveExecutionResidency>,
        workspace_provider_for_task: Option<Arc<dyn ExecutionWorkspaceProvider>>,
        recovered_workflow_failure: bool,
        // The executor, to cancel the children a live `Invoke`
        // waits on once the outcome is latched. `None` when child spawning was never
        // installed — and then no `Invoke` can have started a child either.
        executor: Option<Weak<WorkflowExecutor>>,
    ) -> Result<(), String> {
        let ledger_clone = Arc::clone(dispatcher.ledger());
        let started = std::time::Instant::now();
        info!(run_id = %bg_id, workflow = %workflow_name, "workflow execution task RESUMED post-restart");
        // A workflow-level failure sentinel is durable proof that the prior
        // process already decided this execution failed. Recovery may repair
        // an interrupted Pending -> Failed sentinel transition, but it must
        // never execute the checked program again and overwrite that outcome
        // with Completed.
        let mut run_result = if recovered_workflow_failure {
            Err(KataError::Storage(
                "recovered durable workflow-level failure; refusing to re-execute".to_string(),
            ))
        } else {
            runner.run().await
        };
        if let Some(reason) = detached_for_restart_recovery(&run_result) {
            info!(
                run_id = %bg_id,
                workflow = %workflow_name,
                %reason,
                "resumed workflow execution task detached for restart recovery"
            );
            return Ok(());
        }
        if let Some(store) = memory_store_for_task.as_deref() {
            match persist_workflow_memory_writebacks(
                store,
                execution_id,
                &execution_program_for_memory,
                &dispatcher,
            ) {
                Ok(count) if count > 0 => {
                    info!(
                        run_id = %bg_id,
                        count,
                        "native memory: workflow writeback applied"
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    let message = format!("terminal workflow memory writeback failed: {e}");
                    warn!(
                        run_id = %bg_id,
                        error = %e,
                        "native memory: workflow writeback failed"
                    );
                    if run_result.is_ok() {
                        run_result = Err(KataError::Storage(message));
                    }
                }
            }
        }
        let lifecycle_outcome = terminal_lifecycle_for_run(
            &dispatcher,
            execution_id,
            run_result.is_ok(),
            "resumed workflow",
        )?;
        let terminal_reason = ExecutionTerminalReason::new(
            terminal_reason_code(lifecycle_outcome),
            run_result
                .as_ref()
                .map_or_else(std::string::ToString::to_string, |_| {
                    "resumed workflow completed".to_string()
                }),
        );
        let standing = execution_lifecycle
            .begin_terminalization_adopting_cancel(execution_id, lifecycle_outcome, &terminal_reason)
            .map_err(|error| {
                format!(
                    "failed to durably decide resumed workflow outcome {lifecycle_outcome:?}: {error}"
                )
            })?;
        adopt_a_latched_cancel(execution_id, &terminal_reason, &standing, &mut run_result);
        cancel_invoked_children_at_terminal_intent(executor.as_ref(), execution_id).await;
        let mut terminal_failures = Vec::new();
        match run_result {
            Ok(_) => {
                info!(run_id = %bg_id, "resumed workflow execution completed");
                metrics::counter!(
                    "kata_workflow_executions_total",
                    "status" => "success",
                    "resumed" => "true",
                )
                .increment(1);
                if let Some(provider) = workspace_provider_for_task.as_ref()
                    && let Err(error) = Self::park_unjudged_candidate_at_closeout(
                        execution_lifecycle.db(),
                        &ledger_clone,
                        execution_id,
                        &execution_program_for_memory,
                        provider,
                    )
                {
                    terminal_failures.push(format!("unjudged loop candidate park: {error}"));
                    warn!(
                        run_id = %bg_id,
                        %error,
                        "resumed workflow: failed to park a loop's unjudged candidate; \
                         preserving the live workspace and Terminalizing lifecycle for restart \
                         recovery"
                    );
                }
            }
            Err(e) => {
                error!(run_id = %bg_id, error = %e, "resumed workflow execution failed");
                metrics::counter!(
                    "kata_workflow_executions_total",
                    "status" => "failed",
                    "resumed" => "true",
                )
                .increment(1);
                // The AUTHORITY chain. An UNREADABLE chain answers
                // `false` and records the read failure alongside every other
                // closeout failure, which is the safe direction rather than the
                // convenient one: `false` persists the workflow-level sentinel, and
                // that writer is idempotent, so the worst case is a sentinel beside
                // a real failure the plane could not be read for — both aggregate to
                // `Failed`. Answering `true` would DROP the only durable record that
                // this execution failed at all.
                let already_has_real_failure =
                    execution_has_real_stage_that_ended_without_completing(
                        &dispatcher,
                        execution_id,
                    )
                    .unwrap_or_else(|error| {
                        terminal_failures.push(format!("authority-chain failure history: {error}"));
                        false
                    });
                let failure_outcome_is_durable = if already_has_real_failure {
                    true
                } else if let Err(insert_err) = persist_workflow_level_failure_for_program(
                    &dispatcher,
                    execution_id,
                    &execution_program_for_memory,
                    &e.to_string(),
                ) {
                    terminal_failures.push(format!("workflow failure evidence: {insert_err}"));
                    warn!(
                        run_id = %bg_id,
                        error = %insert_err,
                        "failed to persist resumed-workflow-level failure into ledger"
                    );
                    false
                } else {
                    true
                };
                if failure_outcome_is_durable
                    && let Some(provider) = workspace_provider_for_task.as_ref()
                {
                    let cas_store = executor
                        .as_ref()
                        .and_then(Weak::upgrade)
                        .and_then(|exec| exec.cache_store.clone());
                    if let Err(reconcile_err) = dispatcher
                        .reconcile_abandoned_main_work_for_terminalizing(
                            execution_id,
                            &execution_program_for_memory,
                            Some(provider),
                            cas_store.as_ref().map(|store| store.cas()),
                        )
                    {
                        terminal_failures.push(format!(
                            "abandoned main work reconciliation: {reconcile_err}"
                        ));
                        warn!(
                            run_id = %bg_id,
                            error = %reconcile_err,
                            "resumed workflow failed to reconcile abandoned main attempts; \
                             preserving Terminalizing lifecycle for restart recovery"
                        );
                    }
                    let key = ExecutionWorkspaceKey::execution(execution_id);
                    match provider.lookup_workspace(&key) {
                        Ok(Some(_)) => match Self::park_candidate_at_closeout(
                            execution_lifecycle.db(),
                            &ledger_clone,
                            execution_id,
                            provider,
                            &key,
                        ) {
                            Ok(CloseoutPark::Parked(candidate)) => {
                                if let Err(error) = persist_parked_candidate_evidence(
                                    &ledger_clone,
                                    execution_id,
                                    &candidate,
                                    true,
                                ) {
                                    terminal_failures
                                        .push(format!("parked candidate evidence: {error}"));
                                    warn!(run_id = %bg_id, %error, "resumed workflow failed to persist parked candidate evidence");
                                }
                            }
                            // A named closeout-park refusal is the
                            // closeout's recorded OUTCOME, not a failure — a
                            // foreign edit or an occupied parked ref never
                            // resolves, so counting it wedges Terminalizing
                            // forever.
                            Ok(CloseoutPark::Refused) => {}
                            Err(park_error) => {
                                terminal_failures
                                    .push(format!("candidate preservation: {park_error}"));
                                warn!(run_id = %bg_id, %park_error, "resumed workflow failed to park candidate; preserving the live workspace and Terminalizing lifecycle for restart recovery");
                            }
                        },
                        Ok(None) => {
                            // Crash window: `park_workspace` durably created the
                            // deterministic ref and removed the live workspace,
                            // but the process died before candidate evidence was
                            // appended. Reconcile that ref before publishing the
                            // terminal lifecycle; query-time best effort is not
                            // sufficient terminal evidence.
                            let ref_name = parked_ref_name_for_label(execution_id, None);
                            match provider.lookup_parked_workspace(&key, &ref_name) {
                                // An explicit park already recorded this
                                // ref: its evidence stands as written.
                                Ok(Some(candidate))
                                    if recorded_parked_candidate_binds(
                                        &ledger_clone,
                                        execution_id,
                                        &candidate,
                                    ) => {}
                                Ok(Some(candidate)) => {
                                    if let Err(error) = persist_parked_candidate_evidence(
                                        &ledger_clone,
                                        execution_id,
                                        &candidate,
                                        true,
                                    ) {
                                        terminal_failures.push(format!(
                                            "reconciled parked candidate evidence: {error}"
                                        ));
                                        warn!(run_id = %bg_id, %ref_name, %error, "resumed workflow failed to reconcile parked candidate evidence");
                                    } else {
                                        info!(run_id = %bg_id, %ref_name, "resumed workflow reconciled parked candidate evidence before terminal lifecycle");
                                    }
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    terminal_failures
                                        .push(format!("parked candidate inspection: {error}"));
                                    warn!(run_id = %bg_id, %ref_name, %error, "resumed workflow failed to inspect deterministic parked candidate");
                                }
                            }
                        }
                        Err(error) => {
                            terminal_failures.push(format!("workspace inspection: {error}"));
                            warn!(run_id = %bg_id, %error, "resumed workflow workspace inspection failed");
                        }
                    }
                }
            }
        }
        // The pins go last, once the rest of the closeout held: they are part of
        // the cleanup obligation, so a failed release keeps it pending too.
        if terminal_failures.is_empty()
            && let Err(error) = release_terminal_target_pins(
                workspace_provider_for_task.as_ref(),
                &execution_lifecycle,
                execution_id,
            )
        {
            terminal_failures.push(error);
        }
        let terminal_result = if terminal_failures.is_empty() {
            execution_lifecycle
                .complete_cleanup(execution_id)
                .and_then(|()| execution_lifecycle.finish_terminalization(execution_id))
                .map_err(|error| format!("failed to finish resumed workflow lifecycle: {error}"))
        } else {
            let error = format!(
                "required resumed-workflow closeout did not persist; lifecycle remains Terminalizing: {}",
                terminal_failures.join("; ")
            );
            let _ = execution_lifecycle.defer_cleanup(execution_id, &error);
            Err(error)
        };
        if terminal_result.is_ok() {
            active_residency.release(execution_id);
        }
        metrics::histogram!("kata_workflow_duration_seconds")
            .record(started.elapsed().as_secs_f64());
        terminal_result
    }
}

/// The ONE outcome of `WorkflowRunner::run` that is not an outcome: the owning
/// main raised its ordered-shutdown fence while this run was parked on durable
/// work, so the driver handed the run back rather than spending the shutdown
/// drain budget on a park nothing left alive could wake.
///
/// # Why the caller must return BEFORE terminalizing
///
/// Every other `Err` from `run()` is a verdict this process is entitled to write
/// down. This one is the absence of a verdict. Terminalizing it would record a
/// `Failed` execution for a run that did nothing wrong and, worse, would fabricate
/// a terminal the restart is then forbidden to revise — the same "recovered
/// durable workflow-level failure; refusing to re-execute" refusal that guards a
/// genuine failure would guard this one. Returning `Ok(())` leaves the durable
/// Running lifecycle and its whole transition chain exactly as they stand, which
/// is what restart recovery replays.
///
/// Narrow by construction: [`KataError::AdmissionClosed`] has exactly one producer
/// reachable from a runner — the ordered-shutdown detach in
/// `WorkflowRunner::run_replay` — and its own docs already forbid reading it as a
/// failed occurrence.
pub(super) fn detached_for_restart_recovery<T>(result: &KataResult<T>) -> Option<&str> {
    match result {
        Err(KataError::AdmissionClosed(reason)) => Some(reason.as_str()),
        _ => None,
    }
}

/// What accounts for a Running isolated execution's missing workspace at
/// resume ([`WorkflowExecutor::missing_workspace_proof`]).
#[derive(Debug)]
enum MissingWorkspaceProof {
    /// One of the run's own `park`/`promote` effects removed it.
    Teardown(kata_workflow::dispatcher::WorkspaceTeardown),
    /// A stage ended without completing and `ref_name` — the deterministic
    /// parked ref — exists.
    ParkedAfterFailure {
        /// `parked/<exec>`.
        ref_name: String,
    },
}
