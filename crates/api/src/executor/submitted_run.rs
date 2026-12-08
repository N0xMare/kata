//! Freshly submitted runs: creating and publishing the execution workspace
//! (committed base head, git view, scratch seed) and the background task that
//! drives the runner to a terminal outcome.

#[allow(clippy::wildcard_imports)]
use super::*;

impl WorkflowExecutor {
    /// Publish the isolated execution workspace's COMMITTED base tree as the execution's durable
    /// `/work` head.
    ///
    /// Called at both admission sites, each time immediately after the
    /// admission census admits the repository and before
    /// `mark_running_after_admission`: submit
    /// ([`Self::create_execution_workspace_for_submit`]) and `Admitting`
    /// recovery ([`Self::ensure_admitting_workspace`]). The conversion walks
    /// the base COMMIT's tree only — uncommitted checkout edits are
    /// structurally not inputs — and every member streams into CAS before the
    /// manifest that names it; `publish_base_tree_head` then records the
    /// `execution_work_tree_heads` row across the
    /// `after_base_tree_published_before_head_recorded` boundary. Re-driving it
    /// is the recovery for its own window: CAS dedups the bytes and
    /// `record_work_tree_head` converges or refuses a divergent restatement.
    ///
    /// # Errors
    ///
    /// `Internal` when no content store is attached (an `oci` node cannot
    /// publish anything without it), the provider's conversion refused set
    /// (the `work_tree_base_*` family), the declaration's,
    /// and `record_work_tree_head`'s `work_tree_head_divergent`.
    pub(super) fn publish_committed_base_head(
        &self,
        execution_id: Ulid,
        provider: &Arc<dyn ExecutionWorkspaceProvider>,
        handle: &ExecutionWorkspaceHandle,
        target: &ExecutionTarget,
    ) -> KataResult<()> {
        let store = self.cache_store.as_ref().ok_or_else(|| {
            KataError::Internal(format!(
                "isolated `oci` admission for execution {execution_id} must publish the committed \
                 base tree as its /work head, and this executor has no content store attached — \
                 the `oci` profile requires the node's `cas.db` / `cas/` authority"
            ))
        })?;
        let bounds = self.work_tree_input_bounds;
        let head = kata_core::work_tree::publish_base_tree_head(
            self.execution_lifecycle.db(),
            store.cas(),
            execution_id,
            |put_member| {
                let tree = provider.committed_base_tree(handle, bounds, put_member)?;
                // The head is the frozen target's or the admission refuses —
                // BEFORE the manifest is declared and the head row recorded: a
                // workspace that kept a base from before (one a crash left
                // standing on another commit) is not this execution's input. Its
                // members already streamed are unrooted CAS objects, K8's safe
                // orphan. An `unborn` head names no commit to compare.
                if let Some(frozen) = target.head.commit()
                    && frozen != tree.base_commit
                {
                    return Err(KataError::Validation(format!(
                        "{}: execution {execution_id}'s workspace base is `{}`, and its target \
                         froze `{frozen}`",
                        kata_effects_contract::WORK_TREE_BASE_NOT_THE_TARGET,
                        tree.base_commit
                    )));
                }
                Ok(tree)
            },
        )?;
        info!(
            %execution_id,
            base_commit = %head.base_commit,
            "work_tree_head: committed base tree recorded as the execution's /work input"
        );
        Ok(())
    }

    /// Publish the isolated execution workspace's git HISTORY as the execution's `/git-history`
    /// artifact, and record the `execution_git_views` row the capsule submit path builds
    /// `CapsuleGitView` from.
    ///
    /// Called at both admission sites, each time immediately after
    /// [`Self::publish_committed_base_head`] and before
    /// `mark_running_after_admission`: submit
    /// ([`Self::create_execution_workspace_for_submit`]) and `Admitting`
    /// recovery ([`Self::ensure_admitting_workspace`]) — and only when the
    /// program carries an agent stage, since the view exists for exactly the
    /// capsules that can read it. The conversion packs every object reachable
    /// from the committed base commit; `publish_execution_git_view` then
    /// records the row across the
    /// `after_git_view_published_before_recorded` boundary. Re-driving it is
    /// the recovery for its own window: CAS dedups the bytes and
    /// `record_execution_git_view` converges or refuses a divergent
    /// restatement.
    ///
    /// # Errors
    ///
    /// `Internal` when no content store is attached, the provider's
    /// `git_view_*` refusal set, the declaration's, and
    /// `record_execution_git_view`'s `git_view_divergent`.
    pub(super) fn publish_execution_git_view(
        &self,
        execution_id: Ulid,
        provider: &Arc<dyn ExecutionWorkspaceProvider>,
        handle: &ExecutionWorkspaceHandle,
        target: &ExecutionTarget,
    ) -> KataResult<()> {
        let store = self.cache_store.as_ref().ok_or_else(|| {
            KataError::Internal(format!(
                "isolated `oci` admission for execution {execution_id} must publish the git \
                 history artifact for its agent stages' /work view, and this executor has no \
                 content store attached — the `oci` profile requires the node's `cas.db` / \
                 `cas/` authority"
            ))
        })?;
        let view = kata_core::git_view::publish_execution_git_view(
            self.execution_lifecycle.db(),
            store.cas(),
            execution_id,
            |put_member| {
                provider.committed_base_git_history(
                    handle,
                    target,
                    self.git_view.history_depth,
                    self.git_view.history_bytes_ceiling,
                    put_member,
                )
            },
        )?;
        info!(
            %execution_id,
            base_commit = %view.base_commit,
            branch = ?view.branch,
            "execution_git_view: committed base history recorded for the execution's /work view"
        );
        Ok(())
    }

    /// Whether `program` contains a stage whose capsule carries the git view
    /// (`carries_git_view`: an agent-class stage, or one whose profile
    /// `requires` `git`) — the gate on publishing the execution's git view at
    /// admission: the artifact exists for exactly the
    /// capsules that can read it. `workspace_effect` stages perform in the main
    /// and read no `/work` repository.
    pub(super) fn program_has_agent_stage(execution_program: &ExecutionProgram) -> bool {
        execution_program.stages.values().any(|stage| {
            kata_workflow::capsule_assembly::carries_git_view(
                stage,
                &execution_program.sandbox_profiles,
            )
        })
    }

    /// Seed a NON-isolated `oci` execution's durable `/work` head with the
    /// canonical EMPTY tree. Nothing on the `oci` route writes a per-execution
    /// scratch directory before admission, so the empty tree is what admission
    /// declares directly.
    ///
    /// Called at both admission sites, each time before
    /// `mark_running_after_admission`: submit
    /// ([`Self::create_execution_workspace_for_submit`]) and `Admitting`
    /// recovery ([`Self::ensure_admitting_workspace`]). `declare_empty_tree`
    /// publishes and declares across the
    /// `after_scratch_seed_published_before_head_recorded` boundary and a
    /// re-drive converges on identical content (CAS dedup); the recorded row's
    /// `base_commit` and `candidate_commit_id` stay empty — there is no
    /// checkout behind a non-isolated execution, and that emptiness is what
    /// routes its applies onto the CAS-only leg.
    ///
    /// # Errors
    ///
    /// `Internal` when no content store is attached (an `oci` node owes one),
    /// the declaration's refused set, and `record_work_tree_head`'s
    /// `work_tree_head_divergent`.
    pub(super) fn publish_scratch_seed_head(&self, execution_id: Ulid) -> KataResult<()> {
        let store = self.cache_store.as_ref().ok_or_else(|| {
            KataError::Internal(format!(
                "non-isolated `oci` admission for execution {execution_id} must seed its /work \
                 head, and this executor has no content store attached — the `oci` profile \
                 requires the node's `cas.db` / `cas/` authority"
            ))
        })?;
        let reference = kata_core::work_tree::declare_empty_tree(
            self.execution_lifecycle.db(),
            store.cas(),
            execution_id,
        )?;
        kata_core::fault_inject::operational_crash_point(
            "after_scratch_seed_published_before_head_recorded",
        );
        let head = self.execution_lifecycle.db().record_work_tree_head(
            execution_id,
            "",
            reference.id().0.0,
            "",
        )?;
        info!(
            %execution_id,
            head_artifact = %hex::encode(head.work_tree_artifact_id),
            "work_tree_head: canonical empty tree seeded as the execution's /work input"
        );
        Ok(())
    }

    pub(super) fn create_execution_workspace_for_submit(
        &self,
        execution_id: Ulid,
        execution_program: &ExecutionProgram,
        id: &str,
        target: Option<&ExecutionTarget>,
    ) -> Result<(bool, Option<String>, Option<std::path::PathBuf>), SubmitWorkspaceSetupFailure>
    {
        let mut created_execution_workspace = false;
        let mut working_tree_backend: Option<String> = None;
        let working_tree: Option<std::path::PathBuf> = if execution_program
            .summary
            .worktree_isolated
        {
            if let Some(provider) = self.workspace_provider.as_ref() {
                let key = ExecutionWorkspaceKey::execution(execution_id);
                // The admission chokepoint refused an isolated invocation
                // without a frozen target, so this is present.
                let Some(target) = target else {
                    return Err(SubmitWorkspaceSetupFailure {
                        created_execution_workspace,
                        error: ExecutorError::worktree(
                            WorktreeFailure::Internal,
                            format!(
                                "isolated execution {execution_id} was admitted without a frozen \
                                 target"
                            ),
                        ),
                    });
                };
                let handle = provider.create_workspace(&key, target).map_err(|error| {
                    SubmitWorkspaceSetupFailure {
                        created_execution_workspace,
                        error: ExecutorError::worktree(
                            WorktreeFailure::Internal,
                            error.to_string(),
                        ),
                    }
                })?;
                created_execution_workspace = true;
                working_tree_backend = Some(provider.backend().as_str().to_string());
                info!(
                    run_id = %id,
                    worktree = %handle.path.display(),
                    backend = %provider.backend().as_str(),
                    "workspace_provider: per-execution workspace created"
                );
                // The `oci` admission repository census
                // runs on the handle of the workspace JUST created, before
                // `Running` authorization, before a stage dispatches, and
                // before a token is spent. Only an isolated program asks
                // it — a non-isolated program has no workspace to census.
                {
                    if let Err(error) = provider.refuse_unsupported_repository_features(&handle) {
                        return Err(SubmitWorkspaceSetupFailure {
                            created_execution_workspace,
                            error: ExecutorError::worktree(
                                WorktreeFailure::Internal,
                                error.to_string(),
                            ),
                        });
                    }
                    // Immediately after the census: the
                    // committed base tree of the workspace JUST admitted
                    // becomes the execution's durable /work head — what every
                    // capsule stage maps, instead of a per-attempt scratch
                    // walk. Same failure shape as the census: the workspace
                    // exists and is torn down through the durable-failure
                    // ordering either way.
                    if let Err(error) =
                        self.publish_committed_base_head(execution_id, provider, &handle, target)
                    {
                        return Err(SubmitWorkspaceSetupFailure {
                            created_execution_workspace,
                            error: ExecutorError::worktree(
                                WorktreeFailure::Internal,
                                error.to_string(),
                            ),
                        });
                    }
                    // Immediately after the base head:
                    // a program with an agent stage owes the execution's
                    // git view — the history artifact its agent capsules'
                    // /work repositories are materialized from. Same
                    // failure shape as the head's: the workspace exists and
                    // is torn down through the durable-failure ordering
                    // either way.
                    if Self::program_has_agent_stage(execution_program)
                        && let Err(error) =
                            self.publish_execution_git_view(execution_id, provider, &handle, target)
                    {
                        return Err(SubmitWorkspaceSetupFailure {
                            created_execution_workspace,
                            error: ExecutorError::worktree(
                                WorktreeFailure::Internal,
                                error.to_string(),
                            ),
                        });
                    }
                }
                Some(handle.path)
            } else {
                return Err(SubmitWorkspaceSetupFailure {
                    created_execution_workspace,
                    error: ExecutorError::worktree(
                        WorktreeFailure::Unavailable,
                        "workflow declares worktree_isolated = true but no workspace provider \
                         is attached to the executor; refusing to dispatch stages in the \
                         operator working tree"
                            .to_string(),
                    ),
                });
            }
        } else {
            // The non-isolated half: under `oci` the canonical EMPTY tree
            // IS the durable /work head every capsule maps — nothing
            // legitimately populates a scratch dir before admission, so
            // there is no admission walk and no per-execution scratch
            // dir. Seeded here before
            // `Running` authorization, and re-driven convergently by
            // `ensure_admitting_workspace` when a crash lands inside its
            // publish-before-record window.
            if let Err(error) = self.publish_scratch_seed_head(execution_id) {
                return Err(SubmitWorkspaceSetupFailure {
                    created_execution_workspace,
                    error: ExecutorError::worktree(WorktreeFailure::Internal, error.to_string()),
                });
            }
            None
        };
        Ok((
            created_execution_workspace,
            working_tree_backend,
            working_tree,
        ))
    }

    pub(super) fn attach_stores_to_submit_runner(
        &self,
        mut runner: WorkflowRunner,
        execution_id: Ulid,
        execution_program: &ExecutionProgram,
        working_tree: Option<std::path::PathBuf>,
        working_tree_backend: Option<String>,
    ) -> WorkflowRunner {
        if let Some(store) = self.cache_store.as_ref() {
            runner = runner.with_cache_store(Arc::clone(store));
        }
        if let Some(store) = self.memory_store.as_ref() {
            runner = runner.with_memory_store(Arc::clone(store));
            // Thread this execution's entitled memory scope into the read
            // visibility window. `Global` (every shipped pack) yields the `[Global]` window, whose
            // read set is identical to a flat unscoped read since every object is `Global`-scoped.
            runner = runner.with_memory_scope(execution_program.memory_scope.clone());
            // Close-the-loop hook — only when the program declares
            // writebacks (otherwise the hook would be an inert per-iteration
            // ledger scan).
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
        if let Some(p) = working_tree.as_ref() {
            runner = runner.with_working_tree(p.clone());
        }
        if let Some(backend) = working_tree_backend {
            runner = runner.with_candidate_binding_backend(backend);
        }
        // The `/work` apply driver's provider — attached
        // wherever an isolated workspace exists so the runner can apply a
        // recorded delta to the candidate at the main.
        if working_tree.is_some()
            && let Some(provider) = self.workspace_provider.as_ref()
        {
            runner = runner
                .with_workspace_provider(Arc::clone(provider))
                .with_forge(self.forge.clone());
        }
        // Attach the child-execution spawner so a subworkflow stage can launch
        // its child workflow execution. `None` (child spawning never installed)
        // leaves the runner spawner-less — a subworkflow stage then errors
        // cleanly, and a non-subworkflow workflow is unaffected. The `oci`
        // divert's `Invoke` arm starts a subworkflow child through this seam.
        if let Some(invoker) = self.child_invoker() {
            runner = runner.with_child_invoker(invoker);
        }
        runner = runner.with_optional_eval_child_program(self.eval_child_program.clone());
        // The opt-in rerun-and-compare repeatability gate's operator
        // surface — `KATA_RERUN_REPEATABILITY=1` flips it on for a live run. Unset
        // (the default) leaves every dispatch/cache path byte-identical.
        runner = runner.with_rerun_repeatability_from_env();
        runner
    }

    pub(super) async fn run_submitted_workflow_task(
        runner: WorkflowRunner,
        execution_id: Ulid,
        bg_id: String,
        workflow_name: String,
        // The DISPATCHER, not the bare ledger — see
        // [`Self::run_resumed_workflow_task`]'s twin argument.
        dispatcher: Arc<Dispatcher>,
        memory_store_for_task: Option<Arc<SqliteNativeMemoryStore>>,
        execution_program_for_memory: ExecutionProgram,
        workspace_provider_for_task: Option<Arc<dyn ExecutionWorkspaceProvider>>,
        execution_lifecycle: ExecutionLifecycleFace,
        active_residency: Arc<ActiveExecutionResidency>,
        // As [`Self::run_resumed_workflow_task`]'s twin argument.
        executor: Option<Weak<WorkflowExecutor>>,
    ) -> Result<(), String> {
        let ledger = Arc::clone(dispatcher.ledger());
        let started = std::time::Instant::now();
        info!(run_id = %bg_id, workflow = %workflow_name, "workflow execution task started");
        let mut run_result = runner.run().await;
        if let Some(reason) = detached_for_restart_recovery(&run_result) {
            info!(
                run_id = %bg_id,
                workflow = %workflow_name,
                %reason,
                "workflow execution task detached for restart recovery"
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
        let lifecycle_outcome =
            terminal_lifecycle_for_run(&dispatcher, execution_id, run_result.is_ok(), "workflow")?;
        let terminal_reason = ExecutionTerminalReason::new(
            terminal_reason_code(lifecycle_outcome),
            run_result
                .as_ref()
                .map_or_else(std::string::ToString::to_string, |_| {
                    "workflow completed".to_string()
                }),
        );
        let standing = execution_lifecycle
            .begin_terminalization_adopting_cancel(
                execution_id,
                lifecycle_outcome,
                &terminal_reason,
            )
            .map_err(|error| {
                format!("failed to durably decide workflow outcome {lifecycle_outcome:?}: {error}")
            })?;
        adopt_a_latched_cancel(execution_id, &terminal_reason, &standing, &mut run_result);
        cancel_invoked_children_at_terminal_intent(executor.as_ref(), execution_id).await;
        let mut terminal_failures = Vec::new();
        match run_result {
            Ok(_) => {
                info!(run_id = %bg_id, "workflow execution completed");
                // Workflow outcome counter. Emitted on
                // the happy path only; the Err arm below records
                // the failed variant after its own durable-error
                // persistence.
                metrics::counter!(
                    "kata_workflow_executions_total",
                    "status" => "success",
                )
                .increment(1);
                if let Some(provider) = workspace_provider_for_task.as_ref()
                    && let Err(error) = Self::park_unjudged_candidate_at_closeout(
                        execution_lifecycle.db(),
                        &ledger,
                        execution_id,
                        &execution_program_for_memory,
                        provider,
                    )
                {
                    terminal_failures.push(format!("unjudged loop candidate park: {error}"));
                    warn!(
                        run_id = %bg_id,
                        %error,
                        "workspace_provider: failed to park a loop's unjudged candidate; \
                         preserving the live workspace and Terminalizing lifecycle for restart \
                         recovery"
                    );
                }
            }
            Err(e) => {
                error!(run_id = %bg_id, error = %e, "workflow execution failed");
                metrics::counter!(
                    "kata_workflow_executions_total",
                    "status" => "failed",
                )
                .increment(1);
                // Persist pre-dispatch failures durably as a
                // synthetic `Failed` stage under the `__workflow__`
                // sentinel stage name. A process-local record would
                // lose the error on a main restart and re-report
                // `status: pending` forever. With the synthetic stage
                // durable,
                // `execution_record_from_assignments_with_program_and_evidence`
                // promotes the execution to `Failed` with the captured
                // error string — and a fresh `WorkflowExecutor` over
                // the same durable state reads it back unchanged.
                //
                // Always persist a workflow-level failure when
                // `run()` returns Err, even when stages already
                // transitioned: every ledger entry can be
                // Completed (a loop's retry succeeded while the
                // orchestrator's tracking diverged from the
                // ledger), and then the aggregator would silently
                // report `Completed` even though the runner
                // surfaced an error.
                // Persisting unconditionally means the synthetic
                // `__workflow__` Failed entry sits alongside the
                // real stage entries and the aggregator promotes
                // the run to `Failed` with the runner's error
                // message in `ExecutionRecord.error`. Skipped only
                // when a real assignment is already Failed (the
                // existing aggregation captures that path).
                // The AUTHORITY chain, with the same fail-SAFE
                // polarity as `run_resumed_workflow_task`'s twin — see there.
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
                        "failed to persist workflow-level failure into ledger; \
                         GET /executions/{} may report a misleading status",
                        bg_id
                    );
                    false
                } else {
                    true
                };
                // Preserve failed isolated candidates before tearing down
                // the per-execution worktree: failed runs get a durable `parked/<execution_id>`
                // branch for operator replay/recovery instead of losing dirty worktree state.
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
                            "failed to reconcile abandoned main attempts; preserving \
                             Terminalizing lifecycle for restart recovery"
                        );
                    }
                    let key = ExecutionWorkspaceKey::execution(execution_id);
                    let workspace_exists = match provider.lookup_workspace(&key) {
                        Ok(Some(_)) => true,
                        Ok(None) => false,
                        Err(lookup_error) => {
                            terminal_failures.push(format!("workspace inspection: {lookup_error}"));
                            warn!(
                                run_id = %bg_id,
                                error = %lookup_error,
                                "workspace_provider: failed to inspect failed-run workspace; lifecycle remains Terminalizing"
                            );
                            false
                        }
                    };
                    if workspace_exists {
                        match Self::park_candidate_at_closeout(
                            execution_lifecycle.db(),
                            &ledger,
                            execution_id,
                            provider,
                            &key,
                        ) {
                            Ok(CloseoutPark::Parked(candidate)) => {
                                info!(
                                    run_id = %bg_id,
                                    parked_ref = %candidate.ref_name,
                                    commit = %candidate.commit_sha,
                                    "worktree_isolation: parked failed execution candidate"
                                );
                                if let Err(evidence_err) = persist_parked_candidate_evidence(
                                    &ledger,
                                    execution_id,
                                    &candidate,
                                    true,
                                ) {
                                    terminal_failures
                                        .push(format!("parked candidate evidence: {evidence_err}"));
                                    warn!(
                                        run_id = %bg_id,
                                        error = %evidence_err,
                                        "worktree_isolation: failed to persist parked-candidate evidence"
                                    );
                                }
                            }
                            // A named closeout-park refusal is the
                            // closeout's recorded OUTCOME, not a failure — a
                            // foreign edit or an occupied parked ref never
                            // resolves, so counting it wedges Terminalizing
                            // forever.
                            Ok(CloseoutPark::Refused) => {}
                            Err(park_err) => {
                                terminal_failures
                                    .push(format!("candidate preservation: {park_err}"));
                                warn!(
                                    run_id = %bg_id,
                                    error = %park_err,
                                    "workspace_provider: failed to park candidate; preserving the \
                                     live workspace and Terminalizing lifecycle for restart recovery"
                                );
                            }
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
                .map_err(|error| format!("failed to finish workflow lifecycle: {error}"))
        } else {
            let error = format!(
                "required workflow closeout did not persist; lifecycle remains Terminalizing: {}",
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
