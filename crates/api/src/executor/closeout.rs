//! Terminal closeout: parking a candidate at closeout (including an unjudged loop
//! candidate) and repairing an execution a crash left `Terminalizing`.

#[allow(clippy::wildcard_imports)]
use super::*;

impl WorkflowExecutor {
    /// The name of a `park_workspace_recorded` refusal that is one of the
    /// closeout park's named answers — the oci preservation fence's
    /// `oci_candidate_diverged` / `oci_candidate_disk_diverged`,
    /// `parked_ref_occupied` (a `parked/<exec>` naming another commit than
    /// the candidate, such as a landing's revalidation park, is kept rather
    /// than overwritten), or `repository_torn` (the workspace's `@` or the
    /// commit to park is a commit the repository's store lost after its
    /// barrier, so there is no candidate left to park) — or `None` for any
    /// other error. Those answers are
    /// PERMANENT: the foreign on-disk edit, the moved `@`, the standing ref or
    /// the lost commit is exactly what the refusal exists for, and no retry
    /// removes it — so a
    /// closeout that counted the refusal as a terminalization failure would
    /// wedge `Terminalizing` forever (a promote-gate refusal carrying a foreign
    /// write would lose the whole authority to `lost live authority`). Each
    /// refusal keeps the workspace standing for operator inspection, so the
    /// closeout's outcome is "preserved, unparked, by name", recorded on the
    /// execution as its `closeout_park_refusal`.
    fn named_closeout_park_refusal(error: &kata_types::error::KataError) -> Option<&'static str> {
        let text = error.to_string();
        [
            kata_effects_contract::OCI_CANDIDATE_DIVERGED,
            kata_effects_contract::OCI_CANDIDATE_DISK_DIVERGED,
            kata_effects_contract::PARKED_REF_OCCUPIED,
            kata_effects_contract::REPOSITORY_TORN,
        ]
        .into_iter()
        .find(|name| text.contains(name))
    }

    /// Park an execution's candidate at terminal closeout: the parked ref names the RECORDED
    /// candidate the root head row carries (`candidate_commit_id`), behind the provider's
    /// `oci_candidate_diverged`/`oci_candidate_disk_diverged` fence — a workspace whose `@` moved
    /// or whose disk holds foreign edits parks nothing and is left standing — and never over a
    /// `parked/<exec>` it did not write (`parked_ref_occupied`: the ref names a commit other
    /// than the settled candidate; the ref and the workspace are both left as they stand).
    ///
    /// A named refusal (`named_closeout_park_refusal`) is the closeout's answer,
    /// `CloseoutPark::Refused`, once it is recorded on the execution
    /// (`persist_closeout_park_refusal_evidence`) — before the caller publishes the
    /// terminal lifecycle. A recorded refusal is the answer for good: a closeout
    /// repaired after a crash that followed the record reads it
    /// (`recorded_closeout_park_refusal`) and answers `Refused` without asking the
    /// park again. The refusal itself changes nothing, so a crash BEFORE its
    /// record is repaired by asking again, and over an unchanged repository the
    /// repair gets the same refusal and records it.
    ///
    /// # Errors
    ///
    /// `Internal` when an isolated `oci` execution has no recorded head (every
    /// one seeds it at admission — an absent row is the admission bug
    /// `work_tree_head_unrecorded`), the precondition's refused set, the
    /// provider's park failures other than a named refusal, and a failed append
    /// of the refusal's record.
    pub(super) fn park_candidate_at_closeout(
        db: &std::sync::Arc<kata_core::OperationalDb>,
        ledger: &kata_core::InFlightLedger,
        execution_id: Ulid,
        provider: &Arc<dyn kata_effects_contract::ExecutionWorkspaceProvider>,
        key: &ExecutionWorkspaceKey,
    ) -> KataResult<CloseoutPark> {
        if recorded_closeout_park_refusal(ledger, execution_id).is_some() {
            return Ok(CloseoutPark::Refused);
        }
        let head = db.execution_work_tree_head(execution_id)?.ok_or_else(|| {
            KataError::Internal(format!(
                "oci closeout park for execution {execution_id}: no recorded /work head — \
                     every isolated oci execution records one at admission, so an absent row \
                     is the admission bug work_tree_head_unrecorded reaching closeout"
            ))
        })?;
        let error = match provider.park_workspace_recorded(key, None, &head.candidate_commit_id) {
            Ok(candidate) => return Ok(CloseoutPark::Parked(Box::new(candidate))),
            Err(error) => error,
        };
        let Some(refusal) = Self::named_closeout_park_refusal(&error) else {
            return Err(error);
        };
        persist_closeout_park_refusal_evidence(
            ledger,
            execution_id,
            kata_types::execution::CloseoutParkRefusal {
                refusal: refusal.to_owned(),
                parked_ref: provider.parked_ref_name(key, None),
                message: error.to_string(),
            },
        )?;
        warn!(
            run_id = %execution_id,
            %error,
            "workspace_provider: the closeout park was refused by name and the refusal is \
             recorded on the execution — the workspace stands for inspection and the run closes \
             out unparked"
        );
        Ok(CloseoutPark::Refused)
    }

    /// Whether the run ends on a candidate one of its review loops left
    /// unjudged: a loop whose accepted expansion record is an `accept`
    /// exhaustion whose last iteration's gate never classified
    /// ([`ExpansionRecord::is_unjudged_accept_exhaustion`]) AND after which no
    /// downstream stage minted an attempt (`loop_candidate_ends_the_run`). Both
    /// halves are read off durable rows — the accepted `#op/` outcomes and the
    /// execution's attempts — so a closeout repaired after a crash asks the same
    /// question the live closeout asked.
    ///
    /// # Errors
    ///
    /// A plane read failure, an accepted loop outcome that is not an expansion
    /// record, or a loop coordinate the checked program does not carry.
    ///
    /// [`ExpansionRecord::is_unjudged_accept_exhaustion`]:
    ///     kata_program::execution_program::expansion::ExpansionRecord::is_unjudged_accept_exhaustion
    fn ends_on_unjudged_loop_candidate(
        db: &kata_core::OperationalDb,
        execution_id: Ulid,
        program: &ExecutionProgram,
    ) -> KataResult<bool> {
        let mut unjudged = Vec::new();
        for (path, output) in db.accepted_program_operation_outputs(execution_id)? {
            let Some(kata_program::execution_program::ProgramOperationAt::Expansion(
                kata_program::execution_program::ExpansionKind::ReviewLoop(index),
            )) = kata_program::execution_program::program_operation_at(program, &path)
            else {
                continue;
            };
            let record =
                kata_program::execution_program::expansion::ExpansionRecord::from_output(&output)
                    .map_err(|error| {
                    KataError::Storage(format!(
                        "the accepted outcome of loop {} of execution {execution_id} is not \
                             an expansion record: {error}",
                        path.program_operation_stage_id()
                    ))
                })?;
            if record.is_unjudged_accept_exhaustion() {
                let review_loop = program.review_loops.get(index).ok_or_else(|| {
                    KataError::Internal(format!(
                        "execution {execution_id}: loop coordinate {index} names no review \
                         loop of its checked program"
                    ))
                })?;
                unjudged.push(review_loop);
            }
        }
        if unjudged.is_empty() {
            return Ok(false);
        }
        let attempted: std::collections::BTreeSet<String> = db
            .attempts_for_execution(execution_id)?
            .into_iter()
            .map(|attempt| attempt.row.stage_id)
            .collect();
        Ok(unjudged.into_iter().any(|review_loop| {
            loop_candidate::loop_candidate_ends_the_run(&program.edges, review_loop, &attempted)
        }))
    }

    /// The closeout a COMPLETED isolated run owes the candidate a loop left
    /// unjudged: park it under `parked/<execution-id>` and record the parked
    /// candidate, exactly as a failed run's closeout does.
    ///
    /// A loop that exhausted under `accept` with no report judging its last
    /// candidate routes nothing (every arm of a route on its gate is skipped),
    /// so neither an approve arm nor a park arm ever saw that candidate. Left as
    /// the live workspace of a completed run it would read as a successful
    /// candidate an operator may promote; parked, it is visible and lands
    /// nowhere. Nothing is owed — `Ok(())` — for a run that is not isolated,
    /// whose loops all ended judged, or that moved past every unjudged loop (a
    /// stage downstream of it minted an attempt, so the workspace the run ends
    /// with is not that loop's candidate: `ends_on_unjudged_loop_candidate`).
    ///
    /// A named refusal of the park — the provider's preservation fence, or
    /// `parked_ref_occupied` over a `parked/<execution-id>` naming another
    /// commit — is the closeout's answer, recorded on the execution, as for a
    /// failed run (`park_candidate_at_closeout`): the workspace stands for
    /// inspection.
    /// In the occupied case that leaves exactly the live workspace of a
    /// completed run this closeout exists to avoid; it is not overwritten
    /// because the standing ref is evidence the closeout did not write, and an
    /// operator parks the candidate under a label. A workspace already gone with the
    /// deterministic `parked/<execution-id>` ref present is the crash window
    /// between the park and its evidence, reconciled by recording the evidence.
    ///
    /// # Errors
    ///
    /// A plane read failure, a provider failure other than a named refusal,
    /// or a failed evidence write — each keeps the lifecycle
    /// `Terminalizing` for the repair to retry.
    pub(super) fn park_unjudged_candidate_at_closeout(
        db: &std::sync::Arc<kata_core::OperationalDb>,
        ledger: &kata_core::InFlightLedger,
        execution_id: Ulid,
        program: &ExecutionProgram,
        provider: &Arc<dyn kata_effects_contract::ExecutionWorkspaceProvider>,
    ) -> KataResult<()> {
        if !program.summary.worktree_isolated
            || !Self::ends_on_unjudged_loop_candidate(db, execution_id, program)?
        {
            return Ok(());
        }
        let key = ExecutionWorkspaceKey::execution(execution_id);
        let candidate = if provider.lookup_workspace(&key)?.is_some() {
            match Self::park_candidate_at_closeout(db, ledger, execution_id, provider, &key)? {
                CloseoutPark::Parked(candidate) => *candidate,
                CloseoutPark::Refused => return Ok(()),
            }
        } else if recorded_closeout_park_refusal(ledger, execution_id).is_some() {
            // The closeout already answered with a refusal: the standing
            // `parked/<exec>` is the ref it refused to overwrite, never its park.
            return Ok(());
        } else {
            let ref_name = parked_ref_name_for_label(execution_id, None);
            match provider.lookup_parked_workspace(&key, &ref_name)? {
                // An explicit park already recorded this ref: it is the
                // run's park, not the closeout's.
                Some(candidate)
                    if recorded_parked_candidate_binds(ledger, execution_id, &candidate) =>
                {
                    return Ok(());
                }
                Some(candidate) => candidate,
                None => return Ok(()),
            }
        };
        info!(
            run_id = %execution_id,
            parked_ref = %candidate.ref_name,
            commit = %candidate.commit_sha,
            "worktree_isolation: parked the candidate a loop left unjudged"
        );
        persist_parked_candidate_evidence(ledger, execution_id, &candidate, true)
    }

    pub(super) fn repair_terminalizing_execution(
        &self,
        execution_id: Ulid,
        execution_program: &ExecutionProgram,
        lifecycle: &ExecutionLifecycleRecord,
    ) -> Result<(), ExecutorError> {
        let outcome = lifecycle.terminal_outcome.ok_or_else(|| {
            ExecutorError::DurabilityFailed(format!(
                "Terminalizing execution {execution_id} has no terminal outcome"
            ))
        })?;
        let reason = lifecycle.terminal_reason.as_ref().ok_or_else(|| {
            ExecutorError::DurabilityFailed(format!(
                "Terminalizing execution {execution_id} has no terminal reason"
            ))
        })?;
        let cleanup_disposition = self
            .execution_lifecycle
            .cleanup_disposition(execution_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read cleanup obligation for Terminalizing execution {execution_id}: {error}"
                ))
            })?
            .ok_or_else(|| {
                ExecutorError::DurabilityFailed(format!(
                    "Terminalizing execution {execution_id} has no durable cleanup obligation"
                ))
            })?;

        // Validate outcome, reason code, and cleanup disposition BEFORE
        // reconciling any abandoned main-owned attempts, so undeclared or
        // unsupported closeout intents refuse without mutating anything.
        let setup_failure = match (outcome, reason.code.as_str()) {
            (
                ExecutionLifecycleState::Completed,
                "completed",
            )
            | (
                ExecutionLifecycleState::Failed,
                "failed" | "agent_run_failed",
            )
            // A CANCELLED execution finishes closeout on the SAME terms as a stage
            // failure. `cancel` asks every live attempt's worker to stop, so the
            // execution really ran and really was stopped: an ordinary terminal,
            // not a setup failure. Refusing it below would turn a SUCCESSFUL cancel
            // into an engine fatal, latching the execution in `Terminalizing`
            // forever.
            | (ExecutionLifecycleState::Cancelled, "cancelled") => false,
            (
                ExecutionLifecycleState::Failed,
                "submit_setup_failed",
            ) => true,
            // TimedOut still refuses, and that is not an oversight. A stage
            // timeout drops the call future without ever ASKING the worker to
            // stop, so there is nothing for a worker to acknowledge — the
            // acknowledgement plane (`attempt_stop_requests`) records answers to
            // asks, and this path issues none. A timed-out execution's worker
            // really may still be running, which is what this refuses on; the
            // agent-run timeout refusal names the same gap.
            (ExecutionLifecycleState::Cancelled | ExecutionLifecycleState::TimedOut, _) => {
                return Err(ExecutorError::DurabilityFailed(format!(
                    "Terminalizing execution {execution_id} has {outcome:?} intent by reason code {:?}, which asks no worker to stop and so can be acknowledged by none; refusing destructive closeout",
                    reason.code
                )));
            }
            _ => {
                return Err(ExecutorError::DurabilityFailed(format!(
                    "Terminalizing execution {execution_id} has unsupported closeout reason code {:?} for outcome {outcome:?}",
                    reason.code
                )));
            }
        };
        let expected_disposition = if setup_failure {
            CleanupDisposition::RemoveSubmitSetupWorkspace
        } else {
            match outcome {
                ExecutionLifecycleState::Completed => {
                    CleanupDisposition::PreserveSuccessfulCandidate
                }
                ExecutionLifecycleState::Failed | ExecutionLifecycleState::Cancelled => {
                    CleanupDisposition::ParkFailedOrCancelledCandidate
                }
                ExecutionLifecycleState::Admitting
                | ExecutionLifecycleState::Running
                | ExecutionLifecycleState::Terminalizing
                | ExecutionLifecycleState::TimedOut => CleanupDisposition::ConvergeAbsent,
            }
        };
        if cleanup_disposition != expected_disposition {
            return Err(ExecutorError::DurabilityFailed(format!(
                "Terminalizing execution {execution_id} cleanup disposition {cleanup_disposition:?} disagrees with outcome {outcome:?} and reason {:?}",
                reason.code
            )));
        }

        // WHICH CLOSEOUTS OWE THE WORKSPACE REPAIR, decided by an exhaustive
        // `match` rather than `outcome == Failed`.
        //
        // A crash in the Terminalizing window of a cancelled isolated execution
        // arrives here as `Cancelled`, and it owes the same park and evidence as
        // a failed one: an `== Failed` test would leave the live candidate workspace
        // checked out and unparked, with no parked-candidate evidence for an
        // operator to replay from. The exhaustive `match` makes every new
        // terminal outcome answer this question explicitly.
        let closes_out_a_run_that_started = match outcome {
            // Both ran and both ended without producing the run's output, which
            // is the only property the block below depends on.
            ExecutionLifecycleState::Failed | ExecutionLifecycleState::Cancelled => true,
            // A completion parks nothing HERE — its candidate is promoted, not
            // reclaimed; the one completed candidate that is parked, a loop's
            // unjudged one, is the `park_unjudged_candidate_at_closeout` step
            // after this block — and the remaining four cannot reach this point at all:
            // `TimedOut` is refused by the `setup_failure` match above, and the
            // other three are not terminal intents, so a Terminalizing row cannot
            // hold one. They share an arm because `clippy::match_same_arms` is
            // right that one body cannot carry two reasons; what matters is that
            // every state is SPELLED, so a new lifecycle state lands here as a
            // build error rather than defaulting silently to "no repair".
            ExecutionLifecycleState::Completed
            | ExecutionLifecycleState::TimedOut
            | ExecutionLifecycleState::Admitting
            | ExecutionLifecycleState::Running
            | ExecutionLifecycleState::Terminalizing => false,
        };

        // Reconcile abandoned main-owned `WorkApply`, `WorkspaceEffect`, and
        // `Expansion` attempts BEFORE `chain_terminal_witness` and closeout
        // parking — strictly when NO non-terminal worker (or corrupt) attempt
        // remains on the execution. A live worker capsule attempt is NEVER
        // masked: `has_non_terminal_worker_or_corrupt_attempt` leaves it alone
        // and `chain_terminal_witness` below fails closed as always.
        if closes_out_a_run_that_started
            && !setup_failure
            && !self
                .dispatcher
                .has_non_terminal_worker_or_corrupt_attempt(execution_id)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "read worker attempt authority for Terminalizing execution {execution_id}: {error}"
                    ))
                })?
        {
            self.dispatcher
                .reconcile_abandoned_main_work_for_terminalizing(
                    execution_id,
                    execution_program,
                    self.workspace_provider.as_ref(),
                    self.cache_store.as_ref().map(|store| store.cas()),
                )
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "reconcile abandoned main attempts for Terminalizing execution {execution_id}: {error}"
                    ))
                })?;
        }

        // Lifecycle and assignment state currently live in separate durable
        // stores, so this is deliberately a read-side recovery invariant, not
        // a cross-store atomicity claim. The startup fence rejects worker
        // authority frames and dispatch/sweeps while this indexed
        // O(assignments-for-execution) check and closeout run. A terminal
        // lifecycle may not become authoritative while any stage still has
        // non-terminal assignment authority: that contradiction must retain
        // Terminalizing and force a clean restart/repair instead of opening
        // readiness with two incompatible answers.
        // The non-terminal witness comes from the AUTHORITY chain,
        // whose `ChainStageState::is_terminal` delegates to the SAME
        // `ATTEMPT_TERMINAL_STATES` the chain's terminal latch reads — one
        // classification of "finished", not a second one.
        //
        // The per-ROW polarity is right — an absent STATE is not terminal — but it
        // says nothing about the empty SET: `.find(|s| !s.is_terminal())` over NO
        // rows answers `None`, so a chain that holds no stage for the execution
        // would silently satisfy the very contradiction check that exists to catch
        // it. Hence
        // [`ChainTerminalWitness`], whose third answer keeps "I cannot witness"
        // apart from "there is nothing to witness".
        match chain_terminal_witness(&self.dispatcher, execution_id).map_err(|error| {
            ExecutorError::DurabilityFailed(format!(
                "read the authority chain's stage history for Terminalizing execution {execution_id}: {error}"
            ))
        })? {
            ChainTerminalWitness::AllTerminal => {}
            ChainTerminalWitness::NonTerminal {
                assignment_id,
                state,
            } => {
                return Err(ExecutorError::DurabilityFailed(format!(
                    "Terminalizing execution {execution_id} cannot finish {outcome:?} closeout while assignment {assignment_id} remains non-terminal ({state:?})"
                )));
            }
            ChainTerminalWitness::NoHistory => {
                if !matches!(
                    outcome,
                    ExecutionLifecycleState::Failed | ExecutionLifecycleState::Cancelled
                ) {
                    return Err(ExecutorError::DurabilityFailed(format!(
                        "Terminalizing execution {execution_id} cannot finish {outcome:?} closeout: \
                         the authority chain holds NO stage for it, so no plane witnesses that its \
                         stages reached a terminal state; an absent stage history is not a terminal \
                         one. Repair the execution's attempt chain (or roll the data dir back to a \
                         verified recovery generation) and start the main again; no lifecycle outcome \
                         was inferred"
                    )));
                }
            }
        }
        if closes_out_a_run_that_started {
            // The SENTINEL repair stays `Failed`-only, and that is not an
            // oversight: `execution_has_real_stage_that_ended_without_completing`
            // already counts a `cancelled` stage, so a cancelled execution always
            // answers `true` here and the sentinel would never be written anyway; a
            // cancel with NO chain history (a cancel-latched root or child that claimed
            // nothing, the one `cancelled` shape `ChainTerminalWitness::NoHistory` and the
            // reason match admit beside `Failed`) has no failure to record.
            if outcome == ExecutionLifecycleState::Failed
                && !execution_has_real_stage_that_ended_without_completing(&self.dispatcher, execution_id)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "read the authority chain's failure history for Terminalizing execution {execution_id}: {error}"
                    ))
                })?
            {
                persist_workflow_level_failure_for_program(
                    &self.dispatcher,
                    execution_id,
                    execution_program,
                    &reason.message,
                )
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "repair failure evidence for Terminalizing execution {execution_id}: {error}"
                    ))
                })?;
            }

            if execution_program.summary.worktree_isolated {
                let provider = self.workspace_provider.as_ref().ok_or_else(|| {
                    ExecutorError::worktree(WorktreeFailure::Unavailable, format!(
                        "Terminalizing isolated execution {execution_id} cannot close out: no workspace provider is configured"
                    ))
                })?;
                let key = ExecutionWorkspaceKey::execution(execution_id);
                let live = provider.lookup_workspace(&key).map_err(|error| {
                    ExecutorError::worktree(
                        WorktreeFailure::Internal,
                        format!(
                            "inspect Terminalizing workspace for execution {execution_id}: {error}"
                        ),
                    )
                })?;
                if setup_failure {
                    if live.is_some() {
                        provider.remove_workspace(&key).map_err(|error| {
                            ExecutorError::worktree(WorktreeFailure::Internal, format!(
                                "remove pre-dispatch failed workspace for execution {execution_id}: {error}"
                            ))
                        })?;
                    }
                } else {
                    let candidate = if live.is_some() {
                        match Self::park_candidate_at_closeout(
                            self.execution_lifecycle.db(),
                            self.dispatcher.ledger(),
                            execution_id,
                            provider,
                            &key,
                        ) {
                            Ok(CloseoutPark::Parked(candidate)) => Some(*candidate),
                            // A named closeout-park refusal is the
                            // closeout's recorded ANSWER, not a repair failure
                            // — see `named_closeout_park_refusal`.
                            Ok(CloseoutPark::Refused) => None,
                            Err(error) => {
                                return Err(ExecutorError::worktree(
                                    WorktreeFailure::Internal,
                                    format!(
                                        "park failed Terminalizing workspace for execution {execution_id}: {error}"
                                    ),
                                ));
                            }
                        }
                    } else if recorded_closeout_park_refusal(self.dispatcher.ledger(), execution_id)
                        .is_some()
                    {
                        // The closeout recorded its refusal and the workspace is
                        // gone since (the terminal reaper): the standing
                        // `parked/<exec>` is the ref it refused, never its park.
                        None
                    } else {
                        let ref_name = parked_ref_name_for_label(execution_id, None);
                        if let Some(candidate) = provider
                            .lookup_parked_workspace(&key, &ref_name)
                            .map_err(|error| {
                            ExecutorError::worktree(
                                WorktreeFailure::Internal,
                                format!(
                                    "inspect parked Terminalizing candidate for execution \
                                         {execution_id}: {error}"
                                ),
                            )
                        })? {
                            // A ref an explicit park already recorded is that
                            // park's evidence, kept as written.
                            (!recorded_parked_candidate_binds(
                                self.dispatcher.ledger(),
                                execution_id,
                                &candidate,
                            ))
                            .then_some(candidate)
                        } else {
                            // A completed `promote` (or `park`) effect already
                            // tore down the execution workspace before a later
                            // stage (e.g. `forge_export`) failed.
                            let torn_down = self
                                .dispatcher
                                .workspace_teardown(execution_id, provider)
                                .map_err(|error| {
                                    ExecutorError::worktree(
                                        WorktreeFailure::Internal,
                                        format!(
                                            "inspect workspace teardown for Terminalizing \
                                             execution {execution_id}: {error}"
                                        ),
                                    )
                                })?;
                            if matches!(
                                torn_down,
                                Some(
                                    kata_workflow::dispatcher::WorkspaceTeardown::Completed { .. }
                                )
                            ) {
                                None
                            } else {
                                return Err(ExecutorError::worktree(
                                    WorktreeFailure::Internal,
                                    format!(
                                        "failed Terminalizing isolated execution \
                                         {execution_id} has neither a live nor deterministic \
                                         parked candidate"
                                    ),
                                ));
                            }
                        }
                    };
                    if let Some(candidate) = candidate {
                        persist_parked_candidate_evidence(
                            self.dispatcher.ledger(),
                            execution_id,
                            &candidate,
                            true,
                        )
                        .map_err(|error| {
                            ExecutorError::DurabilityFailed(format!(
                                "repair parked-candidate evidence for Terminalizing execution {execution_id}: {error}"
                            ))
                        })?;
                    }
                }
            }
        }

        // A completion parks only the candidate a loop left unjudged — the same
        // closeout the live task runs, re-asked of the durable loop records.
        if outcome == ExecutionLifecycleState::Completed
            && !setup_failure
            && let Some(provider) = self.workspace_provider.as_ref()
        {
            Self::park_unjudged_candidate_at_closeout(
                self.execution_lifecycle.db(),
                self.dispatcher.ledger(),
                execution_id,
                execution_program,
                provider,
            )
            .map_err(|error| {
                ExecutorError::worktree(
                    WorktreeFailure::Internal,
                    format!(
                        "park the unjudged loop candidate of Terminalizing execution \
                     {execution_id}: {error}"
                    ),
                )
            })?;
        }

        release_terminal_target_pins(
            self.workspace_provider.as_ref(),
            &self.execution_lifecycle,
            execution_id,
        )
        .map_err(|detail| ExecutorError::worktree(WorktreeFailure::Internal, detail))?;
        self.execution_lifecycle
            .complete_cleanup(execution_id)
            .and_then(|()| {
                self.execution_lifecycle
                    .finish_terminalization(execution_id)
            })
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "finish recovered {outcome:?} terminalization for execution {execution_id}: {error}"
                ))
            })
    }
}

/// A terminal closeout park's answer.
pub(super) enum CloseoutPark {
    /// The candidate is parked at the returned ref (boxed: the refusal carries
    /// nothing).
    Parked(Box<ParkedWorkspace>),
    /// The park was refused by name, and the refusal is recorded on the
    /// execution: nothing was parked and the workspace stands.
    Refused,
}

/// The closeout park refusal recorded on `execution_id`, if any. It is the
/// closeout's answer for good: no closeout asks the park again beside it
/// (`park_candidate_at_closeout`), and neither the Terminalizing repair's nor
/// the unjudged-loop closeout's workspace-gone arm adopts the `parked/<exec>`
/// it names as the run's park; the operator default park adopts it only where
/// this execution's parked-candidate evidence binds it. (The record is written
/// only under a `Terminalizing` lifecycle, whose next boot runs the repair, so
/// the resumed failed-run closeout never meets one.)
pub(super) fn recorded_closeout_park_refusal(
    ledger: &kata_core::InFlightLedger,
    execution_id: Ulid,
) -> Option<kata_types::execution::CloseoutParkRefusal> {
    ledger
        .execution_evidence_records(execution_id)
        .into_iter()
        .find_map(|record| record.evidence.closeout_park_refusal)
}

/// Record a closeout's named park refusal on the execution, once (claim key
/// `terminal_closeout_park_refusal:v1`). A claim already taken whose row reads
/// back is success; a claim with no readable row is a storage failure.
fn persist_closeout_park_refusal_evidence(
    ledger: &kata_core::InFlightLedger,
    execution_id: Ulid,
    refusal: kata_types::execution::CloseoutParkRefusal,
) -> kata_types::error::KataResult<()> {
    let evidence = ExecutionEvidence {
        execution_program: None,
        closeout_park_refusal: Some(refusal),
        ..ExecutionEvidence::default()
    };
    if ledger
        .append_execution_evidence_claimed(
            execution_id,
            "terminal_closeout_park_refusal:v1",
            evidence,
        )?
        .is_some()
        || recorded_closeout_park_refusal(ledger, execution_id).is_some()
    {
        Ok(())
    } else {
        Err(KataError::Storage(format!(
            "closeout park refusal claim exists for execution {execution_id}, but no refusal \
             row is recorded"
        )))
    }
}
