//! Operator promotion and parking of an execution's candidate workspace, with
//! the lifecycle guards each door requires.

#[allow(clippy::wildcard_imports)]
use super::*;

impl WorkflowExecutor {
    /// The [`ExecutorError`] an operator promote's provider failure surfaces as —
    /// the ONE mapping the three operator promote doors (`promote` and the
    /// factory controller's promote application and its resume) share.
    ///
    /// Exactly a lowered `target_trunk_renamed` or `target_trunk_raced`
    /// [`TargetRefusal`] ([`TargetRefusal::lowered_in`]) — the landing ladder's
    /// refusal to land on a trunk resolved to a branch other than the one the
    /// execution froze (`run_landing_ladder`, its one raise site), and its
    /// fast-forward's refusal of a trunk a writer outside kata moved since the
    /// ladder read it (`promote_local_bookmark_ff_only_tagged`, its one raise
    /// site), each built as a `TargetRefusal` — becomes
    /// [`ExecutorError::TargetConflict`], a 409 / `conflict` on every face that
    /// carries the code. Every other failure is
    /// [`ExecutorError::WorktreeIsolation`] of kind [`WorktreeFailure::Internal`]:
    /// the provider reports no kind.
    ///
    /// The refusal stays a `KataError::Validation` on the wire between the
    /// provider and here because the run's own `promote` effect reads that class
    /// as a deterministic refusal (the workspace-effect dispatcher fails the
    /// attempt on it); a dedicated error class would move that path too.
    pub(crate) fn operator_promote_error(error: KataError) -> ExecutorError {
        [
            kata_types::target::TARGET_TRUNK_RENAMED,
            kata_types::target::TARGET_TRUNK_RACED,
        ]
        .into_iter()
        .find_map(|code| TargetRefusal::lowered_in(&error, code))
        .map_or_else(
            || ExecutorError::worktree(WorktreeFailure::Internal, error.to_string()),
            ExecutorError::TargetConflict,
        )
    }

    /// Operator-driven reconcile of an execution's pending forge exports —
    /// `kata run forge-reconcile`: each is driven now, every open intent's
    /// observer asked at once ([`Dispatcher::reconcile_forge_exports`]).
    ///
    /// # Errors
    ///
    /// [`ExecutorError::PolicyDenied`] for an execution that is not `Running`,
    /// or holds no pending `forge_export` (`forge_reconcile_nothing_pending`);
    /// [`ExecutorError::WorktreeIsolation`] — `Unavailable` with no workspace
    /// provider attached, `Internal` for every other failure of the drive.
    ///
    /// [`Dispatcher::reconcile_forge_exports`]: kata_workflow::dispatcher::Dispatcher::reconcile_forge_exports
    pub fn reconcile_forge_exports(
        &self,
        execution_id: Ulid,
    ) -> Result<Vec<kata_workflow::dispatcher::ForgeReconcile>, ExecutorError> {
        let _admission = self.enter_admission()?;
        self.require_running_lifecycle_for_dispatch(execution_id, "reconciling forge exports")?;
        let provider = self.workspace_provider.as_ref().ok_or_else(|| {
            ExecutorError::worktree(
                WorktreeFailure::Unavailable,
                "no workspace provider attached to this executor; a forge export's remote \
                 cannot be read on a stateless node"
                    .to_string(),
            )
        })?;
        self.dispatcher
            .reconcile_forge_exports(execution_id, Some(provider), self.forge.as_ref())
            .map_err(|error| match error {
                KataError::Validation(detail) => ExecutorError::PolicyDenied(detail),
                other => ExecutorError::worktree(WorktreeFailure::Internal, other.to_string()),
            })
    }

    /// Operator-driven promotion of a completed execution workspace.
    ///
    /// An id with no durable lifecycle record — no execution was admitted under
    /// it — is [`ExecutorError::ExecutionNotFound`]; an execution whose lifecycle
    /// is not `Completed`, or whose validation criteria do not hold, is
    /// [`ExecutorError::PolicyDenied`].
    pub fn promote(&self, execution_id: Ulid) -> Result<(), ExecutorError> {
        let _admission = self.enter_admission()?;
        self.require_completed_lifecycle_for_promotion(execution_id)?;
        self.require_validation_criteria_for_promotion(execution_id)?;
        let provider = self.workspace_provider.as_ref().ok_or_else(|| {
            ExecutorError::worktree(
                WorktreeFailure::Unavailable,
                "no workspace provider attached to this executor; \
                 promotion is unavailable on stateless nodes"
                    .to_string(),
            )
        })?;
        let candidate_tree =
            self.require_promotable_workspace_for_promotion(execution_id, provider.as_ref())?;
        let landing_branch = self.frozen_landing_branch(execution_id)?;
        provider
            .promote_workspace(
                &ExecutionWorkspaceKey::execution(execution_id),
                &candidate_tree,
                landing_branch.as_deref(),
            )
            .map_err(Self::operator_promote_error)?;
        Ok(())
    }

    /// The landable branch an operator promote must land on: the one the
    /// execution's FROZEN target names, read off the immutable invocation.
    ///
    /// `Ok(None)` for an execution whose invocation froze no target (it forks
    /// no isolated workspace, so the landing ladder asks no question).
    ///
    /// # Errors
    ///
    /// [`ExecutorError::InvalidTarget`] (`target_not_landable`) for a target with
    /// no landable branch — an unborn trunk's, or a pull request's — because
    /// landing it on whatever trunk resolves now would move a branch the run
    /// never targeted; [`ExecutorError::DurabilityFailed`] when the invocation
    /// cannot be read.
    pub(super) fn frozen_landing_branch(
        &self,
        execution_id: Ulid,
    ) -> Result<Option<String>, ExecutorError> {
        let target = self
            .execution_lifecycle
            .invocation(execution_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read the invocation of execution {execution_id} for its landable branch: \
                     {error}"
                ))
            })?
            .and_then(|stored| stored.invocation.target);
        let Some(target) = target else {
            return Ok(None);
        };
        target.branch.map(Some).ok_or_else(|| {
            ExecutorError::InvalidTarget(TargetRefusal::new(
                kata_types::target::TARGET_NOT_LANDABLE,
                format!(
                    "execution {execution_id}'s target `{}` has no landable branch, so it is not \
                     promoted",
                    target.spec
                ),
            ))
        })
    }

    /// Require durable top-level completion before any promotion policy or
    /// workspace mutation is attempted. Assignment unanimity is not workflow
    /// terminality: a Running workflow may be between materialized stages even
    /// when every extant assignment is complete.
    pub(super) fn require_completed_lifecycle_for_promotion(
        &self,
        execution_id: Ulid,
    ) -> Result<(), ExecutorError> {
        let lifecycle = self
            .execution_lifecycle
            .lifecycle(execution_id)
            .map_err(|error| {
                let error = ExecutorError::DurabilityFailed(format!(
                    "read authoritative lifecycle before promoting execution {execution_id}: {error}"
                ));
                self.report_fatal(format!(
                    "promotion lifecycle authority read failed: {error}"
                ));
                error
            })?;
        // No lifecycle record means no execution was admitted under this id:
        // it is absent, the class observe and approve give it, not a policy
        // refusal of an execution in the wrong state.
        let Some(lifecycle) = lifecycle else {
            return Err(ExecutorError::ExecutionNotFound(format!(
                "execution {execution_id} has no durable lifecycle record; there is no execution to promote"
            )));
        };
        match lifecycle.state {
            ExecutionLifecycleState::Completed => Ok(()),
            ExecutionLifecycleState::Admitting => Err(ExecutorError::PolicyDenied(format!(
                "execution {execution_id} is still Admitting; promotion requires authoritative lifecycle Completed"
            ))),
            ExecutionLifecycleState::Running => Err(ExecutorError::PolicyDenied(format!(
                "execution {execution_id} is still Running; promotion requires authoritative lifecycle Completed. Wait for workflow terminalization before promoting its workspace"
            ))),
            ExecutionLifecycleState::Terminalizing => Err(ExecutorError::PolicyDenied(format!(
                "execution {execution_id} is still Terminalizing; promotion requires completed closeout and authoritative lifecycle Completed"
            ))),
            ExecutionLifecycleState::Failed => Err(ExecutorError::PolicyDenied(format!(
                "execution {execution_id} has terminal lifecycle Failed; only a successfully Completed execution may be promoted"
            ))),
            ExecutionLifecycleState::Cancelled => Err(ExecutorError::PolicyDenied(format!(
                "execution {execution_id} has terminal lifecycle Cancelled; only a successfully Completed execution may be promoted"
            ))),
            ExecutionLifecycleState::TimedOut => Err(ExecutorError::PolicyDenied(format!(
                "execution {execution_id} has terminal lifecycle TimedOut; only a successfully Completed execution may be promoted"
            ))),
        }
    }

    /// Require the authoritative workflow lifecycle to remain Running before
    /// a control path can dispatch or re-dispatch an assignment. A stale
    /// AwaitingApproval ledger row is not authority to restart work after the
    /// workflow has terminalized.
    pub(super) fn require_running_lifecycle_for_dispatch(
        &self,
        execution_id: Ulid,
        action: &str,
    ) -> Result<(), ExecutorError> {
        let lifecycle = self
            .execution_lifecycle
            .lifecycle(execution_id)
            .map_err(|error| {
                let error = ExecutorError::DurabilityFailed(format!(
                    "read authoritative lifecycle before {action} for execution {execution_id}: {error}"
                ));
                self.report_fatal(format!(
                    "dispatch lifecycle authority read failed: {error}"
                ));
                error
            })?;
        let Some(lifecycle) = lifecycle else {
            return Err(ExecutorError::PolicyDenied(format!(
                "execution {execution_id} has no durable lifecycle record; {action} requires authoritative lifecycle Running"
            )));
        };
        if lifecycle.state == ExecutionLifecycleState::Running {
            return Ok(());
        }
        Err(ExecutorError::PolicyDenied(format!(
            "execution {execution_id} has authoritative lifecycle {:?}; {action} cannot dispatch after workflow terminalization",
            lifecycle.state
        )))
    }

    /// Require a durable terminal lifecycle — and, on EVERY terminal, a durable
    /// stop-ACK — before removing an execution's live candidate worktree.
    ///
    /// Assignment state is not workflow terminality, and a Running worker may
    /// still hold or mutate the candidate path. The lifecycle alone was never
    /// enough either, which is why this reads `attempt_stop_requests` rather than
    /// trusting the state: a cancel that reached a worker says nothing about
    /// whether the worker has finished acting on it.
    ///
    /// # THE EVIDENCE READ IS UNCONDITIONAL ACROSS THE TERMINALS
    ///
    /// [`Dispatcher::unacknowledged_attempt_stops`] is read on every terminal, so
    /// the safety of a destructive workspace reclaim does not rest on
    /// [`terminal_lifecycle_for_run`] having LABELLED the execution correctly. A
    /// safety gate whose evidence read is conditional on a label being right is a
    /// gate that any labelling bug — a prose discriminator that stops matching, a
    /// split terminal that never reaches the authority chain, a TOCTOU between a
    /// stop read and a retry decision — switches off.
    ///
    /// The question the gate asks is PHYSICAL — *may a worker still be writing to
    /// the candidate worktree?* — while the lifecycle is a summary of the
    /// WORKFLOW's outcome, not a statement about worker liveness. An outstanding
    /// stop means the same thing under `Failed` as under `Cancelled`, so it is
    /// read under both.
    ///
    /// # `Completed`/`Failed` WITH AN OUTSTANDING STOP IS A REAL STATE
    ///
    /// The reactor acknowledges a stop from the fenced worker's own terminal
    /// frame, keyed on `(attempt_id, lease_epoch)`. So "outstanding" AND "terminal
    /// lifecycle" together say, BY CONSTRUCTION: some generation kata told to stop
    /// never answered, and the execution reached its terminal by some OTHER route.
    /// A stop written after terminal input acceptance is one: it can remain
    /// unacknowledged even though the execution has terminalized, because
    /// terminality alone does not discharge a later stop. A worker whose host is
    /// gone is another state in which the acknowledging frame can NEVER arrive
    /// (`kata_core::operational::stop_ack::OperationalDb::discharge_stop` names it).
    ///
    /// Nothing in either has proved the workspace quiet.
    ///
    /// # The refusal is ACTIONABLE
    ///
    /// The exit is the stop discharge: `kata run discharge-stop`, the `discharge_stop`
    /// operation on every face, and `POST /ops/discharge_stop` record an
    /// attributed operator assertion that sets `acknowledged_at_ms`, after which
    /// this read empties and the park proceeds. An operator who knows the host is
    /// gone spends one attributed act; an operator who does not keeps a workspace
    /// that may still be being written to. Parking anyway tells them neither.
    ///
    /// # NAMED RESIDUE: this gate guards the OPERATOR door, not every park
    ///
    /// Its three callers are all operator-initiated —
    /// [`Self::park_candidate`], and the preview and apply halves of the `park`
    /// controller decision. The run tasks and the crash repair call
    /// `ExecutionWorkspaceProvider::park_workspace` DIRECTLY and reach none of this, which
    /// is deliberate (a run task parks to PRESERVE work, and refusing it would
    /// strand a live worktree rather than protect one) but means this gate
    /// narrows the window's blast radius rather than eliminating it.
    ///
    /// # FACT (2) STAYS ON ITS ARM, and the asymmetry is deliberate
    ///
    /// The in-flight-attempt conjunct below is NOT hoisted alongside the stop
    /// read. It has no discharge — nothing in this tree lets an operator assert
    /// that an unsettled attempt is dead — so widening it would manufacture
    /// refusals with no exit — a recourse nobody can invoke. See the
    /// `# NAMED RESIDUE` note on that branch.
    pub(super) fn require_terminal_lifecycle_for_parking(
        &self,
        execution_id: Ulid,
    ) -> Result<(), ExecutorError> {
        let lifecycle = self
            .execution_lifecycle
            .lifecycle(execution_id)
            .map_err(|error| {
                let error = ExecutorError::DurabilityFailed(format!(
                    "read authoritative lifecycle before parking execution {execution_id}: {error}"
                ));
                self.report_fatal(format!("parking lifecycle authority read failed: {error}"));
                error
            })?;
        let Some(lifecycle) = lifecycle else {
            return Err(ExecutorError::PolicyDenied(format!(
                "execution {execution_id} has no durable lifecycle record; candidate parking requires authoritative terminal lifecycle"
            )));
        };
        // THE NON-TERMINAL STATES REFUSE CATEGORICALLY, AND BEFORE THE EVIDENCE
        // READ. No stop-ACK could make a `Running` execution parkable, so reading
        // one here would be work whose answer is never consulted. This is also the
        // only place the widening below saves anything, which is why it is an
        // early return rather than a fourth arm.
        match lifecycle.state {
            ExecutionLifecycleState::Admitting
            | ExecutionLifecycleState::Running
            | ExecutionLifecycleState::Terminalizing => {
                return Err(ExecutorError::PolicyDenied(format!(
                    "execution {execution_id} has lifecycle {:?}; operator candidate parking is refused until authoritative terminal lifecycle so recovery does not lose its workspace",
                    lifecycle.state
                )));
            }
            ExecutionLifecycleState::Completed
            | ExecutionLifecycleState::Failed
            | ExecutionLifecycleState::Cancelled
            | ExecutionLifecycleState::TimedOut => {}
        }

        // FACT (1), READ ON EVERY TERMINAL. NO STOP IS OUTSTANDING: every stop
        // this execution asked for is acknowledged by the fenced worker's own
        // terminal frame — durable proof that no worker can still mutate the
        // workspace, which is the fact this gate exists to establish.
        //
        // It is NOT scoped to `Cancelled | TimedOut`. See this method's doc: a
        // read scoped by the lifecycle label is switched off by any labelling
        // bug, and the read is the gate.
        let outstanding = self
            .dispatcher
            .unacknowledged_attempt_stops(execution_id)
            .map_err(|error| {
                let error = ExecutorError::DurabilityFailed(format!(
                    "read outstanding worker stops before parking execution \
                     {execution_id}: {error}"
                ));
                self.report_fatal(format!("parking stop-ack read failed: {error}"));
                error
            })?;
        if !outstanding.is_empty() {
            // NAME them. A refusal an operator cannot act on is no recourse, so
            // the message carries the attempt,
            // the generation, the worker, and whether the stop even left the
            // main — which is the difference between a wedged worker and a
            // transport that never carried the frame. The EXIT is
            // `discharge_stop` on any face.
            let detail = outstanding
                .iter()
                .map(|stop| {
                    let delivery = if stop.delivered_at_ms.is_some() {
                        "delivered, unanswered"
                    } else {
                        "never delivered"
                    };
                    format!(
                        "attempt {} generation {} on worker {} ({delivery})",
                        stop.attempt_id, stop.lease_epoch, stop.worker_id
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            return Err(ExecutorError::PolicyDenied(format!(
                "execution {execution_id} has lifecycle {:?} and {} worker stop(s) that no \
                 worker has acknowledged, so candidate parking is refused — a worker that \
                 has not reported a terminal may still be mutating the workspace: {detail}",
                lifecycle.state,
                outstanding.len(),
            )));
        }

        // FACT (2), SCOPED TO THE STOPPED TERMINALS.
        // NO ATTEMPT IS STILL IN FLIGHT: every attempt of this execution has
        // settled. Reached only once fact (1) holds, so the message below can
        // speak about in-flight work without disambiguating which fact refused.
        //
        // WHY (1) ALONE IS NOT ENOUGH. `cancel` skips an attempt whose row holds no placement —
        // there is no worker to command — so it records NO stop for it. An unplaced attempt can
        // still have a worker running it: `kata_core::operational::ingress_fence` names the race
        // in which a terminal frame folds between the dispatch commit and the placement writer's
        // status read, leaving the attempt claimed at `pending` with no placement, and exempts
        // that frame because it "is a GENUINE terminal from the worker actually running the
        // stage". Under (1) alone such an execution has no outstanding stop, so parking would
        // open while that worker may still be writing the candidate worktree.
        //
        // WHY (2) ALONE IS NOT ENOUGH EITHER. An attempt can reach a terminal by
        // MAIN-SIDE invention — a worker-death or overdue settlement, an orphan
        // sweep — with no worker having reported anything. (1) is what
        // distinguishes a terminal the worker declared from one the main assumed.
        //
        // `TimedOut` SHARES THIS CONJUNCT AND IS CORRECT BY (2), not by an
        // argument. A timeout records no stop request, so (1) alone would permit
        // parking while — as this file's closeout arm says — "a timed-out
        // execution's worker really may still be running". Under the conjunction
        // no special case is needed: a timeout that dropped a call future leaves
        // its attempt un-settled, so (2) refuses it — and if the attempt DID
        // settle, there is nothing left running to protect the workspace from.
        //
        // # NAMED RESIDUE: this conjunct is NOT read under `Completed`/`Failed`,
        // and the asymmetry with fact (1) is a DECISION, not an oversight
        //
        // A `Failed` execution can hold an un-settled attempt with no stop ever
        // asked of it — a parallel stage still in flight when a sibling failed the
        // run, or a main-side terminal invented by a worker-death or overdue
        // settlement — and this gate parks over it. Fact (1) is read on every
        // terminal because the stop discharge gives its refusal an exit; fact (2)
        // has NONE. Nothing in this tree lets an operator assert that an
        // unsettled attempt is dead, so hoisting it would mint refusals no
        // operator could clear.
        //
        // Closing this residue needs one of two things: either give an unsettled
        // attempt a discharge of its own (the stop-discharge shape, attributed, with
        // `rests_on_a_proof: false`) and then hoist this conjunct beside fact (1),
        // or establish that a terminal execution's un-settled attempts are always
        // reclaimed before parking is reachable and record THAT as the argument.
        // Widening the read without one of the two is how the exit disappears.
        if matches!(
            lifecycle.state,
            ExecutionLifecycleState::Cancelled | ExecutionLifecycleState::TimedOut
        ) {
            // `attempts_for_execution`, not the stage-scope fold: the guard's
            // question is "is an ATTEMPT still in flight" (a worker may still
            // be writing), and the stage-scope fold reaches FURTHER than the
            // question (an admitted-but-never-
            // dispatched stage row stays non-terminal on a cancelled run, so a
            // `stage_states` read would refuse parking forever over work that
            // never had a worker). `attempts` rows cover capsule and main
            // claims alike — the in-flight set the conjunct exists to see.
            let states = self
                .dispatcher
                .execution_lifecycle()
                .db()
                .attempts_for_execution(execution_id)
                .map_err(|error| {
                    let error = ExecutorError::DurabilityFailed(format!(
                        "read attempt states before parking execution {execution_id}: {error}"
                    ));
                    self.report_fatal(format!("parking attempt-state read failed: {error}"));
                    error
                })?;
            let in_flight: Vec<_> = states.iter().filter(|state| !state.is_terminal()).collect();
            if !in_flight.is_empty() {
                let detail = in_flight
                    .iter()
                    .map(|state| {
                        format!("attempt {} ({})", state.row.attempt_id, state.row.stage_id)
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(ExecutorError::PolicyDenied(format!(
                    "execution {execution_id} has lifecycle {:?} and {} attempt(s) that have \
                     not settled, so candidate parking is refused — an attempt with no \
                     durable terminal may still have a worker writing to the workspace, and \
                     a reclaimed attempt carries no placement to command, so no stop was \
                     ever asked of it: {detail}",
                    lifecycle.state,
                    in_flight.len(),
                )));
            }
        }
        Ok(())
    }

    /// Operator-driven parking of an isolated execution candidate.
    ///
    /// Creates `refs/heads/parked/<label>` from the per-execution worktree,
    /// snapshotting dirty files into a WIP commit when needed, then tears down
    /// the worktree. Unlike promotion, this does not merge anything into the
    /// base branch. It never overwrites a parked ref naming another commit:
    /// with the worktree standing, the provider refuses
    /// `parked_ref_occupied` (the recourse is a labelled park); with it
    /// gone, the default ref is adopted as an interrupted park's write — unless
    /// the run's closeout recorded a park refusal for it
    /// (`recorded_closeout_park_refusal`): that ref is the one the closeout
    /// refused to overwrite, so it is refused `parked_ref_occupied` unless this
    /// execution's parked-candidate evidence binds it — and a custom ref only
    /// when durable evidence already binds it.
    pub fn park_candidate(
        &self,
        execution_id: Ulid,
        label: Option<&str>,
    ) -> Result<ParkedWorkspace, ExecutorError> {
        let _admission = self.enter_admission()?;
        self.require_terminal_lifecycle_for_parking(execution_id)?;
        let provider = self.workspace_provider.as_ref().ok_or_else(|| {
            ExecutorError::worktree(
                WorktreeFailure::Unavailable,
                "no workspace provider attached to this executor; \
                 candidate parking is unavailable on stateless nodes"
                    .to_string(),
            )
        })?;
        let key = ExecutionWorkspaceKey::execution(execution_id);
        let ref_name = provider.parked_ref_name(&key, label);
        let candidate = match provider
            .lookup_parked_workspace(&key, &ref_name)
            .map_err(|e| ExecutorError::worktree(WorktreeFailure::Internal, e.to_string()))?
        {
            // The default ref is execution-scoped and reserved by Kata, so a
            // direct park interrupted after its teardown reconciles it
            // observe-first. With the workspace still standing the ref need not
            // be this park's write (a landing's revalidation park), so the park
            // re-runs: the provider adopts a ref at the settled candidate and
            // refuses `parked_ref_occupied` over any other commit. Custom
            // refs are shared operator names: never adopt one unless durable
            // evidence already binds this exact execution, ref, and commit.
            Some(_)
                if label.is_none()
                    && provider
                        .lookup_workspace(&key)
                        .map_err(|e| {
                            ExecutorError::worktree(WorktreeFailure::Internal, e.to_string())
                        })?
                        .is_some() =>
            {
                provider.park_workspace(&key, None).map_err(|e| {
                    ExecutorError::worktree(WorktreeFailure::Internal, e.to_string())
                })?
            }
            Some(candidate) if label.is_none() => {
                if let Some(refusal) =
                    recorded_closeout_park_refusal(self.dispatcher.ledger(), execution_id)
                    && refusal.parked_ref == candidate.ref_name
                    && !self.parked_evidence_binds(execution_id, &candidate)?
                {
                    return Err(ExecutorError::PolicyDenied(format!(
                        "{}: the default park of execution {execution_id} refused: its closeout \
                         recorded the park refusal `{}` for {}, and {} names {}, which no \
                         parked-candidate evidence of this execution binds — the ref is not \
                         this execution's park and is never adopted as one; the workspace is \
                         gone, so nothing remains to park",
                        kata_effects_contract::PARKED_REF_OCCUPIED,
                        refusal.refusal,
                        refusal.parked_ref,
                        candidate.ref_name,
                        candidate.commit_sha,
                    )));
                }
                candidate
            }
            Some(candidate) => {
                if !self.parked_evidence_binds(execution_id, &candidate)? {
                    return Err(ExecutorError::PolicyDenied(format!(
                        "custom parked ref `{ref_name}` already exists without durable evidence binding it to execution {execution_id}; refusing to adopt or replace it"
                    )));
                }
                candidate
            }
            None => {
                controller_application::require_standing_workspace(
                    provider.as_ref(),
                    execution_id,
                )?;
                provider.park_workspace(&key, label).map_err(|e| {
                    ExecutorError::worktree(WorktreeFailure::Internal, e.to_string())
                })?
            }
        };
        persist_parked_candidate_evidence(
            self.dispatcher.ledger(),
            execution_id,
            &candidate,
            false,
        )
        .map_err(|e| ExecutorError::RunnerBuildFailed(e.to_string()))?;
        Ok(candidate)
    }

    /// Whether this execution's durable parked-candidate evidence names
    /// `candidate`'s ref and commit.
    fn parked_evidence_binds(
        &self,
        execution_id: Ulid,
        candidate: &ParkedWorkspace,
    ) -> Result<bool, ExecutorError> {
        Ok(self
            .try_get_execution_by_ulid(execution_id)?
            .and_then(|record| record.evidence.parked_candidate)
            .is_some_and(|parked| {
                parked.parked_ref == candidate.ref_name && parked.commit_sha == candidate.commit_sha
            }))
    }
}

/// Persist operator-facing execution evidence into the durable ledger.
#[doc(hidden)]
pub fn persist_parked_candidate_evidence(
    ledger: &kata_core::InFlightLedger,
    execution_id: Ulid,
    candidate: &ParkedWorkspace,
    auto_parked: bool,
) -> kata_types::error::KataResult<()> {
    let parked = candidate.to_parked_execution();
    // The identity is not compared: each recorder reads it back with its own
    // richness (a `workspace_effect` park's resolve, the operator's park, a
    // closeout's lookup), and the ref and commit are what the repository fixes.
    let records_this_park = |evidence: &ExecutionEvidence| {
        evidence.auto_parked == auto_parked
            && evidence.parked_candidate.as_ref().is_some_and(|held| {
                held.status == parked.status
                    && held.parked_ref == parked.parked_ref
                    && held.commit_sha == parked.commit_sha
            })
    };
    let existing = ledger.execution_evidence_records(execution_id);
    if let Some(record) = existing
        .iter()
        .find(|record| record.evidence.parked_candidate.is_some())
    {
        if records_this_park(&record.evidence) {
            return Ok(());
        }
        return Err(KataError::Storage(format!(
            "parked-candidate evidence conflict for execution {execution_id}: durable candidate differs from deterministic closeout candidate"
        )));
    }
    let evidence = ExecutionEvidence {
        execution_program: None,
        parked_candidate: Some(parked.clone()),
        auto_parked,
        ..ExecutionEvidence::default()
    };
    if ledger
        .append_execution_evidence_claimed(
            execution_id,
            kata_core::TERMINAL_PARKED_CANDIDATE_CLAIM_KEY,
            evidence,
        )?
        .is_some()
    {
        return Ok(());
    }
    if ledger
        .execution_evidence_records(execution_id)
        .iter()
        .any(|record| records_this_park(&record.evidence))
    {
        Ok(())
    } else {
        Err(KataError::Storage(format!(
            "parked-candidate evidence claim exists for execution {execution_id}, but its exact evidence row is missing or conflicts"
        )))
    }
}

/// Whether `execution_id`'s recorded parked candidate — explicit or automatic —
/// names `candidate`'s ref and commit. A workspace-gone closeout that finds
/// `parked/<exec>` reads it first: a ref an explicit `workspace_effect` park
/// already recorded (`auto_parked: false`) is that park, and re-recording it as
/// an auto-park would be the evidence conflict that keeps the lifecycle
/// `Terminalizing` forever.
pub(super) fn recorded_parked_candidate_binds(
    ledger: &kata_core::InFlightLedger,
    execution_id: Ulid,
    candidate: &ParkedWorkspace,
) -> bool {
    ledger
        .execution_evidence_records(execution_id)
        .into_iter()
        .filter_map(|record| record.evidence.parked_candidate)
        .any(|held| {
            held.parked_ref == candidate.ref_name && held.commit_sha == candidate.commit_sha
        })
}

pub(super) fn parked_ref_name_for_label(execution_id: Ulid, label: Option<&str>) -> String {
    let raw = label.filter(|value| !value.trim().is_empty()).map_or_else(
        || execution_id.to_string(),
        |value| value.trim().to_string(),
    );
    format!(
        "{}{}",
        kata_effects_contract::PARKED_REF_PREFIX,
        safe_parked_label(&raw, execution_id)
    )
}

fn safe_parked_label(raw: &str, execution_id: Ulid) -> String {
    let mut label = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(96)
        .collect::<String>();
    while label.starts_with('-') || label.starts_with('_') {
        label.remove(0);
    }
    while label.ends_with('-') || label.ends_with('_') {
        label.pop();
    }
    if label.is_empty() {
        execution_id.to_string()
    } else {
        label
    }
}
