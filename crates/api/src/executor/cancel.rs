//! Cancel, pause and resume. A cancel is latched durably first; everything that
//! follows (settling parked gates, asking live worker attempts to stop) is
//! convergence on that latch.

#[allow(clippy::wildcard_imports)]
use super::*;

impl WorkflowExecutor {
    /// CANCEL an execution: LATCH its terminal intent `cancelled` durably, then resolve
    /// its parked main-resolved waits `cancelled` (nothing else can end them — no worker
    /// holds one), and ask every live WORKER attempt's worker to stop, recording each ask
    /// durably.
    ///
    /// # The latch comes first, and it is what makes the cancel durable
    ///
    /// `OperationalDb::latch_execution_cancel` latches the intent with the operator's
    /// reason. From that commit no attempt is claimed in the execution
    /// (`claim_after_terminal_intent`), so an execution with nothing live at this instant
    /// — between two stages, or not yet started — ends at its runner's next claim instead
    /// of running on, its task adopts the latched `cancelled` rather than latching its own
    /// outcome, and a restarted main closes it out instead of resuming it (one whose chain
    /// still holds live worker work is resumed only to wait for it —
    /// `is_cancel_latched_with_live_work`). The latch is
    /// written BEFORE the arms below read the live work they settle and ask, so that
    /// population cannot grow behind them. An execution that latched first — its own
    /// runner's outcome, or an earlier cancel — keeps that intent: the latch writes nothing,
    /// and the one terminal is whichever latched first. Work already claimed when the latch
    /// commits is not stopped by it; the arms below ask what holds a placement, and its
    /// answer is adjudicated and recorded like any attempt terminal. A capsule CLAIMED but
    /// not yet dispatched at the latch holds no placement, so it is not asked; its dispatch
    /// is no claim, so it is dispatched after the latch and runs to its own terminal.
    ///
    /// Returns what it DID, never what stopped: how many parked main waits it settled
    /// (those ARE ended — the settlement is the resolution), and how many worker attempts
    /// it ASKED. A worker stop is acknowledged only when that worker's own attempt-terminal
    /// frame lands (`kata_core::operational::stop_ack`), which is what
    /// [`Self::require_terminal_lifecycle_for_parking`] then reads. An operator watching a
    /// cancel is waiting on the acknowledgement, not on this return value.
    ///
    /// A gate parked awaiting approval (a capsule gate or a `workspace_effect` gate) holds no
    /// worker to ask, so it is SETTLED `cancelled` here, PROVEN NOT PERFORMED
    /// (`Dispatcher::cancel_parked_capsule_gate`), and counted with the main-side
    /// settlements: no stop request is written for it, so it is not an ask. An approval has no expiry and a
    /// parked gate pins its Nix environment, so cancel and reject are its recourses.
    ///
    /// A subworkflow `Invoke` parked on a CHILD is not settled here:
    /// the cancel propagates to the child — and to that child's children. Each child is
    /// first LATCHED `cancelled` (`OperationalDb::latch_execution_cancel`) — unless it had
    /// latched its own outcome first, which stands — which is what
    /// makes the propagation durable rather than an ask of whatever happens to be live at
    /// this instant: from that commit nothing more is claimed in the child, so a child with
    /// no work placed (still `admitting`, or between two stages) ends at its next claim
    /// instead of running on, and a restarted main closes it out instead of resuming it.
    /// Then the same arms, counted in `child_executions_cancelled` (their asks and
    /// settlements in the other two fields), and the child's own terminal publication
    /// resolves the parent's `Invoke` in its transaction. A child already terminal is
    /// skipped.
    ///
    /// Idempotent: a fully-terminal execution is a no-op (returns zeroes), and a repeated
    /// cancel of a latched one latches nothing more — the first reason stands — though it
    /// asks any worker still live to stop again.
    /// An unknown execution_id returns zeroes rather than an error;
    /// the HTTP handler checks durable execution identity separately.
    pub async fn cancel(
        &self,
        execution_id: Ulid,
        reason: String,
    ) -> Result<CancelOutcome, ExecutorError> {
        let _admission = self.enter_admission()?;
        let Some(lifecycle) = self
            .execution_lifecycle
            .lifecycle(execution_id)
            .map_err(|error| {
                let error = ExecutorError::DurabilityFailed(format!(
                    "read authoritative lifecycle before cancelling execution {execution_id}: {error}"
                ));
                self.report_fatal(format!(
                    "cancellation lifecycle authority read failed: {error}"
                ));
                error
            })?
        else {
            return Ok(CancelOutcome::default());
        };
        if lifecycle.state.is_terminal() {
            return Ok(CancelOutcome::default());
        }
        let mut outcome = CancelOutcome::default();
        // The execution, then every CHILD a subworkflow `Invoke` of it is waiting
        // on, and theirs, as one worklist: a child is a separate linked execution,
        // and "bounded ownership and cleanup of
        // descendants" is not met by a parent cancel that leaves its child running.
        // The parent's `Invoke` attempt is NOT settled here: the child's terminal
        // publication resolves it `cancelled` in its own transaction.
        let mut pending = vec![execution_id];
        while let Some(execution) = pending.pop() {
            if execution != execution_id
                && self
                    .execution_lifecycle
                    .lifecycle(execution)
                    .map_err(|error| {
                        ExecutorError::DurabilityFailed(format!(
                            "read the lifecycle of child execution {execution} before \
                             cancelling it: {error}"
                        ))
                    })?
                    .is_none_or(|child| child.state.is_terminal())
            {
                continue;
            }
            // THE LATCH FIRST, the root's as every child's, and before the arms below read
            // the live work they settle and ask: from this commit no attempt is claimed in
            // the execution (`claim_after_terminal_intent`), so the population those arms
            // read cannot grow behind them, and an execution with nothing live at this
            // instant (between two stages) ends at its runner's next claim instead of
            // running on. An execution that latched first (its own outcome, or an earlier
            // cancel) keeps that intent; the latch writes nothing then.
            let latched_reason = if execution == execution_id {
                reason.clone()
            } else {
                format!("cancelled with its ancestor execution {execution_id}: {reason}")
            };
            self.execution_lifecycle
                .db()
                .latch_execution_cancel(execution, &latched_reason)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "latch the cancel of execution {execution}: {error}"
                    ))
                })?;
            outcome.main_side_settled += self.settle_parked_main_waits(execution, &reason)?;
            outcome.main_side_settled += self.settle_parked_capsule_gates(execution, &reason)?;
            outcome.main_side_settled +=
                self.settle_parked_workspace_effect_gates(execution, &reason)?;
            outcome.main_side_settled += self
                .dispatcher
                .cancel_parked_expansion_gates(execution, &reason)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "settle parked expansion gates for execution {execution}: {error}"
                    ))
                })?;
            outcome.assignments_asked_to_stop += self
                .ask_live_worker_attempts_to_stop(execution, &reason)
                .await?;
            let children = self.live_invoked_children(execution)?;
            outcome.child_executions_cancelled += children.len();
            pending.extend(children);
        }
        Ok(outcome)
    }

    /// Durably pause a non-terminal execution at its next stage boundary.
    pub fn pause(
        &self,
        execution_id: Ulid,
        reason: Option<String>,
    ) -> Result<kata_core::operational::ExecutionPauseOutcome, ExecutorError> {
        let _admission = self.enter_admission()?;
        self.execution_lifecycle
            .db()
            .pause_execution(execution_id, reason.as_deref())
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!("pause execution {execution_id}: {error}"))
            })
    }

    /// Clear a durable pause latch so the runner resumes dispatching stages immediately.
    pub fn resume(
        &self,
        execution_id: Ulid,
    ) -> Result<kata_core::operational::ExecutionResumeOutcome, ExecutorError> {
        let _admission = self.enter_admission()?;
        self.execution_lifecycle
            .db()
            .resume_execution(execution_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!("resume execution {execution_id}: {error}"))
            })
    }

    /// The cancel's MAIN-SIDE arm: resolve every parked timer and
    /// input wait of the execution `cancelled` directly (`Dispatcher::cancel_parked_main_waits`).
    ///
    /// Without it a cancel would reach no parked main work at all: the worker arm below
    /// asks only attempts that hold a placement, and a main attempt never holds one — so
    /// the timer would fire later and release its successor into a cancelled run. The runner
    /// folds the `cancelled` resolution like any attempt terminal, so the stage ends and
    /// its successors are never submitted.
    fn settle_parked_main_waits(
        &self,
        execution_id: Ulid,
        reason: &str,
    ) -> Result<usize, ExecutorError> {
        self.dispatcher
            .cancel_parked_main_waits(execution_id, reason)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "cancel the parked main-resolved waits of execution {execution_id}: {error}"
                ))
            })
    }

    /// The cancel's PARKED-GATE arm: a CAPSULE GATE parked awaiting
    /// approval has no placement and no worker to stop, so it is settled `cancelled`
    /// directly, PROVEN NOT PERFORMED, under the undispatched premise re-read under the
    /// writer lock. Counted as main-side settled: the settlement is its terminal, and no
    /// stop request is written. A gate an approval dispatched first is not parked, and is
    /// not settled here.
    fn settle_parked_capsule_gates(
        &self,
        execution_id: Ulid,
        reason: &str,
    ) -> Result<usize, ExecutorError> {
        self.dispatcher
            .cancel_parked_capsule_gates(execution_id, reason)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "cancel the parked approval gates of execution {execution_id}: {error}"
                ))
            })
    }

    /// The cancel's WORKSPACE-EFFECT arm — `awaiting_approval` effect gates
    /// resolve `cancelled` proven-not-performed; a parked gate holds no worker,
    /// like the capsule arm above.
    fn settle_parked_workspace_effect_gates(
        &self,
        execution_id: Ulid,
        reason: &str,
    ) -> Result<usize, ExecutorError> {
        self.dispatcher
            .cancel_parked_workspace_effect_gates(execution_id, reason)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "cancel the parked workspace_effect gates of execution {execution_id}: {error}"
                ))
            })
    }

    /// The cancel's WORKER arm: ask every live worker attempt's worker to stop, fenced.
    ///
    /// # The population is the `attempts` table
    ///
    /// The assignment population EXCLUDES capsule attempts by construction, so a cancel
    /// that read it would ask no running capsule to stop: the container would run to
    /// completion under a cancelled execution. The `attempts` rows are every placed attempt — all
    /// of them capsule; a main-resolved attempt is excluded by name (it holds no placement, and the
    /// arm above settles it).
    async fn ask_live_worker_attempts_to_stop(
        &self,
        execution_id: Ulid,
        reason: &str,
    ) -> Result<usize, ExecutorError> {
        // Ask every LIVE attempt's worker to stop, fenced.
        //
        // The fence for each is minted from the durable `attempts` row at THIS
        // instant (`Dispatcher::attempt_command_target`), never from an epoch
        // remembered by a caller: the worker obeys a stop only at the epoch its
        // dispatch was fenced at, and the row is where that epoch is recorded.
        //
        // A terminal attempt is skipped, and an attempt whose row holds no
        // placement has no worker to command — both are "nothing to stop" rather
        // than failures. A worker that is unregistered, dead, or on a transport
        // that does not carry control frames returns an error from
        // `send_control_to`, and that error PROPAGATES: reporting success for a
        // stop that never reached a worker is the one outcome a stop-ack must
        // never produce.
        let attempts = self
            .dispatcher
            .execution_lifecycle()
            .db()
            .attempts_for_execution(execution_id)
            .map_err(|error| {
                ExecutorError::DurabilityFailed(format!(
                    "read live attempts before cancelling execution {execution_id}: {error}"
                ))
            })?;
        let mut asked = 0usize;
        for attempt in attempts {
            if attempt.row.executor == kata_core::operational::AttemptExecutor::Main
                || attempt.state.as_deref().is_some_and(|state| {
                    kata_core::operational::ATTEMPT_TERMINAL_STATES.contains(&state)
                })
            {
                continue;
            }
            let assignment_id = attempt.row.attempt_id;
            let target = self
                .dispatcher
                .attempt_command_target(assignment_id)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "read the command fence for attempt {assignment_id}: {error}"
                    ))
                })?;
            let Some((worker_id, fence)) = target else {
                continue;
            };
            // THE DURABLE ASK IS WRITTEN BEFORE THE FRAME LEAVES, and
            // that order is the property, not a preference.
            //
            // A crash between this write and the send leaves a stop that is
            // durable and unacknowledged, which is the honest reading: the main
            // does not know whether the frame left, so neither does the record,
            // and parking stays refused until a worker terminal settles it. The
            // reverse order leaves a stop that was SENT and recorded nowhere — the
            // worker acts on an ask the restarted main has no memory of, and
            // parking would be authorized against a worker still holding the
            // workspace. So a failure to record REFUSES rather than proceeding
            // unrecorded.
            self.dispatcher
                .record_attempt_stop_request(assignment_id, &fence, reason)
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "record the durable stop request for attempt {} before commanding \
                         worker {worker_id}: {error}",
                        assignment_id
                    ))
                })?;
            self.supervisor
                .send_control_to(
                    &worker_id,
                    kata_transport::types::WorkerControl::Stop {
                        assignment_id,
                        fence: fence.clone(),
                        reason: reason.to_owned(),
                    },
                )
                .await
                .map_err(|error| {
                    ExecutorError::DurabilityFailed(format!(
                        "deliver stop for attempt {} to worker {worker_id}: {error}",
                        assignment_id
                    ))
                })?;
            // Bookkeeping, deliberately AFTER the send and deliberately not fatal
            // to it. The send succeeded; the operator's stop is away. Failing the
            // cancel here would report a stop that DID reach its worker as one
            // that did not, and that is the one outcome a stop-ack must never
            // produce.
            //
            // The swallow is not free: `require_terminal_lifecycle_for_parking`
            // branches on `delivered_at_ms` — it is what words the parking refusal
            // "delivered, unanswered" versus "never delivered". So the argument has
            // to be made on what is actually lost.
            //
            // What is lost is a DIAGNOSTIC, never a safety fact. The stop request
            // itself is already durable (written above, before the frame left), so
            // the refusal still fires and parking stays refused either way; only
            // its wording degrades, and it degrades toward "never delivered" —
            // pointing an operator at a transport fault and a re-issue when the
            // truth is a wedged worker. That is extra work, not unsafety, and it is
            // the SAME misreport a crash between the send and this write produces,
            // argued at `OperationalDb::mark_stop_delivered`. Closing it would need
            // the send and the mark in one transaction across a process boundary,
            // which is the thing that cannot be done — so the choice is which way
            // to be wrong, and this is the direction that costs work rather than
            // safety. The `warn!` below says so at the moment it happens.
            if let Err(error) = self
                .dispatcher
                .mark_attempt_stop_delivered(assignment_id, &fence)
            {
                tracing::warn!(
                    assignment_id = %assignment_id,
                    %worker_id,
                    %error,
                    "cancel: the stop reached its worker but the delivery mark did not persist; \
                     the stop stays outstanding until the worker's terminal acknowledges it"
                );
            }
            asked += 1;
        }
        Ok(asked)
    }
}

/// A CANCEL LATCHED on the execution while its run ran (a parent ending the `Invoke` that
/// waited on it, or an operator cancel of it or of an ancestor) is the outcome that stands,
/// and the task adopted it rather than latching its own
/// (`ExecutionLifecycleFace::begin_terminalization_adopting_cancel`). A run that returned
/// `Ok` all the same did not produce this execution's outcome, so it closes out as the
/// cancelled run it is — the failure arm, which parks the candidate the latch's
/// disposition names — rather than as a completion.
pub(super) fn adopt_a_latched_cancel<T>(
    execution_id: Ulid,
    own: &ExecutionTerminalReason,
    standing: &(ExecutionLifecycleState, ExecutionTerminalReason),
    run_result: &mut KataResult<T>,
) {
    let (outcome, reason) = standing;
    if reason == own {
        return;
    }
    info!(
        %execution_id,
        ?outcome,
        reason = %reason.message,
        "workflow execution adopted the cancel latched on it while it ran"
    );
    if run_result.is_ok() {
        *run_result = Err(KataError::Validation(format!(
            "execution {execution_id} was cancelled while it ran: {}",
            reason.message
        )));
    }
}

/// What [`WorkflowExecutor::cancel`] DID — never what stopped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CancelOutcome {
    /// Live worker attempts whose worker was ASKED to stop (a durable stop request written,
    /// then a fenced `Stop` sent). Whether each stopped is its worker's own terminal frame.
    pub assignments_asked_to_stop: usize,
    /// Parked work the main settled `cancelled` itself — ENDED, since no worker holds it and
    /// the settlement is its terminal: main-resolved waits (timers, input waits) and
    /// approval gates (capsule and `workspace_effect`) that never dispatched. No stop request
    /// is written for any of them.
    pub main_side_settled: usize,
    /// Child executions a subworkflow `Invoke` was waiting on, REACHED by the cancel walk in
    /// turn, and their asks and settlements counted in the two fields
    /// above. Each one's terminal intent is LATCHED `cancelled` (durable — nothing more is
    /// claimed in it) unless it had already latched its own outcome, which then stands: such
    /// a child is counted here all the same, and is not cancelled. Each child's own terminal
    /// publication resolves its parent's `Invoke`; that is its ending, not this call.
    pub child_executions_cancelled: usize,
}
