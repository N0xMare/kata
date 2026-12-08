//! Dispatch: claimed-attempt dispatch, its start-overdue and terminal-intent
//! guards, and the in-transaction dispatch body.

use kata_types::error::{KataError, KataResult};
use rusqlite::{Transaction, params};
use ulid::Ulid;

#[cfg(doc)]
use crate::operational::WORKER_ATTRIBUTED_ATTEMPT_STATES;
use crate::operational::attempt_payload::finalize_attempt_delivery;
use crate::operational::{
    AttemptExecutor, ClaimOutcome, CommandSpec, DISPATCH_AFTER_TERMINAL_INTENT, LifecycleState,
    MainSideTransition, OperationalDb, TransitionEffect, TransitionWrite, now_ms,
    record_transition,
};

use super::attempts::{attempt_is_already_placed, insert_attempt_command};
use super::executions::read_lifecycle;
use super::placement::{normalize_placement, require_placement_for_state};
use super::transitions::{SettlementGuard, main_side_payload, record_main_side_transition_in_tx};

impl OperationalDb {
    /// DISPATCH an already-CLAIMED attempt onto a worker: record the attempt-scope
    /// `dispatched` transition, stamp the placement + dispatch instant, bump the
    /// fencing lease epoch, and issue the durable dispatch command — all in ONE
    /// transaction.
    ///
    /// The ADVANCING half of the dispatch-side writer, and the advancing analogue
    /// of [`Self::record_main_side_transition`]: one method carries every durable
    /// fact a dispatch establishes, so a call site cannot record the placement and
    /// forget the command. Its sibling [`Self::claim_attempt`] records the attempt
    /// at `pending` when the dispatcher admits it; this is the transaction that
    /// makes it dispatched.
    ///
    /// # Invariant
    ///
    /// A `dispatched` TRANSITION AND ITS COMMAND ARE ONE TRANSACTION. Recording the
    /// placement alone would let a live attempt reach `dispatched` with NO
    /// `attempt_commands` row. Taking the command as a required argument is what
    /// makes "a dispatched attempt with no dispatch authority" unwritable from this
    /// door rather than merely detected later.
    ///
    /// THE LEASE EPOCH IS BUMPED BY THE DISPATCH THAT ISSUES THE COMMAND. Without
    /// it a send-failure retry (re-placing one assignment onto the next eligible
    /// worker) would leave TWO deliverable commands at one epoch,
    /// which the fence cannot separate — two workers holding a live command for one
    /// attempt is exactly what the epoch exists to prevent. The command is
    /// written at the NEW epoch, so the previous generation's command
    /// is fenced by the same comparison that already fences a resume.
    ///
    /// PLACEMENT IS REQUIRED, NOT OPTIONAL. `worker_id` is `&str`:
    /// `dispatched` is a worker-attributed state
    /// ([`WORKER_ATTRIBUTED_ATTEMPT_STATES`]) whose wire variant has no shape for an
    /// absent placement, so there is no nullable path to take. An all-whitespace or
    /// empty value is still refused by [`require_placement_for_state`], because `""`
    /// is not a worker.
    ///
    /// # Why this and not [`Self::dispatch_attempt`]
    ///
    /// [`Self::dispatch_attempt`] is the test-support FUSED claim+dispatch: it inserts
    /// the attempt and its command in one commit, so it cannot
    /// advance an attempt that already exists. An attempt claimed at `pending` does
    /// exist by the time it is dispatched, and re-inserting it would collide on the
    /// primary key. The two are the creating and advancing halves of one fact, and
    /// both now issue the command.
    ///
    /// # Failure
    ///
    /// - An unknown attempt is a typed refusal: this ADVANCES an attempt, and
    ///   claiming is a different transaction with different coordinates.
    /// - A placement that names no worker is a typed refusal.
    /// - A placement onto a TERMINAL attempt is refused by the attempt-scope chain
    ///   latch, consuming no sequence.
    /// - Re-presenting the SAME placement in the SAME state is an idempotent
    ///   [`ClaimOutcome::AlreadyRecorded`] that writes nothing — the converge-or-refuse
    ///   rule this module states at the top. It deliberately issues no SECOND
    ///   command for a dispatch that already has one. A DIFFERENT worker for the
    ///   same attempt is not refused: it is recorded as a second dispatch, with its
    ///   own command at its own epoch, so the first command is fenced rather than
    ///   still deliverable. No production caller places an attempt twice: the
    ///   capsule authorization dispatches a freshly claimed or an undispatched
    ///   attempt, the approval door a parked one, and the runner's boot
    ///   (`Dispatcher::dispatch_claims_left_undispatched`) a claim the previous main
    ///   committed and never dispatched; a failed send settles the attempt and
    ///   re-delivers nothing; a retry is a new attempt row. The boot door reads
    ///   "undispatched" before this writer runs, not under its lock: what keeps it
    ///   from placing a second dispatch is that the execution's one runner is at
    ///   boot, not this writer.
    pub fn dispatch_claimed_attempt(
        &self,
        attempt_id: Ulid,
        worker_id: &str,
        command_id: Ulid,
        command: &CommandSpec,
    ) -> KataResult<ClaimOutcome> {
        self.dispatch_claimed_attempt_with_incarnation(
            attempt_id, worker_id, 0, command_id, command,
        )
    }

    /// Record placement, node incarnation, and command atomically for an
    /// already-claimed attempt (ADR 0003 §4).
    pub fn dispatch_claimed_attempt_with_incarnation(
        &self,
        attempt_id: Ulid,
        worker_id: &str,
        worker_incarnation: u64,
        command_id: Ulid,
        command: &CommandSpec,
    ) -> KataResult<ClaimOutcome> {
        self.dispatch_claimed_attempt_inner(
            attempt_id,
            worker_id,
            worker_incarnation,
            command_id,
            command,
            None,
            None,
        )?
        .ok_or_else(|| KataError::Storage("unguarded placement unexpectedly declined".into()))
    }

    /// Record placement, command, and the authenticated membrane enrollment
    /// atomically before physical delivery is allowed. `None` means the exact
    /// source decision was superseded; no command or enrollment is written.
    #[cfg(any(test, feature = "test-support"))]
    pub fn dispatch_claimed_attempt_in_domain(
        &self,
        attempt_id: Ulid,
        worker_id: &str,
        command_id: Ulid,
        command: &CommandSpec,
        domain: &kata_types::identity::WorkerEffectDomain,
        expected: &crate::operational::AttemptPlacementExpectation,
    ) -> KataResult<Option<ClaimOutcome>> {
        self.dispatch_claimed_attempt_inner(
            attempt_id,
            worker_id,
            0,
            command_id,
            command,
            Some(domain),
            Some(expected),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_claimed_attempt_inner(
        &self,
        attempt_id: Ulid,
        worker_id: &str,
        worker_incarnation: u64,
        command_id: Ulid,
        command: &CommandSpec,
        domain: Option<&kata_types::identity::WorkerEffectDomain>,
        expected: Option<&crate::operational::AttemptPlacementExpectation>,
    ) -> KataResult<Option<ClaimOutcome>> {
        let attempt = self.require_attempt(attempt_id, "dispatch_claimed_attempt")?;
        if attempt.executor == AttemptExecutor::Main {
            return Err(KataError::Validation(format!(
                "operational.db refuses dispatch_claimed_attempt for attempt {attempt_id}: it is \
                 a MAIN-RESOLVED attempt (`executor = 'main'`), which is resolved in the main and \
                 never dispatched, so no command or lease may exist for it"
            )));
        }
        let execution_id = attempt.execution_id;
        let placement = normalize_placement(Some(worker_id))?;
        require_placement_for_state(
            attempt_id,
            AttemptExecutor::Worker,
            "dispatched",
            placement.as_deref(),
        )?;
        let decided = self.in_writer_txn(|tx| {
            dispatch_claimed_attempt_in_tx(
                tx,
                &ClaimedDispatch {
                    execution_id,
                    attempt_id,
                    worker_id,
                    worker_incarnation,
                    placement: placement.as_deref(),
                    command_id,
                    command,
                    domain,
                    expected,
                },
            )
        })?;
        match decided {
            ClaimedDispatchDecision::Recorded(outcome) => Ok(Some(outcome)),
            ClaimedDispatchDecision::Superseded => Ok(None),
            ClaimedDispatchDecision::RefusedTerminalIntent { settled } => {
                if domain.is_some() {
                    // The domain door's contract is `Option`: a latched execution is
                    // a decline exactly like a superseded premise — nothing was
                    // dispatched, and the claim's settlement is already durable.
                    Ok(None)
                } else {
                    Err(KataError::Validation(format!(
                        "operational.db refuses dispatch_claimed_attempt for attempt \
                         {attempt_id} ({DISPATCH_AFTER_TERMINAL_INTENT}): its execution \
                         {execution_id} has latched terminal intent, so nothing may start \
                         in it{}",
                        match settled {
                            Some(state) => format!(
                                "; the still-undispatched claim was settled `{state}`, \
                                 PROVEN NOT PERFORMED, in the same transaction"
                            ),
                            None => {
                                "; the attempt's own record stands — it was already \
                                 placed or terminal"
                                    .to_owned()
                            }
                        }
                    )))
                }
            }
        }
    }
}

/// Everything one dispatch of a claimed attempt writes, for [`dispatch_claimed_attempt_in_tx`].
pub(in crate::operational) struct ClaimedDispatch<'a> {
    pub(in crate::operational) execution_id: Ulid,
    pub(in crate::operational) attempt_id: Ulid,
    pub(in crate::operational) worker_id: &'a str,
    pub(in crate::operational) worker_incarnation: u64,
    /// The NORMALIZED placement ([`normalize_placement`]) of `worker_id`.
    pub(in crate::operational) placement: Option<&'a str>,
    pub(in crate::operational) command_id: Ulid,
    pub(in crate::operational) command: &'a CommandSpec,
    pub(in crate::operational) domain: Option<&'a kata_types::identity::WorkerEffectDomain>,
    pub(in crate::operational) expected:
        Option<&'a crate::operational::AttemptPlacementExpectation>,
}

/// The body of [`OperationalDb::dispatch_claimed_attempt`], ON THE CALLER'S TRANSACTION —
/// so the approval door can record its decision and the dispatch it authorizes as one
/// commit (`OperationalDb::decide_capsule_approval`).
///
/// # The approval guard comes first
///
/// [`crate::operational::capsule_approval::refuse_a_parked_capsule_without_a_decision`]: a CAPSULE attempt
/// parked `awaiting_approval` is refused `approval_decision_required` unless an APPROVE
/// decision for it is already on the chain. The approval door writes that decision
/// earlier in this same transaction; every other caller finds none.
/// What [`dispatch_claimed_attempt_in_tx`] decided for one claimed attempt.
#[derive(Debug)]
pub(in crate::operational) enum ClaimedDispatchDecision {
    /// The dispatch committed — or replayed idempotently — with its
    /// [`ClaimOutcome`].
    Recorded(ClaimOutcome),
    /// The placement premise the caller passed had lapsed; nothing was written.
    Superseded,
    /// The execution had latched terminal intent: no placement, no
    /// `dispatched` transition and no command was written. `settled`
    /// is the terminal state this commit recorded for the claim (`cancelled` under a
    /// latched `cancelled` outcome, `failed` under any other) when the attempt was
    /// still undispatched; `None` when it was already placed or terminal, its own
    /// record standing.
    RefusedTerminalIntent {
        /// The terminal state the claim was settled to, if it was settled.
        settled: Option<&'static str>,
    },
}

/// The dispatch door's half of the terminal-intent latch.
///
/// [`refuse_a_claim_after_terminal_intent`](crate::operational::refuse_a_claim_after_terminal_intent)
/// stops a claim that ARRIVES after the
/// latch; a claim that committed BEFORE it carries no claim to refuse, so the one
/// transaction that could still start it re-reads `execution_lifecycle.state`
/// under the writer lock here, before it writes anything.
///
/// Returns `Ok(None)` when the execution has not latched terminal intent — the
/// dispatch proceeds. `Ok(Some(..))` when it has: the attempt is then settled
/// terminal in THIS commit — PROVEN NOT PERFORMED, with the authoritative zero
/// charge — when it is still undispatched (no `dispatched_at_ms`, no command row:
/// [`SettlementGuard::Undispatched`]'s premise, re-read under the same lock), and
/// left alone when it was already placed or already terminal — a committed
/// dispatch is a fact no refusal rewrites; ending it is the latch's stop-ack
/// leg's work. The settled state follows the latched outcome: `cancelled` for a
/// cancelled execution, `failed` for anything else — the same tag the
/// abandoned-claim sweep records for the same shape.
///
/// How a dispatch refused under [`refuse_start_after_terminal_intent_in_tx`] left the
/// claim it held.
#[derive(Debug)]
pub(in crate::operational) enum TerminalIntentRefusal {
    /// The claim was still undispatched; this commit settled it terminal, PROVEN
    /// NOT PERFORMED — `cancelled` under a cancelled latch, `failed` otherwise.
    Settled(&'static str),
    /// The attempt was already placed or terminal: declined, nothing settled —
    /// a committed dispatch is a fact no refusal rewrites.
    Declined,
}

/// `pub(in crate::operational)` so the effect-apply transaction answers the same boundary
/// with the same settlement, not a second spelling of it.
pub(in crate::operational) fn refuse_start_after_terminal_intent_in_tx(
    tx: &Transaction<'_>,
    execution_id: Ulid,
    attempt_id: Ulid,
) -> KataResult<Option<TerminalIntentRefusal>> {
    let Some(lifecycle) = read_lifecycle(tx, execution_id)? else {
        return Ok(None);
    };
    if lifecycle.state != LifecycleState::Terminalizing {
        return Ok(None);
    }
    if !SettlementGuard::Undispatched.holds(tx, attempt_id)? {
        return Ok(Some(TerminalIntentRefusal::Declined));
    }
    let outcome = lifecycle
        .terminal_outcome
        .unwrap_or(LifecycleState::Cancelled);
    let settled = if outcome == LifecycleState::Cancelled {
        "cancelled"
    } else {
        "failed"
    };
    let reason = format!(
        "dispatch refused ({DISPATCH_AFTER_TERMINAL_INTENT}): the execution latched \
         `{}` before this claim's dispatch committed. PROVEN NOT PERFORMED: no \
         dispatch frame for it was ever written, so no worker received it",
        outcome.as_str()
    );
    let charge = kata_types::metering::TerminalCharge {
        token_usage: Some(kata_types::metering::StageUsage::unbilled()),
        child_invocation_summary: None,
    };
    let transition = MainSideTransition {
        reason: Some(&reason),
        terminal_charge: Some(&charge),
        verdict: Some(kata_types::effect::DeliveryFailureProvenance::ProvenNotPerformed),
        ..MainSideTransition::bare(settled)
    };
    let payload = main_side_payload(&transition);
    record_main_side_transition_in_tx(
        tx,
        execution_id,
        attempt_id,
        &transition,
        None,
        &payload,
        None,
    )?;
    Ok(Some(TerminalIntentRefusal::Settled(settled)))
}

pub(in crate::operational) fn dispatch_claimed_attempt_in_tx(
    tx: &Transaction<'_>,
    dispatch: &ClaimedDispatch<'_>,
) -> KataResult<ClaimedDispatchDecision> {
    let ClaimedDispatch {
        execution_id,
        attempt_id,
        worker_id,
        worker_incarnation,
        placement,
        command_id,
        command,
        domain,
        expected,
    } = *dispatch;
    // FIRST, before any fact of a dispatch exists: a claim committed before its
    // execution latched terminal intent carries no claim transition the latch
    // could refuse — this read is the only thing that closes the window.
    if let Some(refusal) = refuse_start_after_terminal_intent_in_tx(tx, execution_id, attempt_id)? {
        return Ok(ClaimedDispatchDecision::RefusedTerminalIntent {
            settled: match refusal {
                TerminalIntentRefusal::Settled(state) => Some(state),
                TerminalIntentRefusal::Declined => None,
            },
        });
    }
    crate::operational::capsule_approval::refuse_a_parked_capsule_without_a_decision(
        tx, attempt_id,
    )?;
    if let Some(expected) = expected {
        let matches: bool = tx
            .query_row(
                "SELECT EXISTS (
                     SELECT 1 FROM attempts a JOIN attempt_projection p
                       ON p.execution_id = a.execution_id AND p.stage_id = a.stage_id
                      AND p.attempt_ordinal = a.attempt_ordinal
                    WHERE a.attempt_id = ?1 AND a.attempt_ordinal = ?2
                      AND a.lease_epoch = ?3 AND p.source_seq = ?4
                      AND p.state = ?5 AND a.run_ordinal = ?6)",
                params![
                    expected.attempt_id.to_bytes().as_slice(),
                    expected.attempt_ordinal,
                    expected.lease_epoch,
                    expected.state_source_seq,
                    expected.state.as_str(),
                    expected.run_ordinal
                ],
                |row| row.get(0),
            )
            .map_err(|error| KataError::Storage(format!("check placement source: {error}")))?;
        if expected.attempt_id != attempt_id || !matches {
            return Ok(ClaimedDispatchDecision::Superseded);
        }
    }
    if attempt_is_already_placed(tx, attempt_id, placement)? {
        if let Some(domain) = domain {
            let epoch = tx
                .query_row(
                    "SELECT lease_epoch FROM attempts WHERE attempt_id = ?1",
                    [attempt_id.to_bytes().as_slice()],
                    |row| row.get(0),
                )
                .map_err(|e| KataError::Storage(format!("dispatch domain epoch: {e}")))?;
            crate::operational::worker_domains::bind_dispatch(
                tx, attempt_id, epoch, worker_id, domain,
            )?;
        }
        return Ok(ClaimedDispatchDecision::Recorded(
            ClaimOutcome::AlreadyRecorded,
        ));
    }
    let seq = record_transition(
        tx,
        &TransitionWrite {
            execution_id,
            kind: "dispatched",
            effect: TransitionEffect::Attempt {
                attempt_id,
                state: "dispatched",
            },
            payload_json: b"{}",
            idempotency_key: None,
        },
    )?;
    let now = now_ms();
    // The epoch this dispatch's command is fenced at. Read and bumped inside
    // the same transaction that writes the command, so no caller can observe
    // — or supply — a value the row does not hold.
    let inc_i64 = i64::try_from(worker_incarnation)
        .map_err(|_| KataError::Validation("worker_incarnation exceeds i64 range".to_owned()))?;
    let lease_epoch: i64 = tx
        .query_row(
            "UPDATE attempts
                    SET worker_id = ?1, worker_incarnation = ?2, dispatched_at_ms = ?3,
                        source_seq = ?4, lease_epoch = lease_epoch + 1
                  WHERE attempt_id = ?5
              RETURNING lease_epoch",
            params![placement, inc_i64, now, seq, attempt_id.to_bytes().as_ref()],
            |row| row.get(0),
        )
        .map_err(|error| KataError::Storage(format!("dispatch claimed attempt: {error}")))?;
    insert_attempt_command(tx, attempt_id, command_id, lease_epoch, command, now)?;
    finalize_attempt_delivery(tx, seq, attempt_id)?;
    if let Some(domain) = domain {
        crate::operational::worker_domains::bind_dispatch(
            tx,
            attempt_id,
            lease_epoch,
            worker_id,
            domain,
        )?;
    }
    Ok(ClaimedDispatchDecision::Recorded(ClaimOutcome::Recorded {
        seq,
    }))
}
