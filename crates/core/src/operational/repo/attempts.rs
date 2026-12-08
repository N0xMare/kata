//! Attempt identity: the attempt row decoders, claims, generations, recovery
//! reads, and the claim-time helpers.

use kata_types::error::{KataError, KataResult};
use kata_types::primitives::ContentHash;
use rusqlite::{OptionalExtension, Transaction, params};
use ulid::Ulid;

use crate::operational::attempt_payload::{assignment_payload, finalize_attempt_delivery};
use crate::operational::{
    AttemptClaimSpec, AttemptExecutor, AttemptRow, AttemptScalars, ClaimedAttempt, CommandSpec,
    OperationalDb, TransitionEffect, TransitionWrite, now_ms, record_transition,
};
#[cfg(any(test, feature = "test-support"))]
use crate::operational::{ClaimOutcome, TransitionScope, ulid_from_bytes};

#[cfg(any(test, feature = "test-support"))]
use super::dispatch::{ClaimedDispatch, ClaimedDispatchDecision, dispatch_claimed_attempt_in_tx};
use super::placement::{
    normalize_placement, refuse_a_claim_that_asserts_a_dispatch, require_placement_for_state,
};

/// Every `attempts` column [`AttemptRow`] carries, in [`decode_attempt_row`]'s
/// index order. Named once so a projection and the decoder cannot drift apart.
const ATTEMPT_COLUMNS_SQL: &str = "attempt_id, execution_id, stage_id, attempt_ordinal, \
     lease_epoch, run_ordinal, source_seq, worker_id, worker_incarnation, child_execution_id, \
     dispatched_at_ms, started_at_ms, finished_at_ms, \
     last_checkpoint, executor, wait_deadline_ms";

/// Decode one [`ATTEMPT_COLUMNS_SQL`] row.
///
/// Returns a nested result on purpose: the outer one is rusqlite's (a column-type
/// or index fault), the inner one is ours (a malformed ULID blob), and collapsing
/// them would report a corrupt identity as a SQLite error.
fn decode_attempt_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<KataResult<AttemptRow>> {
    let attempt_id: Vec<u8> = row.get(0)?;
    let execution_id: Vec<u8> = row.get(1)?;
    let stage_id: String = row.get(2)?;
    let attempt_ordinal: i64 = row.get(3)?;
    let lease_epoch: i64 = row.get(4)?;
    let run_ordinal: i64 = row.get(5)?;
    let source_seq: i64 = row.get(6)?;
    let worker_id: Option<String> = row.get(7)?;
    let worker_incarnation = u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0);
    let child_execution_id: Option<Vec<u8>> = row.get(9)?;
    let dispatched_at_ms: Option<i64> = row.get(10)?;
    let started_at_ms: Option<i64> = row.get(11)?;
    let finished_at_ms: Option<i64> = row.get(12)?;
    let last_checkpoint: Option<i64> = row.get(13)?;
    let executor: String = row.get(14)?;
    let wait_deadline_ms: Option<i64> = row.get(15)?;
    let executor = match AttemptExecutor::from_column(&executor) {
        Ok(executor) => executor,
        Err(error) => return Ok(Err(error)),
    };
    Ok(AttemptRow::assemble(
        &attempt_id,
        &execution_id,
        child_execution_id.as_deref(),
        AttemptScalars {
            stage_id,
            attempt_ordinal,
            lease_epoch,
            run_ordinal,
            source_seq,
            worker_id,
            worker_incarnation,
            dispatched_at_ms,
            started_at_ms,
            finished_at_ms,
            last_checkpoint,
            executor,
            wait_deadline_ms,
        },
    ))
}

/// [`ATTEMPT_COLUMNS_SQL`] under the `a` alias, plus the two heavy/joined values
/// [`crate::operational::RecoveredAttempt`] adds. Named once, for the same reason
/// [`ATTEMPT_COLUMNS_SQL`] is: a projection and its decoder cannot drift apart.
const RECOVERED_ATTEMPT_COLUMNS_SQL: &str = "a.attempt_id, a.execution_id, a.stage_id, \
     a.attempt_ordinal, a.lease_epoch, a.run_ordinal, a.source_seq, a.worker_id, \
     a.worker_incarnation, a.child_execution_id, a.dispatched_at_ms, a.started_at_ms, \
     a.finished_at_ms, a.last_checkpoint, a.executor, a.wait_deadline_ms, \
     a.assignment_json, p.state, p.source_seq, a.occurrence_id";

/// Decode one [`RECOVERED_ATTEMPT_COLUMNS_SQL`] row. Reuses
/// [`decode_attempt_row`] for the shared prefix so the two projections can never
/// disagree about column order.
fn decode_recovered_attempt(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<KataResult<crate::operational::RecoveredAttempt>> {
    let attempt = decode_attempt_row(row)?;
    let assignment_json: Vec<u8> = row.get(16)?;
    let state: Option<String> = row.get(17)?;
    let state_source_seq: Option<i64> = row.get(18)?;
    let occurrence_id: Vec<u8> = row.get(19)?;
    Ok(attempt.and_then(|row| {
        let occurrence_id = <[u8; 32]>::try_from(occurrence_id.as_slice())
            .map(|bytes| kata_types::execution_contract::OccurrenceId(ContentHash::new(bytes)))
            .map_err(|_| {
                KataError::Storage(
                    "attempts.occurrence_id is not 32 bytes, which the stored CHECK forbids".into(),
                )
            })?;
        Ok(crate::operational::RecoveredAttempt {
            row,
            assignment_json,
            state,
            state_source_seq,
            occurrence_id,
        })
    }))
}

/// Run a [`RECOVERED_ATTEMPT_COLUMNS_SQL`] query and collect its decoded rows.
fn recovered_attempts(
    conn: &rusqlite::Connection,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
) -> KataResult<Vec<crate::operational::RecoveredAttempt>> {
    let mut statement = conn
        .prepare(sql)
        .map_err(|error| KataError::Storage(format!("prepare recovered attempts: {error}")))?;
    let rows = statement
        .query_map(params, decode_recovered_attempt)
        .map_err(|error| KataError::Storage(format!("read recovered attempts: {error}")))?;
    let mut recovered = Vec::new();
    for row in rows {
        recovered.push(
            row.map_err(|error| KataError::Storage(format!("decode recovered attempt: {error}")))??,
        );
    }
    Ok(recovered)
}

impl OperationalDb {
    // -- attempt identity ----------------------------------------------------

    /// One durable attempt row, or `None`.
    ///
    /// The read half of attempt identity: every attempt-scope writer resolves its
    /// `(stage_id, attempt_ordinal)` from this row rather than accepting a pair, so
    /// callers that need to decide BEFORE writing (claim vs. advance a generation)
    /// read the same source of truth.
    pub fn attempt(&self, attempt_id: Ulid) -> KataResult<Option<AttemptRow>> {
        self.with_read(|conn| {
            conn.query_row(
                &format!("SELECT {ATTEMPT_COLUMNS_SQL} FROM attempts WHERE attempt_id = ?1"),
                params![attempt_id.to_bytes().as_ref()],
                decode_attempt_row,
            )
            .optional()
            .map_err(|error| KataError::Storage(format!("read attempt: {error}")))?
            .transpose()
        })
    }

    /// The attempt-lifecycle state the chain has FOLDED for `attempt_id`, or
    /// `None` when the chain holds no attempt for it.
    ///
    /// # Why this exists, and what it is NOT for
    ///
    /// It is the READ half of the attempt-scope terminal latch, for a caller that
    /// must DECIDE before writing. The latch itself
    /// ([`refuse_attempt_transition_after_terminal`](crate::operational)) answers with a typed
    /// `Err`, which is right for a writer that has already been asked to do
    /// something illegal and wrong for a main-side sweep, where racing a
    /// completion is ORDINARY. Turning that into a hard error at every racing sweep
    /// would fail the sweep on a normal interleaving.
    ///
    /// So the chain answers the question — "is this attempt already settled?" — as
    /// a VALUE, and the caller turns it into a typed decline. Both consultations
    /// read [`ATTEMPT_TERMINAL_STATES`](crate::operational::ATTEMPT_TERMINAL_STATES), which is
    /// deliberately ONE constant: a decline that disagreed with the latch would be
    /// a second, disagreeing representation of one fact.
    ///
    /// Reads `attempt_projection` — the one advancing representation — joined off
    /// the attempt row's own coordinates, exactly as
    /// [`attempt_is_already_placed`] does, and safe for the same reason: every
    /// transition-writing transaction folds its projection in the SAME commit.
    pub fn attempt_state(&self, attempt_id: Ulid) -> KataResult<Option<String>> {
        self.with_read(|conn| {
            conn.query_row(
                "SELECT p.state
                   FROM attempts a
                   LEFT JOIN attempt_projection p
                     ON p.execution_id = a.execution_id
                    AND p.stage_id = a.stage_id
                    AND p.attempt_ordinal = a.attempt_ordinal
                  WHERE a.attempt_id = ?1",
                params![attempt_id.to_bytes().as_ref()],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()
            .map_err(|error| KataError::Storage(format!("read attempt state: {error}")))
            .map(Option::flatten)
        })
    }

    /// CLAIM an attempt: allocate its ordinal from the transition chain, record the
    /// authorizing `claimed` transition, and insert the attempt row carrying the
    /// authoritative assignment blob — all atomically. No command.
    ///
    /// # Invariant
    ///
    /// A CLAIM IS NOT A DISPATCH. "No command" is a promise about
    /// what this transaction writes, and an `initial_state` accepted unchecked would
    /// contradict it: a claim at `dispatched` would record a worker-attributed state
    /// with no dispatch authority behind it.
    /// [`refuse_a_claim_that_asserts_a_dispatch`] makes the contradiction
    /// unrepresentable rather than documented.
    ///
    /// THE ORDINAL IS ALLOCATED FROM THE CHAIN, not from `attempts` and not from any
    /// re-run counter.
    ///
    /// - Not from `attempts`, because `attempts` rows are deletable under a future
    ///   retention contract while the chain is retained until the execution's
    ///   declared history-deletion boundary. Allocating from `attempts` would
    ///   re-issue an ordinal after a prune and collide with a surviving
    ///   `attempt_projection` row, whose key is `(execution_id, stage_id,
    ///   attempt_ordinal)`.
    /// - Not from the row's re-run marker (`run_ordinal`), because it is one
    ///   attempt row's value: it counts neither the stage's other attempt rows nor
    ///   its main-resolved waits.
    ///
    /// # Failure
    ///
    /// A duplicate `attempt_id` is a typed refusal, not a raw primary-key error.
    /// Claiming under an execution that was never submitted is a foreign-key
    /// refusal. A claim into a WORKER-ATTRIBUTED `initial_state` is a typed
    /// refusal AT ALL — see [`refuse_a_claim_that_asserts_a_dispatch`], and
    /// [`require_placement_for_state`] for the narrower placement rule that still
    /// fires first when the claim also names no worker. A claim at an occurrence
    /// an `executor = 'main'` attempt is already bound to — live or terminal — is a
    /// typed refusal naming that attempt, raised inside the transaction after the mint
    /// so nothing of the claim survives: one occurrence is resolved by one executor,
    /// and `claim_main_attempt` refuses the mirror case.
    ///
    /// # THE OCCURRENCE IS MINTED HERE
    ///
    /// [`AttemptClaimSpec::occurrence`] is a required [`OccurrenceBinding`]: this
    /// transaction mints the `occurrences` row and stamps
    /// `attempts.occurrence_id` on the attempt row. All three writes — the
    /// occurrence, the claiming transition, the attempt row — commit together or
    /// none of them do, which is the
    /// property the binding exists for: an attempt that is dispatchable but names no
    /// occurrence is exactly the attempt whose completion cannot be checked against a
    /// prior acceptance.
    ///
    /// Minting is `INSERT ... ON CONFLICT(execution_id, operation_contract_id,
    /// operation_path) DO NOTHING` plus a READ-BACK, so a re-presentation of the same
    /// logical work converges on the row already there while a stored row whose
    /// CONTENT disagrees REFUSES — see `refuse_divergent_occurrence` for the refused
    /// set, which is exactly `occurrence_id`, `program_hash`, `capsule_id` and
    /// `work_tree_artifact_id`.
    ///
    /// The occurrence is NOT accepted by this transaction and must not be: a claim
    /// authorizes work, it does not adjudicate it. Acceptance is
    /// `OperationalDb::accept_occurrence_outcome`, issued inside the accepting
    /// attempt transition.
    ///
    /// [`OccurrenceBinding`]: crate::operational::OccurrenceBinding
    pub fn claim_attempt(
        &self,
        execution_id: Ulid,
        attempt_id: Ulid,
        claim: &AttemptClaimSpec,
    ) -> KataResult<ClaimedAttempt> {
        self.claim_attempt_parking(execution_id, attempt_id, claim, None)
    }

    /// [`Self::claim_attempt`], landing the claim PARKED awaiting an operator's approval,
    /// with the park's operator-visible `reason` on the claiming transition.
    ///
    /// # Why the park is the claim's own transaction
    ///
    /// A gated capsule occurrence must never be observable as a dispatchable claim. A
    /// claim at `pending` followed by a second transaction that parks it would leave,
    /// between the two commits, exactly the undispatched claim the occurrence recovery
    /// ADOPTS AND DISPATCHES (`undispatched_attempt_at_occurrence`) — an approval bypass
    /// through a crash window. Landing the claim in `awaiting_approval` closes the window:
    /// there is no instant at which the gated attempt exists and is not parked.
    ///
    /// # Refused set (before any write)
    ///
    /// Everything [`Self::claim_attempt`] refuses, plus: a `claim.initial_state` that is
    /// not `awaiting_approval`, a blank `reason`, and a frame that is not the CAPSULE
    /// arm — this door parks capsule occurrences, whose only
    /// way out is `OperationalDb::decide_capsule_approval`. Under the writer lock, by name
    /// ([`APPROVAL_GATE_ALREADY_LIVE`]): an occurrence that already has a NON-TERMINAL
    /// attempt (a gate parked, or approved and in flight) — one decision authorizes one
    /// dispatch, so one occurrence holds at most one live gate. An occurrence whose earlier
    /// attempts are all terminal (a gate settled after a crash) parks a new one.
    pub fn claim_attempt_parked_for_approval(
        &self,
        execution_id: Ulid,
        attempt_id: Ulid,
        claim: &AttemptClaimSpec,
        reason: &str,
    ) -> KataResult<ClaimedAttempt> {
        if claim.initial_state != crate::operational::AWAITING_APPROVAL_STATE {
            return Err(KataError::Validation(format!(
                "operational.db refuses to park attempt {attempt_id} for approval at state `{}`: \
                 a parked claim lands in `{}` and nowhere else",
                claim.initial_state,
                crate::operational::AWAITING_APPROVAL_STATE
            )));
        }
        if reason.trim().is_empty() {
            return Err(KataError::Validation(format!(
                "operational.db refuses to park attempt {attempt_id} for approval with no reason: \
                 the reason is what the operator is shown, and a blank one asks them to approve \
                 something unnamed"
            )));
        }
        let frame: serde_json::Value =
            serde_json::from_slice(&claim.assignment_json).map_err(|error| {
                KataError::Validation(format!("attempt {attempt_id}'s frame is not JSON: {error}"))
            })?;
        if !matches!(
            crate::operational::attempt_payload::frame_arm(&frame)?,
            crate::operational::attempt_payload::FrameArm::Capsule
        ) {
            return Err(KataError::Validation(format!(
                "operational.db refuses to park attempt {attempt_id} for approval: its frame is \
                 not the CAPSULE arm, and this door parks capsule occurrences only"
            )));
        }
        self.claim_attempt_parking(execution_id, attempt_id, claim, Some(reason))
    }

    fn claim_attempt_parking(
        &self,
        execution_id: Ulid,
        attempt_id: Ulid,
        claim: &AttemptClaimSpec,
        park_reason: Option<&str>,
    ) -> KataResult<ClaimedAttempt> {
        let prepared = self.prepare_claim(attempt_id, claim, park_reason)?;
        let claimed = self.in_writer_txn(|tx| {
            Self::claim_attempt_in_tx(tx, execution_id, attempt_id, claim, &prepared, park_reason)
        })?;
        // K2: the claim is fsync-durable and NOTHING has been dispatched for it.
        crate::fault_inject::operational_crash_point("after_claim_commit");
        // The OCCURRENCE-AUTHORIZED boundary, in the DISPATCH family
        // and not the transaction one.
        //
        // K2 above already covers "the claim committed and nothing was dispatched" as a
        // TRANSACTION property: the nucleus is coherent. This seam is a different
        // claim, about the handoff: the occurrence is durable and AUTHORIZED, and no
        // dispatch command has been written for it, so the recovery question is "does a
        // durable occurrence with no dispatch get one, exactly once?" rather than "is
        // the chain intact?". A restarted main answers it for both seams at the
        // execution's runner boot (`Dispatcher::dispatch_claims_left_undispatched`, in
        // kata-workflow), which dispatches the claim off its durable row.
        //
        // Unconditional: every claim mints an occurrence (`AttemptClaimSpec::occurrence`
        // is required), so the boundary names a fact every call produces. The refused
        // set of the boundary is "claims that minted an occurrence" — which is every
        // claim — and the crash-matrix cell
        // `operational_crash_cell_new_empty_occurrence_authorized_before_dispatch` drives it.
        crate::fault_inject::operational_crash_point("after_occurrence_authorized_before_dispatch");
        Ok(claimed)
    }

    /// TEST-SUPPORT: land every claim in `claims` — `(execution_id, attempt_id, claim)` —
    /// inside ONE writer transaction, through the claim door's own pre-transaction
    /// refusals ([`Self::prepare_claim`]) and its own in-transaction writer
    /// ([`Self::claim_attempt_in_tx`]).
    ///
    /// # What differs from `claims.len()` calls to [`Self::claim_attempt`]
    ///
    /// Only the commit count: one `synchronous = FULL` commit instead of one per claim,
    /// and the door's two POST-commit crash points (`after_claim_commit`,
    /// `after_occurrence_authorized_before_dispatch`), which name a single claim's commit
    /// and so have no meaning for a batch. The durable rows are the door's rows; the
    /// `authority_corpus_bulk_matches_the_claim_door` cell dumps both databases and
    /// holds them equal. A duplicate attempt id already committed is refused by
    /// `prepare_claim`; one repeated INSIDE the batch is refused by the `attempts`
    /// primary key, and either refusal rolls the whole batch back.
    ///
    /// Test-only: it exists so a scale corpus of 100,000 claims does not pay 100,000
    /// fsyncs to build fixture state its measurement never times.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn debug_claim_attempts_in_one_txn(
        &self,
        claims: &[(Ulid, Ulid, AttemptClaimSpec)],
    ) -> KataResult<Vec<ClaimedAttempt>> {
        let prepared = claims
            .iter()
            .map(|(_, attempt_id, claim)| self.prepare_claim(*attempt_id, claim, None))
            .collect::<KataResult<Vec<_>>>()?;
        self.in_writer_txn(|tx| {
            claims
                .iter()
                .zip(&prepared)
                .map(|((execution_id, attempt_id, claim), prepared)| {
                    Self::claim_attempt_in_tx(tx, *execution_id, *attempt_id, claim, prepared, None)
                })
                .collect()
        })
    }

    /// The claim door's refusals that need no transaction, and the two values they
    /// derive: the normalized placement and the payload the claiming transition carries.
    fn prepare_claim(
        &self,
        attempt_id: Ulid,
        claim: &AttemptClaimSpec,
        park_reason: Option<&str>,
    ) -> KataResult<PreparedClaim> {
        if self.attempt(attempt_id)?.is_some() {
            return Err(KataError::Validation(format!(
                "operational.db already holds attempt {attempt_id}; a re-run of an existing \
                 attempt advances its generation rather than claiming it again"
            )));
        }
        let worker_id = normalize_placement(claim.worker_id.as_deref())?;
        require_placement_for_state(
            attempt_id,
            AttemptExecutor::Worker,
            &claim.initial_state,
            worker_id.as_deref(),
        )?;
        refuse_a_claim_that_asserts_a_dispatch(attempt_id, &claim.initial_state)?;
        let payload = assignment_payload(&claim.assignment_json)?;
        // The PARK REASON rides the claiming transition's own payload, where the delivery
        // envelope's `awaiting_approval` arm reads it (`reason`), so the park and the reason
        // an operator is shown are one durable fact.
        let payload = match park_reason {
            None => payload,
            Some(reason) => {
                let mut value: serde_json::Value = serde_json::from_slice(&payload)
                    .map_err(|error| KataError::Serialization(error.to_string()))?;
                value
                    .as_object_mut()
                    .ok_or_else(|| {
                        KataError::Internal("the claim payload is not a JSON object".to_owned())
                    })?
                    .insert("reason".to_owned(), serde_json::Value::from(reason));
                serde_json::to_vec(&value)
                    .map_err(|error| KataError::Serialization(error.to_string()))?
            }
        };
        Ok(PreparedClaim { worker_id, payload })
    }

    /// The claim door's writes, inside the caller's writer transaction.
    fn claim_attempt_in_tx(
        tx: &Transaction<'_>,
        execution_id: Ulid,
        attempt_id: Ulid,
        claim: &AttemptClaimSpec,
        prepared: &PreparedClaim,
        park_reason: Option<&str>,
    ) -> KataResult<ClaimedAttempt> {
        crate::operational::imports::require_imports_reconciled(tx)?;
        let attempt_ordinal = next_attempt_ordinal(tx, execution_id, &claim.stage_id)?;
        let seq = record_transition(
            tx,
            &TransitionWrite {
                execution_id,
                kind: "claimed",
                effect: TransitionEffect::AttemptClaim {
                    attempt_id,
                    stage_id: &claim.stage_id,
                    attempt_ordinal,
                    state: &claim.initial_state,
                },
                payload_json: &prepared.payload,
                idempotency_key: None,
            },
        )?;
        // MINTED BEFORE THE ATTEMPT ROW, so `attempts.occurrence_id` is inserted
        // with the row rather than UPDATEd onto it. Both foreign keys between the
        // two tables are satisfied at COMMIT — `attempts.occurrence_id` is NO
        // ACTION and checked immediately against a parent this statement has
        // already written, `occurrences.accepted_attempt_id` is NULL here and
        // deferred anyway — so there is no order in which one statement sees the
        // other's absence.
        let occurrence_id =
            crate::operational::occurrences::mint_occurrence(tx, &claim.occurrence)?.occurrence_id;
        crate::operational::main_attempt::refuse_a_worker_claim_at_a_main_occurrence(
            tx,
            attempt_id,
            occurrence_id,
        )?;
        if park_reason.is_some() {
            refuse_a_second_live_gate(tx, attempt_id, occurrence_id)?;
        }
        tx.execute(
            "INSERT INTO attempts
                 (attempt_id, execution_id, stage_id, attempt_ordinal, lease_epoch,
                  assignment_json, source_seq, created_at_ms, run_ordinal, worker_id,
                  occurrence_id)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                attempt_id.to_bytes().as_ref(),
                execution_id.to_bytes().as_ref(),
                claim.stage_id,
                attempt_ordinal,
                claim.assignment_json,
                seq,
                now_ms(),
                claim.run_ordinal,
                prepared.worker_id,
                occurrence_id.as_slice(),
            ],
        )
        .map_err(|error| KataError::Storage(format!("insert claimed attempt: {error}")))?;
        finalize_attempt_delivery(tx, seq, attempt_id)?;
        // K1: the claim is fully written and NOT yet committed. Recovery must
        // observe no attempt, no transition, and no sequence hole.
        crate::fault_inject::operational_crash_point("before_claim_commit");
        Ok(ClaimedAttempt {
            seq,
            attempt_ordinal,
            lease_epoch: 0,
        })
    }

    /// Advance an existing attempt to a NEW run generation: allocate a fresh
    /// ordinal from the chain, bump the fencing lease epoch, and record the
    /// authorizing transition — atomically.
    ///
    /// # Invariant
    ///
    /// The attempt row is a MUTABLE current-generation record (epoch, ordinal,
    /// worker, marker) whose authority is the chain; the per-generation history
    /// lives in one `attempt_projection` row per ordinal plus the immutable
    /// transitions.
    ///
    /// The advance is RECORD-ONLY: it establishes a new generation, not a lifecycle
    /// state, and the generation's first real state is folded by whatever transition
    /// reports it. Folding a guessed state here would put a value in
    /// `attempt_projection` that no observation justifies.
    ///
    /// A TEST FIXTURE, absent from a production build. Production bumps an
    /// attempt's lease epoch in exactly one place, `dispatch_claimed_attempt_in_tx`,
    /// once per attempt; a stage's retry is a new attempt row at its own occurrence,
    /// never a new generation of the old one. This verb manufactures the row-side
    /// disagreement a stale or forged worker frame presents, so the supersession
    /// and fence cells drive the production fence (`current_worker_fence`) and the
    /// executor refusal (`refuse_a_transition_foreign_to_the_executor`) against a
    /// moved epoch and ordinal. Its `generation_advanced` transition kind is
    /// written by nothing else, and delivery refuses it as unclassified.
    ///
    /// # Failure
    ///
    /// An unknown attempt is a typed refusal. A `run_ordinal` that does not ADVANCE
    /// the stored marker is a typed refusal: the marker is monotone per assignment
    /// by construction, so a non-advancing value means the caller is re-deciding a
    /// generation boundary it already crossed.
    #[cfg(any(test, feature = "test-support"))]
    pub fn advance_attempt_generation(
        &self,
        attempt_id: Ulid,
        run_ordinal: i64,
    ) -> KataResult<ClaimedAttempt> {
        self.in_writer_txn(|tx| Self::advance_attempt_generation_in_tx(tx, attempt_id, run_ordinal))
    }

    /// The generation allocation and its authorizing transition, on the caller's
    /// transaction. Fixture-only, like [`Self::advance_attempt_generation`].
    #[cfg(any(test, feature = "test-support"))]
    fn advance_attempt_generation_in_tx(
        tx: &Transaction<'_>,
        attempt_id: Ulid,
        run_ordinal: i64,
    ) -> KataResult<ClaimedAttempt> {
        let row: Option<(Vec<u8>, String, i64, i64)> = tx.query_row(
            "SELECT execution_id,stage_id,lease_epoch,run_ordinal FROM attempts WHERE attempt_id=?1",
            [attempt_id.to_bytes().as_slice()],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?)),
        ).optional().map_err(|error| KataError::Storage(format!("read generation source: {error}")))?;
        let Some((execution, stage_id, current_epoch, current_run)) = row else {
            return Err(KataError::Validation(format!(
                "operational.db has no attempt {attempt_id} to advance"
            )));
        };
        if run_ordinal <= current_run {
            return Err(KataError::Validation(format!(
                "operational.db attempt {attempt_id} is already at run ordinal {current_run}; refusing to advance to {run_ordinal}"
            )));
        }
        let execution_id = ulid_from_bytes(&execution)?;
        let attempt_ordinal = next_attempt_ordinal(tx, execution_id, &stage_id)?;
        let lease_epoch = current_epoch
            .checked_add(1)
            .ok_or_else(|| KataError::Validation("attempt generation epoch overflow".into()))?;
        tx.execute("UPDATE attempts SET attempt_ordinal=?1,lease_epoch=?2,run_ordinal=?3 WHERE attempt_id=?4",
            params![attempt_ordinal,lease_epoch,run_ordinal,attempt_id.to_bytes().as_slice()])
            .map_err(|error|KataError::Storage(format!("advance attempt generation: {error}")))?;
        let seq = record_transition(
            tx,
            &TransitionWrite {
                execution_id,
                kind: "generation_advanced",
                effect: TransitionEffect::RecordOnly {
                    scope: TransitionScope::Attempt { attempt_id },
                    resulting_state: "generation_advanced",
                },
                payload_json: b"{}",
                idempotency_key: None,
            },
        )?;
        tx.execute(
            "UPDATE attempts SET source_seq=?1 WHERE attempt_id=?2",
            params![seq, attempt_id.to_bytes().as_slice()],
        )
        .map_err(|error| {
            KataError::Storage(format!("stamp advanced attempt source seq: {error}"))
        })?;
        Ok(ClaimedAttempt {
            seq,
            attempt_ordinal,
            lease_epoch,
        })
    }

    /// Every attempt of ONE execution, joined to the lifecycle state its chain
    /// folds to, ordered by `(stage_id, attempt_ordinal)`.
    ///
    /// The per-execution half of the open-path seed. Served by
    /// `idx_attempts_execution`, the index the schema already carries for "the
    /// per-execution attempt scan the boot orphan sweep issues".
    ///
    /// An execution with no attempts — and an execution that does not exist —
    /// both return an empty vec rather than an error. That is deliberate and it is
    /// the EMPTY-DATABASE case: a caller reconstructing a registry must be able to
    /// distinguish "no attempts" from "lookup failed", and it does so by the
    /// `Result`, never by the length.
    pub fn attempts_for_execution(
        &self,
        execution_id: Ulid,
    ) -> KataResult<Vec<crate::operational::RecoveredAttempt>> {
        self.with_read(|conn| {
            recovered_attempts(
                conn,
                &format!(
                    "SELECT {RECOVERED_ATTEMPT_COLUMNS_SQL} \
                       FROM attempts a \
                       LEFT JOIN attempt_projection p \
                         ON p.execution_id = a.execution_id \
                        AND p.stage_id = a.stage_id \
                        AND p.attempt_ordinal = a.attempt_ordinal \
                      WHERE a.execution_id = ?1 \
                      ORDER BY a.stage_id ASC, a.attempt_ordinal ASC"
                ),
                params![execution_id.to_bytes().as_ref()],
            )
        })
    }

    /// Every attempt whose folded lifecycle state is NOT terminal, across every
    /// execution — the bounded active-state registry a boot reconstructs.
    ///
    /// # Invariant
    ///
    /// It returns the LIVE set directly, not the whole table: indexed active-state
    /// queries reconstruct bounded hot registries. A caller that needs a terminal
    /// attempt asks for it by execution ([`Self::attempts_for_execution`]) or
    /// reads the terminal transition, rather than paging the whole history into
    /// RAM at boot.
    ///
    /// The filter is anti-symmetric on purpose: an attempt is dropped only if its
    /// projection names a state this crate has CLASSIFIED as terminal
    /// ([`ATTEMPT_TERMINAL_STATES`](crate::operational::ATTEMPT_TERMINAL_STATES)). An attempt
    /// with no projection row at all — which the claim transaction makes
    /// unreachable through the API — is returned as LIVE, because both workspace
    /// reapers fail SAFE on an absent row and reaping a live execution's workspace
    /// is the expensive direction of that error.
    /// ONE attempt, joined to its lifecycle state and its authoritative assignment
    /// blob — the POINT LOOKUP form of [`Self::attempts_for_execution`].
    ///
    /// # Why this exists rather than filtering a scan
    ///
    /// A sweep re-reads its candidate at the instant it decides, once per
    /// candidate, so serving that from a per-execution scan would make the
    /// re-read quadratic in an execution's attempt count for no gain.
    /// [`Self::attempt`] alone cannot serve it either: it returns the ROW, and the
    /// sweep also needs the folded lifecycle state and the stage name, which
    /// lives only in the blob.
    ///
    /// Unlike [`Self::live_attempts`] this applies NO terminality filter. The
    /// caller is re-reading a specific attempt precisely to learn whether it has
    /// terminalized since discovery, and an answer that vanished on terminality
    /// would be indistinguishable from "never existed" — the absent-row misreading
    /// recovery must never make.
    pub fn recovered_attempt(
        &self,
        attempt_id: Ulid,
    ) -> KataResult<Option<crate::operational::RecoveredAttempt>> {
        self.with_read(|conn| {
            Ok(recovered_attempts(
                conn,
                &format!(
                    "SELECT {RECOVERED_ATTEMPT_COLUMNS_SQL} \
                       FROM attempts a \
                       LEFT JOIN attempt_projection p \
                         ON p.execution_id = a.execution_id \
                        AND p.stage_id = a.stage_id \
                        AND p.attempt_ordinal = a.attempt_ordinal \
                      WHERE a.attempt_id = ?1"
                ),
                params![attempt_id.to_bytes().as_ref()],
            )?
            .into_iter()
            .next())
        })
    }

    /// Every attempt parked `awaiting_approval` on an ADMITTING or RUNNING
    /// execution — ANY executor.
    ///
    /// The operator's gate list is built from this (the dispatcher's
    /// `parked_approval_gates`), and it CANNOT ride `live_attempts`'s consumer
    /// filter: the registry legitimately sheds `executor = 'main'` rows (its
    /// deadline/retry consumers have no worker legs for them), but a gated
    /// `workspace_effect` is exactly a main-executor `awaiting_approval`
    /// attempt. One listing for one question — the executor column rides the
    /// row so the caller can route the main rows at their own reader.
    ///
    /// The lifecycle join is the same fence `pending_workspace_effects` and
    /// `pending_work_applies` carry: a gate parked on a terminalizing
    /// execution is being settled by the drain and is nobody's pending
    /// decision.
    pub fn approval_gated_attempts(&self) -> KataResult<Vec<crate::operational::RecoveredAttempt>> {
        self.with_read(|conn| {
            recovered_attempts(
                conn,
                &format!(
                    "SELECT {RECOVERED_ATTEMPT_COLUMNS_SQL} \
                       FROM attempts a \
                       JOIN execution_lifecycle el \
                         ON el.execution_id = a.execution_id \
                        AND el.state IN ('admitting', 'running') \
                      LEFT JOIN attempt_projection p \
                         ON p.execution_id = a.execution_id \
                        AND p.stage_id = a.stage_id \
                        AND p.attempt_ordinal = a.attempt_ordinal \
                      WHERE p.state = 'awaiting_approval' \
                      ORDER BY a.attempt_id ASC"
                ),
                params![],
            )
        })
    }

    pub fn live_attempts(&self) -> KataResult<Vec<crate::operational::RecoveredAttempt>> {
        let placeholders = crate::operational::ATTEMPT_TERMINAL_STATES
            .iter()
            .map(|state| format!("'{state}'"))
            .collect::<Vec<_>>()
            .join(", ");
        self.with_read(|conn| {
            recovered_attempts(
                conn,
                &format!(
                    "SELECT {RECOVERED_ATTEMPT_COLUMNS_SQL} \
                       FROM attempts a \
                       LEFT JOIN attempt_projection p \
                         ON p.execution_id = a.execution_id \
                        AND p.stage_id = a.stage_id \
                        AND p.attempt_ordinal = a.attempt_ordinal \
                      WHERE p.state IS NULL OR p.state NOT IN ({placeholders}) \
                      ORDER BY a.attempt_id ASC"
                ),
                params![],
            )
        })
    }

    /// The execution one attempt belongs to, or a typed refusal naming the method.
    pub(super) fn require_attempt_execution(
        &self,
        attempt_id: Ulid,
        method: &str,
    ) -> KataResult<Ulid> {
        self.require_attempt(attempt_id, method)
            .map(|row| row.execution_id)
    }

    /// The attempt row, or a typed refusal naming the method.
    pub(super) fn require_attempt(&self, attempt_id: Ulid, method: &str) -> KataResult<AttemptRow> {
        self.attempt(attempt_id)?.ok_or_else(|| {
            KataError::Validation(format!(
                "operational.db has no attempt {attempt_id} for {method}"
            ))
        })
    }

    // -- dispatch ----------------------------------------------------------

    /// TEST-SUPPORT: the claim and the dispatch in ONE commit — the rows
    /// [`Self::claim_attempt`] then [`Self::dispatch_claimed_attempt`] write, through
    /// those doors' own validation and writers, minus the commit between them.
    ///
    /// Returns the dispatch transition's sequence.
    ///
    /// Production takes the two-commit path because the instant between them —
    /// the occurrence durable and authorized, no dispatch enqueued — is the crash
    /// window `after_occurrence_authorized_before_dispatch` names and a resumed
    /// runner's boot dispatch owns. A fused commit cannot produce that window, and a
    /// fixture that
    /// only wants a DISPATCHED attempt does not need it, so the composition lives
    /// here, off the production surface.
    ///
    /// # Failure
    ///
    /// A claim whose `worker_id` is `None` is refused — `dispatched` is a
    /// worker-attributed state and its wire variant has no shape for an absent
    /// placement. Everything [`Self::claim_attempt`] refuses, then everything
    /// [`Self::dispatch_claimed_attempt`] refuses.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn dispatch_attempt(
        &self,
        execution_id: Ulid,
        attempt_id: Ulid,
        command_id: Ulid,
        claim: &AttemptClaimSpec,
        command: &CommandSpec,
    ) -> KataResult<i64> {
        let worker_id = claim.worker_id.as_deref().ok_or_else(|| {
            KataError::Validation(format!(
                "operational.db refuses to dispatch attempt {attempt_id} fused with its \
                 claim: the claim carries no placement (`worker_id`), and `dispatched` is a \
                 worker-attributed state with no shape for an absent one"
            ))
        })?;
        let placement = normalize_placement(Some(worker_id))?;
        require_placement_for_state(
            attempt_id,
            AttemptExecutor::Worker,
            "dispatched",
            placement.as_deref(),
        )?;
        let prepared = self.prepare_claim(attempt_id, claim, None)?;
        self.in_writer_txn(|tx| {
            Self::claim_attempt_in_tx(tx, execution_id, attempt_id, claim, &prepared, None)?;
            match dispatch_claimed_attempt_in_tx(
                tx,
                &ClaimedDispatch {
                    execution_id,
                    attempt_id,
                    worker_id,
                    worker_incarnation: 0,
                    placement: placement.as_deref(),
                    command_id,
                    command,
                    domain: None,
                    expected: None,
                },
            )? {
                ClaimedDispatchDecision::Recorded(ClaimOutcome::Recorded { seq }) => Ok(seq),
                // Unreachable shapes, refused as invariant violations rather than
                // silently absorbed: the claim inserted this row inside THIS
                // transaction, so it can be neither already-placed nor superseded,
                // and a terminal-intent latch would have refused the claim's own
                // `record_transition` before this point.
                ClaimedDispatchDecision::Recorded(ClaimOutcome::AlreadyRecorded)
                | ClaimedDispatchDecision::Superseded
                | ClaimedDispatchDecision::RefusedTerminalIntent { .. } => {
                    Err(KataError::Internal(format!(
                        "fused claim+dispatch for attempt {attempt_id} reached a decision the \
                         same-transaction claim already forecloses"
                    )))
                }
            }
        })
    }
}

/// The refusal for parking an approval gate at an occurrence that already holds a
/// non-terminal attempt ([`OperationalDb::claim_attempt_parked_for_approval`]).
pub const APPROVAL_GATE_ALREADY_LIVE: &str = "approval_gate_already_live";

/// REFUSE a gate park at `occurrence_id` while any attempt at it is non-terminal, under the
/// caller's writer lock. Refused set: an attempt at the occurrence whose projected state is
/// absent or outside [`ATTEMPT_TERMINAL_STATES`](crate::operational::ATTEMPT_TERMINAL_STATES).
fn refuse_a_second_live_gate(
    tx: &rusqlite::Transaction<'_>,
    attempt_id: Ulid,
    occurrence_id: [u8; 32],
) -> KataResult<()> {
    let mut statement = tx
        .prepare(
            "SELECT a.attempt_id, p.state FROM attempts a
               LEFT JOIN attempt_projection p
                 ON p.execution_id = a.execution_id AND p.stage_id = a.stage_id
                AND p.attempt_ordinal = a.attempt_ordinal
              WHERE a.occurrence_id = ?1
              ORDER BY a.attempt_id",
        )
        .map_err(|error| KataError::Storage(format!("prepare the gate's occurrence: {error}")))?;
    let rows: Vec<(Vec<u8>, Option<String>)> = statement
        .query_map(params![occurrence_id.as_slice()], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .and_then(Iterator::collect)
        .map_err(|error| KataError::Storage(format!("read the gate's occurrence: {error}")))?;
    for (live, state) in rows {
        if state
            .as_deref()
            .is_some_and(|state| crate::operational::ATTEMPT_TERMINAL_STATES.contains(&state))
        {
            continue;
        }
        return Err(KataError::Validation(format!(
            "operational.db refuses to park attempt {attempt_id} for approval \
             ({APPROVAL_GATE_ALREADY_LIVE}): attempt {} at occurrence {} is still `{}`, and one \
             occurrence holds at most one live gate",
            crate::operational::ulid_from_bytes(&live)?,
            hex::encode(occurrence_id),
            state.as_deref().unwrap_or("<no projected state>")
        )));
    }
    Ok(())
}

/// What [`OperationalDb::prepare_claim`] derives before the claim's transaction opens.
struct PreparedClaim {
    worker_id: Option<String>,
    payload: Vec<u8>,
}

/// The next attempt ordinal for `(execution_id, stage_id)`, allocated from the
/// transition CHAIN.
///
/// See [`OperationalDb::claim_attempt`] for why the chain and not `attempts`, and
/// not any re-run counter. `MAX + 1` over EVERY attempt-scope row for the pair —
/// including rows whose `attempt_id` a prune set to NULL — so a fresh claim steps
/// over them rather than colliding with a surviving `attempt_projection` row.
pub(crate) fn next_attempt_ordinal(
    tx: &Transaction<'_>,
    execution_id: Ulid,
    stage_id: &str,
) -> KataResult<i64> {
    tx.query_row(
        "SELECT COALESCE(MAX(attempt_ordinal), -1) + 1 FROM transitions
          WHERE execution_id = ?1 AND scope = 'attempt' AND stage_id = ?2",
        params![execution_id.to_bytes().as_ref(), stage_id],
        |row| row.get(0),
    )
    .map_err(|error| KataError::Storage(format!("allocate attempt ordinal: {error}")))
}

/// Write ONE dispatch command: the durable `attempt_commands` row at `lease_epoch`.
///
/// Shared by the fused [`OperationalDb::dispatch_attempt`] and the advancing
/// [`OperationalDb::dispatch_claimed_attempt`] so the two dispatch doors cannot
/// drift into writing different command shapes.
pub(super) fn insert_attempt_command(
    tx: &Transaction<'_>,
    attempt_id: Ulid,
    command_id: Ulid,
    lease_epoch: i64,
    command: &CommandSpec,
    now_ms: i64,
) -> KataResult<()> {
    tx.execute(
        "INSERT INTO attempt_commands
             (command_id, attempt_id, lease_epoch, command_json, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            command_id.to_bytes().as_ref(),
            attempt_id.to_bytes().as_ref(),
            lease_epoch,
            command.command_json,
            now_ms,
        ],
    )
    .map_err(|error| KataError::Storage(format!("insert attempt command: {error}")))?;
    Ok(())
}

/// Whether the attempt's CURRENT generation already stands `dispatched` on
/// exactly `placement` — i.e. whether re-presenting that placement would record a
/// fact the chain already holds.
///
/// Reads the folded state from `attempt_projection` (the one advancing
/// representation) joined to the attempt row's own placement column, both keyed
/// off the attempt's current coordinates. Reading the projection rather than
/// re-deriving the chain head is safe precisely because every transition-writing
/// transaction folds its projection in the SAME commit, which is the property
/// `verify_projection_integrity` adjudicates.
pub(super) fn attempt_is_already_placed(
    tx: &Transaction<'_>,
    attempt_id: Ulid,
    placement: Option<&str>,
) -> KataResult<bool> {
    let row: Option<(Option<String>, Option<String>)> = tx
        .query_row(
            "SELECT a.worker_id, p.state
               FROM attempts a
               LEFT JOIN attempt_projection p
                 ON p.execution_id = a.execution_id
                AND p.stage_id = a.stage_id
                AND p.attempt_ordinal = a.attempt_ordinal
              WHERE a.attempt_id = ?1",
            params![attempt_id.to_bytes().as_ref()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| KataError::Storage(format!("read attempt placement: {error}")))?;
    let Some((worker_id, state)) = row else {
        return Ok(false);
    };
    Ok(state.as_deref() == Some("dispatched") && worker_id.as_deref() == placement)
}
