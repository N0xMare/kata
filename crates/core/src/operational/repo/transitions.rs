//! Attempt-lifecycle mutators: main-side transitions, completion, attempt-scope
//! record appends, and the bounded outcome they carry.

use kata_types::error::{KataError, KataResult};
use rusqlite::{OptionalExtension, Transaction, params};
use ulid::Ulid;

#[cfg(doc)]
use crate::operational::UNATTRIBUTED_WORKER;
use crate::operational::attempt_payload::finalize_attempt_delivery;
use crate::operational::{
    ATTEMPT_TERMINAL_STATES, AttemptExecutor, AttemptRecordKind, MainSideTransition, OperationalDb,
    TransitionEffect, TransitionScope, TransitionWrite, now_ms, record_transition,
};

use super::placement::{
    normalize_placement, require_charge_for_state, require_output_for_state,
    require_placement_for_state,
};

/// Event-specific facts that are not represented by the attempt row.
/// The transaction adds its adjudicated `delivery` snapshot after updating the
/// row. A null output is preserved as a value; an absent output is omitted.
pub(in crate::operational) fn main_side_payload(transition: &MainSideTransition<'_>) -> Vec<u8> {
    let mut payload = serde_json::Map::new();
    if let Some(reason) = transition.reason {
        payload.insert(
            "reason".into(),
            serde_json::Value::String(reason.to_owned()),
        );
    }
    if let Some(output) = transition.output {
        payload.insert("output".into(), output.clone());
    }
    if let Some(charge) = transition.terminal_charge
        && let Ok(value) = serde_json::to_value(charge)
    {
        payload.insert("terminal_charge".into(), value);
    }
    // Serde's encoding, the one a worker-reported failure's payload carries.
    if let Some(verdict) = transition.verdict
        && let Ok(value) = serde_json::to_value(verdict)
    {
        payload.insert("verdict".into(), value);
    }
    serde_json::Value::Object(payload).to_string().into_bytes()
}

impl OperationalDb {
    // -- attempt-lifecycle mutators -----------------------------------------

    /// ADVANCE an attempt's lifecycle state, recording the authorizing transition
    /// and folding the projection in one commit.
    ///
    /// # Invariant
    ///
    /// THE MAIN-SIDE PATH, NOT THE INBOX PATH. A worker-REPORTED terminal frame
    /// enters through the inbox fold (`accept_worker_completion_with` /
    /// `adjudicate_worker_failure`), which dedupes it against the inbox before
    /// folding; a MAIN-side decision — a stall sweep declaring an attempt orphaned,
    /// a deadline sweep failing one — has no incoming frame to
    /// dedupe and must NOT synthesize one. Collapsing the two would either give the
    /// inbox a second acceptance writer or make every sweep
    /// decision look like a worker observation in the audit chain.
    ///
    /// # Failure
    ///
    /// An unknown attempt is a typed refusal. An advance after the attempt is
    /// terminal is refused by the attempt-scope chain latch, consuming no sequence.
    /// A worker-attributed state on an attempt that holds no placement is a typed
    /// refusal — see [`Self::record_main_side_transition`], which this delegates to
    /// so the check cannot be bypassed by picking the simpler entry point. So is
    /// `completed`, unconditionally: a bare advance carries no output and there is
    /// no column one could be read back from, so [`Self::complete_attempt`] is the
    /// only door to a completion.
    #[cfg(any(test, feature = "test-support"))]
    pub fn advance_attempt(&self, attempt_id: Ulid, state: &str) -> KataResult<i64> {
        self.record_main_side_transition(attempt_id, &MainSideTransition::bare(state))
    }

    /// COMPLETE an attempt on a MAIN-SIDE decision, carrying the output the
    /// deciding reader requires.
    ///
    /// The only door to a `completed` attempt-scope transition that does not go
    /// through the inbox seam. The output is a REQUIRED value rather
    /// than an `Option`, so "an attempt that finished with no record of what it
    /// produced" is unwritable from this door rather than refused a call later.
    ///
    /// # Failure
    ///
    /// The same refusals [`Self::record_main_side_transition`] applies: an unknown
    /// attempt, and — because `completed` is worker-attributed — an attempt whose
    /// row holds no placement.
    #[cfg(any(test, feature = "test-support"))]
    pub fn complete_attempt(
        &self,
        attempt_id: Ulid,
        output: &serde_json::Value,
    ) -> KataResult<i64> {
        self.record_main_side_transition(
            attempt_id,
            &MainSideTransition {
                output: Some(output),
                ..MainSideTransition::bare("completed")
            },
        )
    }

    /// ADVANCE an attempt on a MAIN-SIDE decision, carrying every durable fact the
    /// committed status establishes — state, placement, reason, park deadline,
    /// child binding — in ONE commit.
    ///
    /// # Invariant
    ///
    /// PLACEMENT IS ADJUDICATED AGAINST THE ROW, NOT THE ARGUMENT. The check reads
    /// the placement this transaction will LEAVE on the attempt (the incoming one
    /// when it carries one, the stored one when it does not, and NEITHER when the
    /// transition releases the worker), so an advance into `dispatched` / `running`
    /// / `completed` cannot land on an attempt whose row says no worker holds it.
    ///
    /// And that adjudicated value passes [`normalize_placement`] WHICHEVER branch it
    /// came from. Screening only the argument would let a stored
    /// [`UNATTRIBUTED_WORKER`] survive `require_placement_for_state` (which asks only
    /// whether a placement is PRESENT) and be written straight back by the UPDATE
    /// below, advance after advance, until `attempt_delivery` copied it onto a
    /// `Completed` envelope. The value bound to `worker_id = ?` and the value the
    /// chokepoint screens are the same expression.
    ///
    /// The advancing path enforces the placement rule as `claim_attempt` and
    /// `dispatch_claimed_attempt` do; otherwise the class unrepresentable at claim time
    /// would be reachable one mutator over — a fixture claiming at `pending` with no
    /// placement and then advancing to `dispatched` would produce a row whose state
    /// asserted a worker and whose `worker_id` was NULL, which the delivery plane
    /// can only refuse — safely, and far too late to recover the fact.
    ///
    /// # The payload, and why it is not a restatement
    ///
    /// `reason` rides in the transition payload because that is where
    /// `kata_workflow::attempt_delivery::envelope_for` reads it from, and five of
    /// the states reachable here build a wire variant with a REQUIRED reason. So
    /// does `output`, for the same reason and a sharper consequence: the mapping
    /// copies `payload.output` onto the wire envelope and the runner's fold
    /// returns `Err` on a `Completed` event carrying none, so a completion
    /// recorded without it is UNFOLDABLE rather than merely lossy
    /// ([`require_output_for_state`]). The payload deliberately carries NO `kind`:
    /// the delivery mapping cross-checks `payload.kind` against `resulting_state`
    /// to catch a seam that disagrees with itself, and a main-side mutator writing
    /// both from one value would turn that independent check into a tautology.
    ///
    /// # And so does every other PER-FRAME fact
    ///
    /// The placement, the child binding and the START ANCHOR ride it too, because
    /// reconstructing them from the attempt's CURRENT row is right for the live
    /// projector and wrong for every cold rebuild, and a chain `fold_to_head` is a cold
    /// rebuild by construction. See [`main_side_payload`]'s invariant for the reading
    /// rule and [`MainSideTransition::started_at_ms`] for why the anchor could not
    /// simply stay a column.
    ///
    /// The anchor is WRITTEN: an advance into `running` stamps it if unset, a
    /// releasing transition clears it, anything else carries it forward. With only
    /// the clearing half, a `Bound::Time` execution would restart its walk-away
    /// clock on every resume.
    ///
    /// # Failure
    ///
    /// An unknown attempt is a typed refusal — this ADVANCES an attempt, and
    /// creating one is a different transaction with different coordinates. An
    /// advance after the attempt is terminal is refused by the attempt-scope chain
    /// latch, consuming no sequence.
    pub fn record_main_side_transition(
        &self,
        attempt_id: Ulid,
        transition: &MainSideTransition<'_>,
    ) -> KataResult<i64> {
        self.record_main_side_transition_inner(attempt_id, transition, SettlementGuard::None)?
            .ok_or_else(|| {
                KataError::Storage(
                    "an unconditional main-side transition answered no sequence".to_owned(),
                )
            })
    }

    /// [`Self::record_main_side_transition`], recorded ONLY IF the attempt is still LIVE
    /// when the WRITER TRANSACTION reads it.
    ///
    /// `Ok(None)`, writing nothing, when the attempt's projected state is terminal (or
    /// it has no projection) at the moment the write lock is held. This is the
    /// settlement half of "exactly one of accept or settle wins": a caller that read
    /// the attempt live OUTSIDE the transaction and then lost the race to an accepting
    /// completion gets a no-op, not a latch refusal it would have to interpret, and the
    /// accepting writer's own fence (`current_worker_fence`, read under the same lock)
    /// is the other half.
    ///
    /// # Errors
    ///
    /// [`Self::record_main_side_transition`]'s, other than the terminal latch.
    pub fn record_main_side_transition_if_live(
        &self,
        attempt_id: Ulid,
        transition: &MainSideTransition<'_>,
    ) -> KataResult<Option<i64>> {
        self.record_main_side_transition_inner(attempt_id, transition, SettlementGuard::Live)
    }

    /// [`Self::record_main_side_transition`], recorded ONLY IF the start-deadline leg's
    /// whole premise still holds when the WRITER TRANSACTION reads it:
    ///
    /// * the attempt is `dispatched` with NO recorded start;
    /// * no other live attempt placed on `worker` has a recorded start (it would be
    ///   queued behind that one, which is backpressure, not loss);
    /// * more than `window_ms` has passed at `now_ms` since the LATER of its dispatch and
    ///   the moment the worker's slot last FREED — the latest `finished_at_ms` of any
    ///   attempt on `worker` that started — which is the anchor the worker applies its
    ///   own start deadline from (`slot_free_since_ms`). Without it, the instant one
    ///   started attempt finished, every capsule long queued behind it would be overdue
    ///   at once while the worker is just starting the next.
    ///
    /// `Ok(None)`, writing nothing, when any part fails. The sweep that calls this chose
    /// its candidates from a snapshot and then awaited a network send per settlement, so
    /// by the time it writes the worker's start checkpoint may have folded (the attempt
    /// is `running`, its container live); settling on the snapshot would record "did not
    /// start" against a running container and send the stop that kills it.
    ///
    /// # Errors
    ///
    /// [`Self::record_main_side_transition`]'s, other than the terminal latch.
    pub fn record_main_side_transition_if_start_overdue(
        &self,
        attempt_id: Ulid,
        overdue: StartOverdue<'_>,
        transition: &MainSideTransition<'_>,
    ) -> KataResult<Option<i64>> {
        self.record_main_side_transition_inner(
            attempt_id,
            transition,
            SettlementGuard::StartOverdue(overdue),
        )
    }

    /// [`Self::record_main_side_transition`], recorded ONLY IF the attempt is still live
    /// AND NOTHING HAS DISPATCHED IT when the WRITER TRANSACTION reads it — no
    /// `dispatched_at_ms` and no `attempt_commands` row, the same conjunction
    /// [`Self::undispatched_attempt_at_occurrence`] reads.
    ///
    /// This is the premise that makes PROVEN NOT PERFORMED honest for a CLAIMED capsule
    /// attempt: a capsule frame is sent only after `dispatch_claimed_attempt` has committed
    /// the placement and its command, so an attempt with neither, read under the lock
    /// every dispatch takes, has not been sent anywhere and cannot be until this commit
    /// has made it terminal.
    ///
    /// `Ok(None)`, writing nothing, when the attempt is terminal, has no projection, or
    /// carries either half of a dispatch.
    ///
    /// # Errors
    ///
    /// [`Self::record_main_side_transition`]'s, other than the terminal latch.
    pub fn record_main_side_transition_if_undispatched(
        &self,
        attempt_id: Ulid,
        transition: &MainSideTransition<'_>,
    ) -> KataResult<Option<i64>> {
        self.record_main_side_transition_inner(
            attempt_id,
            transition,
            SettlementGuard::Undispatched,
        )
    }

    fn record_main_side_transition_inner(
        &self,
        attempt_id: Ulid,
        transition: &MainSideTransition<'_>,
        guard: SettlementGuard<'_>,
    ) -> KataResult<Option<i64>> {
        let execution_id =
            self.require_attempt_execution(attempt_id, "record_main_side_transition")?;
        let placement = normalize_placement(transition.worker_id)?;
        let payload = main_side_payload(transition);
        let prepared = transition
            .output
            .map(|output| self.prepare_offloaded_output(execution_id, output, payload.len()))
            .transpose()?
            .flatten();
        let payload = if let Some(output) = &prepared {
            let mut payload: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|error| KataError::Serialization(error.to_string()))?;
            output.write_fields(
                payload
                    .as_object_mut()
                    .expect("main-side payload is an object"),
            );
            serde_json::to_vec(&payload)
                .map_err(|error| KataError::Serialization(error.to_string()))?
        } else {
            payload
        };
        self.in_writer_txn(|tx| {
            if !guard.holds(tx, attempt_id)? {
                return Ok(None);
            }
            record_main_side_transition_in_tx(
                tx,
                execution_id,
                attempt_id,
                transition,
                placement.as_deref(),
                &payload,
                prepared.as_ref(),
            )
            .map(Some)
        })
    }

    /// AMEND a terminal attempt's recorded outcome, as a real `outcome_amended`
    /// transition on the chain.
    ///
    /// # Invariant
    ///
    /// AN AMENDMENT IS A TRANSITION, NOT A MIRROR WRITE. An amendment written to a
    /// derived mirror only — no event — on an already-terminal assignment would be
    /// unreproducible from the authoritative log. Here the amendment is appended to
    /// the retained chain, so a rebuild reproduces it.
    ///
    /// It is RECORD-ONLY: the attempt is already terminal and the amendment does
    /// not move its lifecycle state. That is also what lets it pass the
    /// attempt-scope terminal latch, which admits record-only appends precisely so
    /// a late, real fact about a decided attempt is retained rather than lost.
    ///
    /// # Failure
    ///
    /// An unknown attempt is a typed refusal. An outcome larger than
    /// [`MAX_ATTEMPT_OUTCOME_BYTES`] is REPLACED by a bounded truncation marker
    /// recording the original size, so the durable footprint stays bounded and the
    /// amendment still lands — the plane never silently drops the fact, and never
    /// grows without limit either.
    pub fn amend_attempt_outcome(&self, attempt_id: Ulid, outcome_json: &[u8]) -> KataResult<i64> {
        let bounded = bound_attempt_outcome(outcome_json);
        self.record_attempt_append(attempt_id, AttemptRecordKind::OutcomeAmended, &bounded)
    }

    /// APPEND one immutable record to an attempt's chain, folding NOTHING — the
    /// invocation family's chain home.
    ///
    /// # What this is, and why it needs no schema version
    ///
    /// [`Self::amend_attempt_outcome`]'s body, generalized over
    /// [`AttemptRecordKind`] and made the ONE construction of a record-only
    /// attempt-scope append. The record rides `transitions.payload_json`, which
    /// already exists; there is no new column, no new table, and therefore no
    /// version to allocate.
    ///
    /// # Invariant
    ///
    /// RECORD-ONLY, ALWAYS. [`TransitionEffect::RecordOnly`] is not a parameter of
    /// this door: an invocation record and an amended outcome are FACTS ABOUT an
    /// attempt, not lifecycle edges, and folding either would put a value in
    /// `attempt_projection` that no observation justifies (the exact defect
    /// `RecordOnly` exists to prevent). Record-only is also what carries these
    /// appends past the attempt-scope terminal latch, which admits them precisely so
    /// a late, real fact about a decided attempt is retained rather than lost.
    ///
    /// # Invariant
    ///
    /// THE ATTEMPT MUST EXIST, AND ITS COORDINATES ARE RESOLVED RATHER THAN
    /// SUPPLIED. `require_attempt_execution` is the same probe every other
    /// attempt-scope mutator on this type opens with, so an append cannot be
    /// attributed to an attempt this plane does not hold — the `attempt_id IS NULL`
    /// case the reader fails CLOSED on is therefore unreachable through this door.
    ///
    /// # Failure
    ///
    /// An unknown attempt is a typed refusal naming the attempt. Outcome amendments
    /// use the current output envelope and CAS threshold; other payloads remain
    /// verbatim. Bounding is the CALLER's, because the two kinds bound
    /// differently — an oversized amended outcome is REPLACED by a truncation marker
    /// (a marker is still a readable outcome), while an invocation record that was
    /// truncated could not decode at all and the reader fails closed on it.
    pub fn record_attempt_append(
        &self,
        attempt_id: Ulid,
        kind: AttemptRecordKind,
        payload_json: &[u8],
    ) -> KataResult<i64> {
        let execution_id = self.require_attempt_execution(attempt_id, kind.as_str())?;
        let prepared = if kind == AttemptRecordKind::OutcomeAmended {
            let output: serde_json::Value = serde_json::from_slice(payload_json)
                .map_err(|error| KataError::Serialization(error.to_string()))?;
            Some(self.prepare_output(execution_id, &output)?)
        } else {
            None
        };
        let encoded = prepared
            .as_ref()
            .map(|output| kata_types::idempotency::canonicalize_args(&output.envelope()));
        let payload_json = encoded.as_deref().unwrap_or(payload_json);
        self.in_writer_txn(|tx| {
            if let Some(output) = &prepared {
                output.record_root(tx)?;
            }
            record_transition(
                tx,
                &TransitionWrite {
                    execution_id,
                    kind: kind.as_str(),
                    effect: TransitionEffect::RecordOnly {
                        scope: TransitionScope::Attempt { attempt_id },
                        resulting_state: kind.as_str(),
                    },
                    payload_json,
                    idempotency_key: None,
                },
            )
        })
    }

    /// Record an informational observation without changing attempt lifecycle.
    /// Raced absence, terminal settlement or replacement is not a new stall.
    pub fn record_attempt_stalled(
        &self,
        attempt_id: Ulid,
        worker_id: &str,
        last_heartbeat_at_ms: i64,
        stalled_for_secs: i64,
    ) -> KataResult<Option<i64>> {
        if last_heartbeat_at_ms < 0 || stalled_for_secs < 0 {
            return Err(KataError::Validation("negative stalled observation".into()));
        }
        self.in_writer_txn(|tx| {
            let row: Option<(Vec<u8>, String, Option<String>)> = tx
                .query_row(
                    "SELECT a.execution_id, p.state, a.worker_id FROM attempts a
                 LEFT JOIN attempt_projection p ON p.execution_id=a.execution_id
                    AND p.stage_id=a.stage_id AND p.attempt_ordinal=a.attempt_ordinal
                 WHERE a.attempt_id=?1",
                    [attempt_id.to_bytes().as_slice()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(|e| KataError::Storage(format!("read stalled attempt: {e}")))?;
            let Some((execution, lifecycle, worker)) = row else {
                return Ok(None);
            };
            if worker.as_deref() != Some(worker_id)
                || matches!(
                    lifecycle.as_str(),
                    "completed" | "failed" | "cancelled" | "orphaned"
                )
            {
                return Ok(None);
            }
            let execution_id = crate::operational::ulid_from_bytes(&execution)?;
            let seq = record_transition(
                tx,
                &TransitionWrite {
                    execution_id,
                    kind: "attempt_stalled",
                    effect: TransitionEffect::RecordOnly {
                        scope: TransitionScope::Attempt { attempt_id },
                        resulting_state: "attempt_stalled",
                    },
                    payload_json: &serde_json::json!({
                        "last_heartbeat_at_ms": last_heartbeat_at_ms,
                        "stalled_for_secs": stalled_for_secs
                    })
                    .to_string()
                    .into_bytes(),
                    idempotency_key: None,
                },
            )?;
            finalize_attempt_delivery(tx, seq, attempt_id)?;
            Ok(Some(seq))
        })
    }

    /// Advance an attempt's durable SAFE POINT under a `MAX` clamp.
    ///
    /// # Invariant
    ///
    /// THE NO-REWIND PROPERTY DOES NOT DEPEND ON CALLERS. The clamp is in the SQL,
    /// so a caller presenting a stale checkpoint — a redelivered worker frame, a
    /// racing sweep — cannot move the safe point backwards and cause work already
    /// proven done to be re-run. Returns the safe point in force AFTER the clamp,
    /// so a caller can see that its value did not win.
    pub fn record_attempt_safe_point(&self, attempt_id: Ulid, checkpoint: i64) -> KataResult<i64> {
        if checkpoint < 0 {
            return Err(KataError::Validation(format!(
                "operational.db refuses a negative safe point {checkpoint} for attempt \
                 {attempt_id}"
            )));
        }
        let execution_id =
            self.require_attempt_execution(attempt_id, "record_attempt_safe_point")?;
        self.in_writer_txn(|tx| {
            tx.execute(
                "UPDATE attempts
                    SET last_checkpoint = MAX(COALESCE(last_checkpoint, -1), ?1)
                  WHERE attempt_id = ?2",
                params![checkpoint, attempt_id.to_bytes().as_ref()],
            )
            .map_err(|error| KataError::Storage(format!("record attempt safe point: {error}")))?;
            let checkpoint = tx
                .query_row(
                    "SELECT last_checkpoint FROM attempts WHERE attempt_id = ?1",
                    params![attempt_id.to_bytes().as_ref()],
                    |row| row.get::<_, Option<i64>>(0),
                )
                .map_err(|error| KataError::Storage(format!("read attempt safe point: {error}")))?
                .ok_or_else(|| {
                    KataError::Storage(format!("attempt {attempt_id} lost its safe point"))
                })?;
            record_transition(
                tx,
                &TransitionWrite {
                    execution_id,
                    kind: "attempt_safe_point",
                    effect: TransitionEffect::RecordOnly {
                        scope: TransitionScope::Attempt { attempt_id },
                        resulting_state: "attempt_safe_point",
                    },
                    payload_json: &serde_json::json!({"last_checkpoint": checkpoint})
                        .to_string()
                        .into_bytes(),
                    idempotency_key: None,
                },
            )?;
            Ok(checkpoint)
        })
    }
}

/// The durable cap on one amended attempt outcome (64 MiB). A wider bound would
/// change the data directory's footprint contract as a side effect of an
/// amendment.
pub(crate) const MAX_ATTEMPT_OUTCOME_BYTES: usize = 64 * 1024 * 1024;

/// Bound an amended outcome, replacing an oversized value with a small structured
/// marker recording its original size.
///
/// Truncating rather than refusing is deliberate: a refusal would leave the
/// attempt's outcome permanently un-amendable, which is strictly worse than a
/// bounded marker that says what was dropped and why.
fn bound_attempt_outcome(outcome_json: &[u8]) -> Vec<u8> {
    if outcome_json.len() <= MAX_ATTEMPT_OUTCOME_BYTES {
        return outcome_json.to_vec();
    }
    kata_types::idempotency::canonicalize_args(&serde_json::json!({
        "_kata_output_truncated": true,
        "original_size_bytes": outcome_json.len(),
    }))
}

/// The start-deadline leg's premise, for
/// [`OperationalDb::record_main_side_transition_if_start_overdue`].
#[derive(Clone, Copy, Debug)]
pub struct StartOverdue<'a> {
    /// The worker the attempt is placed on.
    pub worker: &'a str,
    /// The sweep's instant.
    pub now_ms: i64,
    /// The node's start deadline plus the main's grace.
    pub window_ms: i64,
}

/// What a main-side transition must still find true UNDER THE WRITER LOCK to be
/// recorded — the settlement legs' premises, re-read where a racing writer cannot move
/// them.
#[derive(Clone, Copy, Debug)]
pub(super) enum SettlementGuard<'a> {
    /// Unconditional.
    None,
    /// The attempt's projected state is not terminal.
    Live,
    /// See [`OperationalDb::record_main_side_transition_if_start_overdue`].
    StartOverdue(StartOverdue<'a>),
    /// See [`OperationalDb::record_main_side_transition_if_undispatched`].
    Undispatched,
}

impl SettlementGuard<'_> {
    pub(super) fn holds(
        self,
        tx: &rusqlite::Transaction<'_>,
        attempt_id: Ulid,
    ) -> KataResult<bool> {
        if matches!(self, Self::None) {
            return Ok(true);
        }
        let row: Option<(String, Option<i64>, Option<i64>)> = tx
            .query_row(
                "SELECT p.state, a.started_at_ms, a.dispatched_at_ms FROM attempts a \
                   JOIN attempt_projection p \
                    ON p.execution_id = a.execution_id AND p.stage_id = a.stage_id \
                   AND p.attempt_ordinal = a.attempt_ordinal \
                 WHERE a.attempt_id = ?1",
                params![attempt_id.to_bytes().as_ref()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|error| KataError::Storage(format!("read attempt liveness: {error}")))?;
        let Some((state, started_at_ms, dispatched_at_ms)) = row else {
            return Ok(false);
        };
        let overdue = match self {
            Self::None => return Ok(true),
            Self::Live => return Ok(!ATTEMPT_TERMINAL_STATES.contains(&state.as_str())),
            // `undispatched_attempt_at_occurrence`'s conjunction, for its reason: the
            // dispatching transaction writes both halves, so a row where they disagree is
            // not one this guard may act on.
            Self::Undispatched => {
                if ATTEMPT_TERMINAL_STATES.contains(&state.as_str()) || dispatched_at_ms.is_some() {
                    return Ok(false);
                }
                let commanded: bool = tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM attempt_commands WHERE attempt_id = ?1)",
                        params![attempt_id.to_bytes().as_ref()],
                        |row| row.get(0),
                    )
                    .map_err(|error| {
                        KataError::Storage(format!("read the attempt's dispatch command: {error}"))
                    })?;
                return Ok(!commanded);
            }
            Self::StartOverdue(overdue) => overdue,
        };
        let Some(dispatched_at_ms) = dispatched_at_ms else {
            return Ok(false);
        };
        if state != "dispatched" || started_at_ms.is_some() {
            return Ok(false);
        }
        // THE WORKER'S STARTED HISTORY, read in two BOUNDED queries over
        // `idx_attempts_worker_started` rather than one scan of every attempt this
        // worker ever started — under the write lock, on every settlement the sweep
        // makes. Both exclude the candidate by construction: it has no recorded start
        // (checked just above), so it is not in the partial index.
        //
        // A `finished_at_ms` is stamped only by a TERMINAL
        // transition and the terminal latch refuses every later one, so a sibling with
        // one is terminal; the live-sibling read therefore looks only at the unfinished
        // ones (still checking each one's projected state, so a terminal row that was
        // never stamped is not mistaken for a live one), and the latest freed slot is
        // the MAX over all of them.
        let storage =
            |error: rusqlite::Error| KataError::Storage(format!("read the worker's slot: {error}"));
        let mut unfinished = tx
            .prepare(START_OVERDUE_UNFINISHED_SIBLINGS_SQL)
            .map_err(storage)?;
        let unfinished = unfinished
            .query_map(params![overdue.worker], |row| row.get::<_, String>(0))
            .and_then(Iterator::collect::<Result<Vec<_>, _>>)
            .map_err(storage)?;
        if unfinished
            .iter()
            .any(|sibling_state| !ATTEMPT_TERMINAL_STATES.contains(&sibling_state.as_str()))
        {
            return Ok(false);
        }
        let freed: Option<i64> = tx
            .query_row(
                START_OVERDUE_SLOT_FREED_SQL,
                params![overdue.worker],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage)?;
        let anchor = freed.map_or(dispatched_at_ms, |freed| dispatched_at_ms.max(freed));
        Ok(overdue.now_ms.saturating_sub(anchor) > overdue.window_ms)
    }
}

/// The start-overdue guard's LIVE-SIBLING read: the projected state of every attempt on
/// the worker that started and has not finished. Bounded by the worker's unfinished
/// attempts, through `idx_attempts_worker_started`.
pub(super) const START_OVERDUE_UNFINISHED_SIBLINGS_SQL: &str = "SELECT p.state FROM attempts a \
       JOIN attempt_projection p ON p.execution_id = a.execution_id \
        AND p.stage_id = a.stage_id AND p.attempt_ordinal = a.attempt_ordinal \
     WHERE a.worker_id = ?1 AND a.started_at_ms IS NOT NULL AND a.finished_at_ms IS NULL";

/// The start-overdue guard's SLOT-FREED read: the latest `finished_at_ms` of any attempt
/// on the worker that started — the LAST entry of the worker's finished range in
/// `idx_attempts_worker_started`, read `ORDER BY … DESC LIMIT 1` so the planner walks the
/// index backwards and stops at one row.
pub(super) const START_OVERDUE_SLOT_FREED_SQL: &str = "SELECT finished_at_ms FROM attempts \
     WHERE worker_id = ?1 AND started_at_ms IS NOT NULL AND finished_at_ms IS NOT NULL \
     ORDER BY finished_at_ms DESC LIMIT 1";

/// The body of [`OperationalDb::record_main_side_transition`] after its premise, ON THE
/// CALLER'S TRANSACTION — so the approval door's reject can record its decision and the
/// `failed` terminal it causes as one commit. `placement` is the normalized
/// `transition.worker_id`, `payload` the [`main_side_payload`] (with any offloaded output
/// fields written in), `prepared` that offloaded output.
pub(in crate::operational) fn record_main_side_transition_in_tx(
    tx: &Transaction<'_>,
    execution_id: Ulid,
    attempt_id: Ulid,
    transition: &MainSideTransition<'_>,
    placement: Option<&str>,
    payload: &[u8],
    prepared: Option<&crate::operational::output::PreparedOutput>,
) -> KataResult<i64> {
    let stored = tx
        .query_row(
            "SELECT worker_id, started_at_ms, executor, dispatched_at_ms IS NOT NULL
               FROM attempts WHERE attempt_id = ?1",
            params![attempt_id.to_bytes().as_ref()],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            },
        )
        .optional()
        .map_err(|error| KataError::Storage(format!("read attempt row facts: {error}")))?;
    let (stored_worker, stored_anchor, executor, dispatched) = stored.unwrap_or((
        None,
        None,
        AttemptExecutor::Worker.as_str().to_owned(),
        false,
    ));
    let executor = AttemptExecutor::from_column(&executor)?;
    // The placement this commit LEAVES on the row: released by a park or a
    // requeue, replaced by an incoming one, otherwise the stored one.
    //
    // THE READ-BACK IS NORMALIZED TOO. This branch is the value bound to the
    // UPDATE's `worker_id = ?`, so a stored value that reaches it un-screened is
    // a value written to the column without passing the chokepoint, which would
    // let a sentinel row propagate advance after advance and surface as
    // `Completed { worker_id: "unknown" }` on the wire.
    // `require_placement_for_state` could not catch it: it only asks whether
    // a placement is present.
    let effective = if transition.releases_worker() {
        None
    } else if let Some(worker) = placement {
        Some(worker.to_owned())
    } else {
        normalize_placement(stored_worker.as_deref())?
    };
    // The START ANCHOR this commit LEAVES. An advance into `running` stamps it if
    // unset, every releasing transition (a requeue to `pending`, a child park)
    // clears it, and a transition that neither starts nor releases carries the
    // stored value forward. With only the CLEAR half the column would be
    // permanently NULL on a fresh plane and a chain fold could never absorb an
    // anchor at all.
    //
    // THE CALLER'S CARRY IS PREFERRED OVER THIS CLOCK. A caller that already holds the
    // anchor (capsule settlement's `fold_capsule_start` passes the worker-reported start)
    // must not have it replaced by a second, independent clock read. `now_ms()` remains
    // only for a caller that carries none, so a bare `MainSideTransition::bare("running")`
    // still stamps something rather than leaving the column NULL.
    //
    // The STORED value still wins over both: an anchor already recorded on
    // this generation must not move on a re-ACK — a monotone, get-or-insert rule.
    let anchor = if transition.releases_worker() {
        None
    } else if transition.state == "running" {
        stored_anchor
            .or(transition.started_at_ms)
            .or(Some(now_ms()))
    } else {
        stored_anchor
    };
    require_placement_for_state(attempt_id, executor, transition.state, effective.as_deref())?;
    require_output_for_state(attempt_id, transition.state, transition.output)?;
    require_charge_for_state(
        attempt_id,
        transition.state,
        dispatched,
        transition.terminal_charge,
    )?;
    // Capture event-specific inputs now; capture adjudicated row facts
    // after the update, still inside this transaction.
    if let Some(output) = &prepared {
        output.record_root(tx)?;
    }
    let seq = record_transition(
        tx,
        &TransitionWrite {
            execution_id,
            kind: "attempt_advanced",
            effect: TransitionEffect::Attempt {
                attempt_id,
                state: transition.state,
            },
            payload_json: payload,
            idempotency_key: None,
        },
    )?;
    tx.execute(
        "UPDATE attempts
            SET source_seq = ?1,
                worker_id = ?2,
                child_execution_id = COALESCE(?3, child_execution_id),
                dispatched_at_ms = CASE WHEN ?4 THEN NULL ELSE dispatched_at_ms END,
                started_at_ms = ?8,
                finished_at_ms = CASE WHEN ?5 THEN ?6 ELSE finished_at_ms END
          WHERE attempt_id = ?7",
        params![
            seq,
            effective,
            transition
                .child_execution_id
                .map(|child| child.to_bytes().to_vec()),
            transition.releases_worker(),
            ATTEMPT_TERMINAL_STATES.contains(&transition.state),
            now_ms(),
            attempt_id.to_bytes().as_ref(),
            anchor,
        ],
    )
    .map_err(|error| KataError::Storage(format!("record main-side attempt transition: {error}")))?;
    finalize_attempt_delivery(tx, seq, attempt_id)?;
    Ok(seq)
}
