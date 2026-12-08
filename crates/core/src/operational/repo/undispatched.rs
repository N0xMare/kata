//! The UNDISPATCHED-STAGE class: admission, settlement and the folded state reads.

use kata_types::error::{KataError, KataResult};
use rusqlite::{OptionalExtension, params};
use ulid::Ulid;

#[cfg(doc)]
use crate::operational::UNATTRIBUTED_WORKER;
use crate::operational::{
    ATTEMPT_TERMINAL_STATES, ChainStageState, ClaimOutcome, OperationalDb, TransitionEffect,
    TransitionScope, TransitionWrite, UNDISPATCHED_STAGE_ADMITTED_KIND,
    UNDISPATCHED_STAGE_SETTLED_KIND, UndispatchedStageAdmission, UndispatchedStageOutcome,
    record_transition, ulid_from_bytes,
};

use super::executions::transition_exists_for_key;

/// The transition payload one UNDISPATCHED-STAGE transition writes.
///
/// # Invariant
///
/// IT CARRIES EVERY FACT THE DECIDING RUNNER READER CONSUMES FOR THIS CLASS,
/// because nothing else on this plane holds them. There is no `attempts` row for
/// an undispatched stage — that is what makes it this class — so the assignment
/// identity, the wire `stage_name`, the reason, the child binding and the output
/// have no other durable home here. The attempt-scope twin can be sparse precisely
/// because `attempts` carries its facts in columns.
///
/// `kind` is deliberately absent, for the same reason
/// [`OperationalDb::record_main_side_transition`]'s payload omits it: the delivery
/// mapping cross-checks a frame's `kind` against its `resulting_state` to catch a
/// seam that disagrees with itself, and writing both from one value would turn
/// that independent check into a tautology.
///
/// # Invariant
///
/// The sole producer of a stage-scope frame's payload. Callers provide a typed
/// [`UndispatchedStageOutcome`], not an independently composed delivery record.
pub(in crate::operational) fn undispatched_stage_payload(
    assignment_id: Ulid,
    stage_name: &str,
    outcome: &UndispatchedStageOutcome<'_>,
) -> Vec<u8> {
    let mut payload = serde_json::Map::new();
    payload.insert(
        "timing".to_string(),
        serde_json::json!({
            "finished_at_ms": outcome.finished_at_ms,
            "awaiting_approval_at_ms": outcome.awaiting_approval_at_ms,
        }),
    );
    payload.insert(
        "assignment_id".to_string(),
        serde_json::Value::String(assignment_id.to_string()),
    );
    payload.insert(
        "stage_name".to_string(),
        serde_json::Value::String(stage_name.to_string()),
    );
    if let Some(reason) = outcome.reason {
        payload.insert(
            "reason".to_string(),
            serde_json::Value::String(reason.to_string()),
        );
    }
    if let Some(child) = outcome.child_execution_id {
        payload.insert(
            "child_execution_id".to_string(),
            serde_json::Value::String(child.to_string()),
        );
    }
    if let Some(output) = outcome.output {
        payload.insert("output".to_string(), output.clone());
    }
    if let Some(charge) = outcome.terminal_charge
        && let Ok(value) = serde_json::to_value(charge)
    {
        payload.insert("terminal_charge".to_string(), value);
    }
    serde_json::to_vec(&serde_json::Value::Object(payload)).unwrap_or_else(|_| b"{}".to_vec())
}

impl OperationalDb {
    // -- the UNDISPATCHED-STAGE class ---------------------------------------

    /// ADMIT a stage the dispatcher will NEVER place on a worker: record its
    /// stage-scope `pending` transition under the assignment's globally-unique
    /// admission key, in one transaction.
    ///
    /// It advances NO projection — see `# RECORD-ONLY` below, which is where the
    /// reason lives.
    ///
    /// # Why this class exists at STAGE scope
    ///
    /// A cache hit — and, by the same structural
    /// discriminator, every row the dispatcher inserts RAW rather than through its
    /// claiming admission door — dispatches nothing, so there is no attempt to
    /// claim. An attempt-scope terminal would be `Completed { worker_id: 'unknown' }`,
    /// the fabricated placement [`UNATTRIBUTED_WORKER`] documents this plane refuses
    /// to invent, and an attempt claimed at `pending` with no terminal
    /// writer available would sit in the bounded live registry forever. The fact
    /// that IS true — this stage was satisfied without dispatch — is a stage-scope
    /// fact, which is precisely why the worker-attribution constraint does not fit
    /// it.
    ///
    /// # Enforcement
    ///
    /// The dispatcher admits this class explicitly without a worker attempt.
    /// A missing or sentinel worker is not evidence of such an admission.
    ///
    /// The admission key is the CLASS MEMBERSHIP TEST, and the two admission doors
    /// are disjoint by construction: an assignment that already holds an `attempts`
    /// row is a typed refusal here, and
    /// [`Self::record_undispatched_stage_transition`] refuses any assignment this
    /// method did not admit. So a settlement cannot be recorded for a dispatchable
    /// attempt, an attempt cannot be claimed for a settled stage, and the chain
    /// itself — rather than a call-site convention — answers which class a row
    /// belongs to.
    ///
    /// # RECORD-ONLY, and that is not a weaker record
    ///
    /// The transition is appended to the chain — which IS the authority a chain
    /// reader folds — and deliberately advances NO projection. `stage_id` here is
    /// the row's CHAIN COORDINATE, which the schema requires for stage scope; it is
    /// NOT reliably the stage the row describes: the coordinate and the suffixed
    /// wire `stage_name` are separate arguments, so a `<base>#branch-failure` row
    /// admitted at `stage_id = base` would, folded, overwrite the base stage's own
    /// projection — a stage that COMPLETED — with `failed`.
    ///
    /// That corruption would also have been invisible:
    /// [`verify_projection_integrity`](OperationalDb::verify_projection_integrity)
    /// compares the stored projection against `rebuild_from_chain`, which
    /// reproduces the SAME wrong fold — a self-agreeing rebuild is blind to it. Not
    /// folding is what makes it unrepresentable rather than merely undetected, and
    /// the `transitions` CHECK refuses a folding stage row and no stage projection
    /// table exists to fold into.
    ///
    /// # Failure
    ///
    /// A re-presented admission is [`ClaimOutcome::AlreadyRecorded`], never a
    /// duplicate transition: the runner's synthetic-metadata emitters are
    /// deliberately re-entrant under the pure-fold resume boot, which re-applies an
    /// already-completed stage's frame and re-runs the emitting decision. An
    /// assignment that holds an attempt is a typed refusal naming both doors.
    ///
    /// # There is no work unit
    ///
    /// The admission records the stage's coordinates and its wire `stage_name`, and
    /// no dispatch frame.
    pub fn admit_undispatched_stage(
        &self,
        execution_id: Ulid,
        assignment_id: Ulid,
        stage_id: &str,
        stage_name: &str,
    ) -> KataResult<ClaimOutcome> {
        if self.attempt(assignment_id)?.is_some() {
            return Err(KataError::Validation(format!(
                "operational.db already holds attempt {assignment_id}; an assignment admitted \
                 through the claiming door is DISPATCHABLE and cannot also be admitted as an \
                 undispatched stage — one of the two call sites is wrong about whether this row \
                 can reach a worker"
            )));
        }
        self.admit_undispatched_stage_with(execution_id, assignment_id, stage_id, stage_name, None)
    }

    /// [`Self::admit_undispatched_stage`] and the `failed` settlement
    /// [`Self::record_undispatched_stage_transition`] would record after it, in ONE
    /// writer transaction.
    ///
    /// # Invariant
    ///
    /// NO CRASH LEAVES THE ROW PENDING. Committed as two transactions, a process death
    /// between them leaves a `pending` admission that no writer settles while its
    /// execution is resumed: a non-terminal stage that holds the execution's hot state
    /// and an in-flight slot, and that a closeout witness reads as live. One transaction
    /// leaves either nothing or the settled row. That is what the runner's walk-away row
    /// needs, because its once-per-execution read counts only a SETTLED row.
    ///
    /// # Failure
    ///
    /// As [`Self::admit_undispatched_stage`]: a re-presented admission is
    /// [`ClaimOutcome::AlreadyRecorded`] and writes nothing, settlement included; an
    /// assignment that holds an attempt is the same typed refusal.
    pub fn admit_failed_undispatched_stage(
        &self,
        execution_id: Ulid,
        assignment_id: Ulid,
        stage_id: &str,
        stage_name: &str,
        reason: &str,
    ) -> KataResult<ClaimOutcome> {
        if self.attempt(assignment_id)?.is_some() {
            return Err(KataError::Validation(format!(
                "operational.db already holds attempt {assignment_id}; an assignment admitted \
                 through the claiming door is DISPATCHABLE and cannot also be admitted as an \
                 undispatched stage — one of the two call sites is wrong about whether this row \
                 can reach a worker"
            )));
        }
        self.admit_undispatched_stage_with(
            execution_id,
            assignment_id,
            stage_id,
            stage_name,
            Some(reason),
        )
    }

    /// The admission body, and with `failed_reason` the `failed` settlement in the same
    /// transaction. The settlement carries no output, so nothing is offloaded outside it.
    fn admit_undispatched_stage_with(
        &self,
        execution_id: Ulid,
        assignment_id: Ulid,
        stage_id: &str,
        stage_name: &str,
        failed_reason: Option<&str>,
    ) -> KataResult<ClaimOutcome> {
        let key = crate::operational::undispatched_stage_admission_key(assignment_id);
        let outcome = |state, reason| UndispatchedStageOutcome {
            state,
            reason,
            child_execution_id: None,
            output: None,
            finished_at_ms: None,
            awaiting_approval_at_ms: None,
            terminal_charge: None,
        };
        let payload =
            undispatched_stage_payload(assignment_id, stage_name, &outcome("pending", None));
        let settlement = failed_reason.map(|reason| {
            undispatched_stage_payload(assignment_id, stage_name, &outcome("failed", Some(reason)))
        });
        self.in_writer_txn(|tx| {
            if transition_exists_for_key(tx, &key)? {
                return Ok(ClaimOutcome::AlreadyRecorded);
            }
            let seq = record_transition(
                tx,
                &TransitionWrite {
                    execution_id,
                    kind: UNDISPATCHED_STAGE_ADMITTED_KIND,
                    effect: TransitionEffect::RecordOnly {
                        scope: TransitionScope::Stage { stage_id },
                        resulting_state: "pending",
                    },
                    payload_json: &payload,
                    idempotency_key: Some(&key),
                },
            )?;
            if let Some(settlement) = &settlement {
                record_transition(
                    tx,
                    &TransitionWrite {
                        execution_id,
                        kind: UNDISPATCHED_STAGE_SETTLED_KIND,
                        effect: TransitionEffect::RecordOnly {
                            scope: TransitionScope::Stage { stage_id },
                            resulting_state: "failed",
                        },
                        payload_json: settlement,
                        idempotency_key: None,
                    },
                )?;
            }
            Ok(ClaimOutcome::Recorded { seq })
        })
    }

    /// SETTLE an admitted undispatched stage: record the stage-scope transition
    /// the committed status establishes, carrying its reason, its child
    /// binding and its OUTPUT — in one transaction.
    ///
    /// RECORD-ONLY, for the reason [`Self::admit_undispatched_stage`] states: the
    /// chain is what a chain reader folds, and this class's `stage_id` is a
    /// coordinate rather than a description of the stage it names.
    ///
    /// # Invariant
    ///
    /// THE COORDINATES ARE RESOLVED, NOT SUPPLIED. The canonical stage id and the
    /// wire `stage_name` are read back off the admission transition inside this
    /// transaction, so a caller cannot present a pair that disagrees with the one
    /// every earlier transition for the stage was attributed to. That is the same
    /// rule [`TransitionScope::Attempt`] applies one scope down, and it is enforced
    /// the same way — by there being no parameter through which a second pair could
    /// enter.
    ///
    /// # Failure
    ///
    /// An assignment with no admission is a typed refusal. It is NOT a silent
    /// no-op: this method is reached only from the dispatcher's paired main-side
    /// writer, which has already established membership by finding the admission,
    /// so reaching here without one means the two disagree — and a settlement
    /// attributed to a stage the chain never admitted would be a stage-scope
    /// transition with no history to fold onto.
    pub fn record_undispatched_stage_transition(
        &self,
        assignment_id: Ulid,
        outcome: &UndispatchedStageOutcome<'_>,
    ) -> KataResult<i64> {
        let Some(admission) = self.undispatched_stage_admission(assignment_id)? else {
            return Err(KataError::Validation(format!(
                "operational.db has no undispatched-stage admission for assignment \
                 {assignment_id}; a stage-scope settlement resolves its coordinates from the \
                 admission and must not invent them"
            )));
        };
        // NO work unit: it rides on the ADMISSION frame alone. See
        // `undispatched_stage_payload`.
        let payload = undispatched_stage_payload(assignment_id, &admission.stage_name, outcome);
        let prepared = outcome
            .output
            .map(|output| {
                self.prepare_offloaded_output(admission.execution_id, output, payload.len())
            })
            .transpose()?
            .flatten();
        let payload = if let Some(output) = &prepared {
            let mut payload: serde_json::Value = serde_json::from_slice(&payload)
                .map_err(|error| KataError::Serialization(error.to_string()))?;
            output.write_fields(payload.as_object_mut().expect("stage payload is an object"));
            serde_json::to_vec(&payload)
                .map_err(|error| KataError::Serialization(error.to_string()))?
        } else {
            payload
        };
        self.in_writer_txn(|tx| {
            let held = crate::operational::stage_records::stage_state(
                tx,
                admission.execution_id,
                assignment_id,
            )?;
            if ATTEMPT_TERMINAL_STATES.contains(&held.as_str()) {
                return Err(KataError::Validation(format!(
                    "undispatched stage {assignment_id} is already terminal"
                )));
            }
            if let Some(output) = &prepared {
                output.record_root(tx)?;
            }
            record_transition(
                tx,
                &TransitionWrite {
                    execution_id: admission.execution_id,
                    kind: UNDISPATCHED_STAGE_SETTLED_KIND,
                    effect: TransitionEffect::RecordOnly {
                        scope: TransitionScope::Stage {
                            stage_id: &admission.stage_id,
                        },
                        resulting_state: outcome.state,
                    },
                    payload_json: &payload,
                    idempotency_key: None,
                },
            )
        })
    }

    /// The admission ONE undispatched stage was recorded under, or `None` when the
    /// assignment is not a member of the class.
    ///
    /// # Invariant
    ///
    /// A POINT LOOKUP, served by `idx_transitions_idempotency`. Membership is
    /// therefore O(1) rather than a scan of the execution's chain, which matters
    /// because the dispatcher's paired main-side writer consults it on EVERY
    /// main-side transition of an assignment that holds no attempt.
    ///
    /// `None` means "record nothing here": the assignment the claiming door
    /// admitted has an attempt, and the attempt-scope writer owns it.
    pub fn undispatched_stage_admission(
        &self,
        assignment_id: Ulid,
    ) -> KataResult<Option<UndispatchedStageAdmission>> {
        let key = crate::operational::undispatched_stage_admission_key(assignment_id);
        self.with_read(|conn| {
            let row = conn
                .query_row(
                    "SELECT seq, execution_id, stage_id, payload_json FROM transitions
                      WHERE idempotency_key = ?1",
                    params![key],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, Vec<u8>>(1)?,
                            row.get::<_, Option<String>>(2)?,
                            row.get::<_, Vec<u8>>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(|error| {
                    KataError::Storage(format!("read undispatched stage admission: {error}"))
                })?;
            let Some((seq, execution_bytes, stage_id, payload_json)) = row else {
                return Ok(None);
            };
            let stage_id = stage_id.ok_or_else(|| {
                KataError::Storage(format!(
                    "operational.db undispatched-stage admission for assignment {assignment_id} \
                     at seq {seq} carries no stage id, which the schema CHECK forbids for stage \
                     scope"
                ))
            })?;
            let payload: serde_json::Value =
                serde_json::from_slice(&payload_json).map_err(|error| {
                    KataError::Storage(format!(
                        "decode undispatched stage admission payload at seq {seq}: {error}"
                    ))
                })?;
            let stage_name = payload
                .get("stage_name")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    KataError::Storage(format!(
                        "operational.db undispatched-stage admission at seq {seq} carries no \
                         `stage_name`; the deciding runner reader keys on it, so a \
                         settlement resolved from this row could not reproduce its decisions"
                    ))
                })?
                .to_string();
            Ok(Some(UndispatchedStageAdmission {
                execution_id: ulid_from_bytes(&execution_bytes)?,
                stage_id,
                stage_name,
                assignment_id,
                seq,
            }))
        })
    }

    /// The state EVERY undispatched stage of one execution has reached.
    ///
    /// The chain-plane answer to the question the runner's five deciding predicates
    /// ask. See [`ChainStageState`] for why the key is the wire `stage_name` and
    /// why nothing keyed on `stage_id` can serve this.
    ///
    /// # Invariant
    ///
    /// LAST TRANSITION WINS, BY AUTHORITY SEQUENCE. The scan is `ORDER BY seq` and
    /// a later row for the same assignment overwrites an earlier one, so the result
    /// is the stage's CURRENT state rather than its history. This is the same fold
    /// the attempt-scope projection performs one scope down, run here in Rust
    /// because stage scope has no per-`stage_name` projection row to read it off —
    /// several synthetic rows of one execution share a `stage_id`.
    ///
    /// An execution with no undispatched stages, and an execution that does not
    /// exist, both return an empty vec rather than an error — the EMPTY-DATABASE
    /// case, distinguished by the `Result` and never by the length.
    ///
    /// # Failure
    ///
    /// A transition whose payload carries no `assignment_id` or no `stage_name` is a
    /// typed refusal rather than a skipped row. Skipping would make a decoding hole
    /// indistinguishable from an absent stage, and the predicates that read this all
    /// treat absence as "go ahead" — so a silently dropped row re-emits a halt, a
    /// marker, or a retry that the chain already recorded.
    pub fn undispatched_stage_states(
        &self,
        execution_id: Ulid,
    ) -> KataResult<Vec<ChainStageState>> {
        self.fold_undispatched_stage_states(Some(execution_id))
    }

    /// Every UNDISPATCHED stage whose folded state is NOT terminal, across every
    /// execution — the stage-scope half of the global live-work registry.
    ///
    /// # Why [`Self::live_attempts`] could not serve this alone
    ///
    /// `live_attempts` reads the `attempts` table, so it sees exactly the
    /// DISPATCHABLE class. Work admitted through `Dispatcher::admit_undispatched_stage`
    /// is never dispatched to a worker, so it has NO `attempts` row, and the
    /// dispatcher's live-work registry (`Dispatcher::live_work_registry`) and every
    /// sweep it feeds see that class ONLY through this reader. A registry built from
    /// `live_attempts` alone would answer it empty forever. Both halves, one
    /// registry.
    ///
    /// # Invariant
    ///
    /// ONE CLASSIFICATION OF TERMINAL, shared with the attempt half. The filter is
    /// [`ChainStageState::is_terminal`], which delegates to
    /// [`ATTEMPT_TERMINAL_STATES`](crate::operational::ATTEMPT_TERMINAL_STATES) — the same
    /// constant [`RecoveredAttempt::is_terminal`](crate::operational::RecoveredAttempt::is_terminal)
    /// and the chain's terminal latch read. A registry filter that disagreed with
    /// the latch would be a second, disagreeing representation of one fact.
    ///
    /// An absent state is NOT terminal, so a stage whose lifecycle cannot be read
    /// is RETAINED — the same anti-symmetric polarity `live_attempts` documents,
    /// and for the same reason: both workspace reapers fail SAFE on an absent row.
    ///
    /// An empty chain returns an empty vec rather than an error. That is the
    /// EMPTY-DATABASE case, distinguished by the `Result` and never by the length;
    /// the fail-CLOSED decision belongs to the caller that knows whether it is
    /// looking at an ATTACHED nucleus (`Dispatcher::live_work_registry`).
    pub fn live_undispatched_stages(&self) -> KataResult<Vec<ChainStageState>> {
        let mut folded = self.fold_undispatched_stage_states(None)?;
        folded.retain(|stage| !stage.is_terminal());
        Ok(folded)
    }

    /// The shared fold behind [`Self::undispatched_stage_states`] and
    /// [`Self::live_undispatched_stages`].
    ///
    /// One scan and one decoder for both readers, because two spellings of "the
    /// state this stage reached" is how the per-execution and the global answer
    /// start disagreeing about the same row.
    fn fold_undispatched_stage_states(
        &self,
        execution_id: Option<Ulid>,
    ) -> KataResult<Vec<ChainStageState>> {
        self.with_read(|conn| {
            let scope_clause = if execution_id.is_some() {
                "execution_id = ?3 AND "
            } else {
                ""
            };
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT seq, resulting_state, payload_json, execution_id FROM transitions
                      WHERE {scope_clause}scope = 'stage' AND kind IN (?1, ?2)
                      ORDER BY seq"
                ))
                .map_err(|error| {
                    KataError::Storage(format!("prepare undispatched stage state scan: {error}"))
                })?;
            let decode = |row: &rusqlite::Row<'_>| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            };
            let rows = match execution_id {
                Some(execution_id) => stmt.query_map(
                    params![
                        UNDISPATCHED_STAGE_ADMITTED_KIND,
                        UNDISPATCHED_STAGE_SETTLED_KIND,
                        execution_id.to_bytes().as_ref()
                    ],
                    decode,
                ),
                None => stmt.query_map(
                    params![
                        UNDISPATCHED_STAGE_ADMITTED_KIND,
                        UNDISPATCHED_STAGE_SETTLED_KIND
                    ],
                    decode,
                ),
            }
            .map_err(|error| {
                KataError::Storage(format!("scan undispatched stage states: {error}"))
            })?;
            // Insertion-ordered so the returned vec stays in authority order while a
            // later transition still replaces an earlier one in place.
            let mut folded: Vec<ChainStageState> = Vec::new();
            for row in rows {
                let (seq, state, payload_json, execution_bytes) = row.map_err(|error| {
                    KataError::Storage(format!("read undispatched stage state: {error}"))
                })?;
                let execution_id = ulid_from_bytes(&execution_bytes)?;
                let payload: serde_json::Value =
                    serde_json::from_slice(&payload_json).map_err(|error| {
                        KataError::Storage(format!(
                            "operational.db undispatched-stage transition at seq {seq} of \
                             execution {execution_id} carries an undecodable payload: {error}"
                        ))
                    })?;
                let assignment_id = payload
                    .get("assignment_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        KataError::Storage(format!(
                            "operational.db undispatched-stage transition at seq {seq} carries no \
                             assignment id; stage scope has no column to recover it from, so the \
                             deciding runner predicates could not attribute this state"
                        ))
                    })?
                    .parse::<Ulid>()
                    .map_err(|error| {
                        KataError::Storage(format!(
                            "operational.db undispatched-stage transition at seq {seq} carries an \
                             unparseable assignment id: {error}"
                        ))
                    })?;
                let stage_name = payload
                    .get("stage_name")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        KataError::Storage(format!(
                            "operational.db undispatched-stage transition at seq {seq} carries no \
                             `stage_name`; every deciding runner predicate keys on it, so a \
                             state resolved from this row could not reproduce their decisions"
                        ))
                    })?
                    .to_string();
                // The child binding is folded with `state` rather than merged, so a
                // LATER transition that carries none (the un-park to `pending`)
                // CLEARS it. Merging would leave a resumed parent still naming the
                // child it no longer waits on, so a reader keyed on that binding would
                // resume it a second time.
                let child_execution_id = payload
                    .get("child_execution_id")
                    .and_then(serde_json::Value::as_str)
                    .map(str::parse::<Ulid>)
                    .transpose()
                    .map_err(|error| {
                        KataError::Storage(format!(
                            "operational.db undispatched-stage transition at seq {seq} carries an \
                             unparseable child execution id: {error}"
                        ))
                    })?;
                match folded
                    .iter_mut()
                    .find(|held| held.assignment_id == assignment_id)
                {
                    Some(held) => {
                        held.state = Some(state);
                        held.child_execution_id = child_execution_id;
                        held.seq = seq;
                    }
                    None => folded.push(ChainStageState {
                        assignment_id,
                        execution_id,
                        stage_name,
                        state: Some(state),
                        child_execution_id,
                        seq,
                    }),
                }
            }
            Ok(folded)
        })
    }
}
