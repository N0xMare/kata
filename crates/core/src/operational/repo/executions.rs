//! Execution submission, lifecycle, pause/resume, terminalization, dynamic
//! children, and the checked-program/invocation header decoders.

use kata_types::error::{KataError, KataResult};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use ulid::Ulid;

use crate::operational::{
    ClaimOutcome, InvocationRecord, LifecycleRow, LifecycleState, OperationalDb, ProgramRecord,
    SubmitOutcome, TransitionEffect, TransitionScope, TransitionWrite, now_ms, record_transition,
};

/// Authenticated API principal and optional cumulative per-principal spend cap
/// persisted atomically on `execution_lifecycle` at execution admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionSubmissionPrincipal {
    pub submitted_by: String,
    pub spend_cap_micros: Option<u64>,
}

/// Durable pause metadata for an execution parked by an operator/agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionPauseRow {
    pub execution_id: Ulid,
    pub paused_at_ms: i64,
    pub reason: Option<String>,
}

/// Result of [`OperationalDb::pause_execution`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionPauseOutcome {
    /// Pause latch recorded durably.
    Paused,
    /// Execution already held a pause latch (idempotent).
    AlreadyPaused,
    /// Execution is already terminal or terminalizing; cannot pause.
    AlreadyTerminal,
    /// No durable lifecycle row exists for the execution.
    NotFound,
}

/// Result of [`OperationalDb::resume_execution`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionResumeOutcome {
    /// Pause latch cleared durably; runner wake fired.
    Resumed,
    /// Execution was not paused (idempotent).
    NotPaused,
    /// Execution is already terminal or terminalizing; cannot resume.
    AlreadyTerminal,
    /// No durable lifecycle row exists for the execution.
    NotFound,
}

impl OperationalDb {
    // -- submission --------------------------------------------------------

    /// Submit an execution: persist the checked program + immutable invocation,
    /// latch the `admitting` lifecycle, and record the initial `submitted`
    /// transition + execution projection — all atomically.
    ///
    /// # Failure
    ///
    /// Re-submitting the same execution id with the SAME program hash and
    /// admission digest is a typed [`SubmitOutcome::AlreadySubmitted`] (never a
    /// raw primary-key `Storage` error). Re-submitting it with a DIFFERENT program
    /// hash or admission digest is a [`KataError::Validation`] refusal — an
    /// execution's program and resolved typed inputs are immutable.
    pub fn submit_execution(
        &self,
        execution_id: Ulid,
        program: &ProgramRecord,
        invocation: &InvocationRecord,
    ) -> KataResult<SubmitOutcome> {
        self.submit_execution_with_principal(execution_id, program, invocation, None)
    }

    /// Submit an execution with an optional authenticated API principal and
    /// cumulative per-principal spend cap persisted atomically on
    /// `execution_lifecycle` inside the single admission writer transaction.
    ///
    /// Zero uncapped `Admitting` window exists on crash or error: either the
    /// program, invocation, lifecycle (with `submitted_by` and
    /// `principal_spend_cap_micros`), and initial `submitted` transition all
    /// commit together, or none do.
    pub fn submit_execution_with_principal(
        &self,
        execution_id: Ulid,
        program: &ProgramRecord,
        invocation: &InvocationRecord,
        principal: Option<&ExecutionSubmissionPrincipal>,
    ) -> KataResult<SubmitOutcome> {
        self.in_writer_txn(|tx| {
            submit_execution_in_tx(tx, execution_id, program, invocation, b"{}", principal)
        })
    }

    /// Read the durable `(submitted_by, principal_spend_cap_micros)` recorded on
    /// `execution_lifecycle` for `execution_id`, if any principal was recorded.
    pub fn execution_submission_principal(
        &self,
        execution_id: Ulid,
    ) -> KataResult<Option<(String, Option<u64>)>> {
        self.with_read(|conn| {
            Ok(read_execution_submission_principal(conn, execution_id)?
                .map(|p| (p.submitted_by, p.spend_cap_micros)))
        })
    }

    // -- lifecycle read + terminalization -----------------------------------

    /// The durable lifecycle row for an execution, or `None` when unsubmitted.
    ///
    /// Materializes every field, `terminal_started_at_ms` included.
    pub fn execution_lifecycle(&self, execution_id: Ulid) -> KataResult<Option<LifecycleRow>> {
        self.with_read(|conn| read_lifecycle(conn, execution_id))
    }

    /// Pause a non-terminal execution at its next stage boundary.
    ///
    /// Durable across process restarts: any in-flight stage completes cleanly and
    /// applies its workspace delta, then the runner parks without dispatching new
    /// stages or retries until [`Self::resume_execution`] or [`Self::latch_execution_cancel`]
    /// commits.
    pub fn pause_execution(
        &self,
        execution_id: Ulid,
        reason: Option<&str>,
    ) -> KataResult<ExecutionPauseOutcome> {
        let now_ms = crate::operational::now_ms();
        self.in_writer_txn(|tx| {
            let Some(existing) = read_lifecycle(tx, execution_id)? else {
                return Ok(ExecutionPauseOutcome::NotFound);
            };
            if !matches!(
                existing.state,
                LifecycleState::Admitting | LifecycleState::Running
            ) {
                return Ok(ExecutionPauseOutcome::AlreadyTerminal);
            }
            let changed = tx
                .execute(
                    "INSERT OR IGNORE INTO execution_pauses (execution_id, paused_at_ms, reason)
                     VALUES (?1, ?2, ?3)",
                    params![execution_id.to_bytes().as_ref(), now_ms, reason],
                )
                .map_err(|e| KataError::Storage(format!("operational.db pause execution: {e}")))?;
            if changed == 0 {
                Ok(ExecutionPauseOutcome::AlreadyPaused)
            } else {
                Ok(ExecutionPauseOutcome::Paused)
            }
        })
    }

    /// Clear a durable pause latch so the runner resumes dispatching stages.
    pub fn resume_execution(&self, execution_id: Ulid) -> KataResult<ExecutionResumeOutcome> {
        self.in_writer_txn(|tx| {
            let Some(existing) = read_lifecycle(tx, execution_id)? else {
                return Ok(ExecutionResumeOutcome::NotFound);
            };
            if !matches!(
                existing.state,
                LifecycleState::Admitting | LifecycleState::Running
            ) {
                return Ok(ExecutionResumeOutcome::AlreadyTerminal);
            }
            let changed = tx
                .execute(
                    "DELETE FROM execution_pauses WHERE execution_id = ?1",
                    params![execution_id.to_bytes().as_ref()],
                )
                .map_err(|e| KataError::Storage(format!("operational.db resume execution: {e}")))?;
            if changed == 0 {
                Ok(ExecutionResumeOutcome::NotPaused)
            } else {
                Ok(ExecutionResumeOutcome::Resumed)
            }
        })
    }

    /// Read the durable pause row for `execution_id`, if currently paused.
    pub fn execution_pause(&self, execution_id: Ulid) -> KataResult<Option<ExecutionPauseRow>> {
        self.with_read(|conn| {
            conn.query_row(
                "SELECT paused_at_ms, reason FROM execution_pauses WHERE execution_id = ?1",
                params![execution_id.to_bytes().as_ref()],
                |row| {
                    Ok(ExecutionPauseRow {
                        execution_id,
                        paused_at_ms: row.get(0)?,
                        reason: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(|e| KataError::Storage(format!("operational.db read execution pause: {e}")))
        })
    }

    /// Whether `execution_id` currently holds a durable pause latch.
    pub fn is_execution_paused(&self, execution_id: Ulid) -> KataResult<bool> {
        Ok(self.execution_pause(execution_id)?.is_some())
    }

    /// Authorize dispatch: move an `admitting` lifecycle to `running`, folding the
    /// `running` transition + execution projection in the same commit.
    ///
    /// This is the ONLY legal `admitting -> running` edge, and the only durable
    /// fact that authorizes an attempt to be dispatched for the execution.
    ///
    /// # Failure
    ///
    /// Idempotent when the lifecycle is already `running`
    /// ([`ClaimOutcome::AlreadyRecorded`], no second transition). Refuses from
    /// `terminalizing` or any terminal state — a decided execution never returns
    /// to `running`. Refuses when the execution has no durable lifecycle.
    pub fn mark_running(&self, execution_id: Ulid) -> KataResult<ClaimOutcome> {
        self.in_writer_txn(|tx| {
            let Some(existing) = read_lifecycle(tx, execution_id)? else {
                return Err(KataError::Storage(format!(
                    "operational.db execution {execution_id} has no durable lifecycle"
                )));
            };
            match existing.state {
                LifecycleState::Running => return Ok(ClaimOutcome::AlreadyRecorded),
                LifecycleState::Admitting => {}
                other => {
                    return Err(KataError::Validation(format!(
                        "operational.db execution {execution_id} lifecycle is {}; refusing the \
                         admitting -> running transition",
                        other.as_str()
                    )));
                }
            }
            let seq = record_transition(
                tx,
                &TransitionWrite {
                    execution_id,
                    kind: "running",
                    effect: TransitionEffect::Lifecycle(LifecycleState::Running),
                    payload_json: b"{}",
                    idempotency_key: None,
                },
            )?;
            let changed = tx
                .execute(
                    "UPDATE execution_lifecycle SET state = 'running'
                      WHERE execution_id = ?1 AND state = 'admitting'",
                    params![execution_id.to_bytes().as_ref()],
                )
                .map_err(|error| KataError::Storage(format!("mark admission running: {error}")))?;
            if changed != 1 {
                return Err(KataError::Storage(format!(
                    "operational.db execution {execution_id} admitting -> running updated \
                     {changed} rows"
                )));
            }
            Ok(ClaimOutcome::Recorded { seq })
        })
    }

    /// Latch terminal INTENT: move an in-flight lifecycle to `terminalizing` with
    /// its outcome, reason, and the instant the intent was taken
    /// (`terminal_started_at_ms`), plus the recording transition — atomically.
    ///
    /// Backs `ExecutionLifecycleFace::begin_terminalization`: idempotent for the
    /// same outcome + reason (an already-latched or already-published matching
    /// intent is [`ClaimOutcome::AlreadyRecorded`]), and a CONFLICTING intent
    /// refuses rather than overwriting the first one.
    pub fn begin_terminalization(
        &self,
        execution_id: Ulid,
        outcome: LifecycleState,
        terminal_reason_json: &[u8],
    ) -> KataResult<ClaimOutcome> {
        let outcome = self.begin_terminalization_with_cleanup(
            execution_id,
            outcome,
            terminal_reason_json,
            "converge_absent",
        )?;
        // This low-level convenience path explicitly asserts that there is no
        // external execution resource to reconcile. Production workspace-owned
        // paths use `begin_terminalization_with_cleanup` and discharge only after
        // their provider action succeeds.
        self.complete_execution_cleanup(execution_id)?;
        Ok(outcome)
    }

    /// Latch terminal intent and its single durable cleanup obligation atomically.
    pub fn begin_terminalization_with_cleanup(
        &self,
        execution_id: Ulid,
        outcome: LifecycleState,
        terminal_reason_json: &[u8],
        disposition: &str,
    ) -> KataResult<ClaimOutcome> {
        if !outcome.is_terminal() {
            return Err(KataError::Validation(
                "operational.db terminal intent requires a terminal outcome".to_string(),
            ));
        }
        if terminal_reason_json.is_empty() {
            return Err(KataError::Validation(
                "operational.db terminal intent requires a terminal reason".to_string(),
            ));
        }
        self.in_writer_txn(|tx| {
            latch_terminal_intent_in_tx(
                tx,
                execution_id,
                outcome,
                terminal_reason_json,
                disposition,
            )
        })
    }

    /// Mark the authoritative execution cleanup complete. Equal retries converge.
    pub fn complete_execution_cleanup(&self, execution_id: Ulid) -> KataResult<ClaimOutcome> {
        self.in_writer_txn(|tx| {
            let changed = tx
                .execute(
                    "UPDATE execution_cleanup_obligations
                    SET status='completed', completed_at_ms=?2, last_error=NULL
                  WHERE execution_id=?1 AND status='pending'",
                    params![execution_id.to_bytes().as_ref(), now_ms()],
                )
                .map_err(|e| KataError::Storage(format!("complete cleanup obligation: {e}")))?;
            if changed == 1 {
                Ok(ClaimOutcome::Recorded { seq: 0 })
            } else {
                Ok(ClaimOutcome::AlreadyRecorded)
            }
        })
    }

    /// Retain bounded failure detail and an indexed retry instant.
    pub fn defer_execution_cleanup(
        &self,
        execution_id: Ulid,
        error: &str,
        retry_after_ms: i64,
    ) -> KataResult<()> {
        let bounded: String = error.chars().take(2048).collect();
        let next_retry_at_ms = now_ms().saturating_add(retry_after_ms.max(0));
        self.in_writer_txn(|tx| {
            let changed = tx
                .execute(
                    "UPDATE execution_cleanup_obligations
                    SET attempt_count=attempt_count+1, last_error=?2, next_retry_at_ms=?3
                  WHERE execution_id=?1 AND status='pending'",
                    params![execution_id.to_bytes().as_ref(), bounded, next_retry_at_ms],
                )
                .map_err(|e| KataError::Storage(format!("defer cleanup obligation: {e}")))?;
            if changed != 1 {
                return Err(KataError::Storage(format!(
                    "execution {execution_id} has no pending cleanup obligation"
                )));
            }
            Ok(())
        })
    }

    /// Read the exact cleanup disposition committed with terminal intent.
    pub fn execution_cleanup_disposition(&self, execution_id: Ulid) -> KataResult<Option<String>> {
        self.with_read(|conn| {
            conn.query_row(
                "SELECT disposition FROM execution_cleanup_obligations WHERE execution_id=?1",
                params![execution_id.to_bytes().as_ref()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| KataError::Storage(format!("read cleanup obligation: {error}")))
        })
    }

    /// Publish the already-latched terminal outcome: stamp `finished_at_ms` and
    /// fold the terminal transition, atomically. Idempotent once terminal; refuses
    /// when terminalization was never begun.
    pub fn finish_terminalization(&self, execution_id: Ulid) -> KataResult<ClaimOutcome> {
        // A parent `Invoke` parked on THIS execution is resolved in this publication's
        // own transaction. Its payload — the accepted outputs, a
        // large envelope offloaded to CAS — is prepared here, before the writer lock: a
        // terminalizing execution's outcome is latched and its accepted outputs are final.
        let parent_invoke = self.prepare_parent_invoke_resolution(execution_id)?;
        // And, as a PARENT: the settlement of each `Invoke` still parked on a child, charged
        // what that child billed so far — read here for the same reason.
        let child_waits = self.prepare_child_wait_settlements(
            execution_id,
            "published its terminal outcome while this invocation waited",
        )?;
        self.in_writer_txn(|tx| {
            let Some(existing) = read_lifecycle(tx, execution_id)? else {
                return Err(KataError::Storage(format!(
                    "operational.db execution {execution_id} has no durable lifecycle"
                )));
            };
            if existing.state.is_terminal() {
                return Ok(ClaimOutcome::AlreadyRecorded);
            }
            if existing.state != LifecycleState::Terminalizing {
                return Err(KataError::Validation(format!(
                    "operational.db execution {execution_id} lifecycle is {}; terminalization was \
                     not begun",
                    existing.state.as_str()
                )));
            }
            let pending: i64 = tx.query_row(
                "SELECT count(*) FROM execution_cleanup_obligations WHERE execution_id=?1 AND status='pending'",
                params![execution_id.to_bytes().as_ref()], |row| row.get(0),
            ).map_err(|e| KataError::Storage(format!("read cleanup obligation: {e}")))?;
            if pending != 0 {
                return Err(KataError::Validation(format!("operational.db execution {execution_id} cleanup obligation is pending; refusing terminal publication")));
            }
            let outcome = existing.terminal_outcome.ok_or_else(|| {
                KataError::Storage(format!(
                    "operational.db execution {execution_id} terminalizing lifecycle has no outcome"
                ))
            })?;
            // No wait outlives its execution's published outcome: once it is published
            // every resolution is refused by name, so a wait still parked here would stay
            // parked forever and pin its execution's hot state. Cancelled in THIS
            // transaction, before the publication, on each wait's own premise.
            crate::operational::main_attempt::cancel_parked_main_waits_in_tx(tx, execution_id)?;
            // And the same for a `workspace_effect` mid-perform (`pending`) or
            // parked on its approval gate — a main attempt is not a "wait" the
            // wait-drain knows, but it outlives the publication identically.
            crate::operational::workspace_effect::cancel_workspace_effect_attempts_in_tx(tx, execution_id)?;
            // And a pending `#apply/` attempt — claimed but not yet performed
            // or resolved when the outcome latched — settles `cancelled` in
            // this commit rather than reading `pending` on a terminal
            // execution forever.
            crate::operational::work_apply::cancel_work_apply_attempts_in_tx(tx, execution_id)?;
            // And a `pending` expansion attempt — claimed, its members still
            // minting or run — or one parked on an escalation gate: both can
            // never resolve under a published outcome, so they settle
            // `cancelled` in this commit.
            crate::operational::expansion::cancel_expansion_attempts_in_tx(tx, execution_id)?;
            // The same for a subworkflow `Invoke` still parked on its child — and the
            // child's cancel is LATCHED in this same commit, so the wait never ends with its
            // child free to run on (the executor asked it to cancel when this outcome was
            // latched, and that ask can fail).
            crate::operational::child_invocation::cancel_parked_child_waits_in_tx(tx, &child_waits)?;
            // AND, as a CHILD: resolve the parent `Invoke` parked on this execution from
            // its outcome, in this same commit — so no instant exists at which this
            // execution is terminal and its parent still waits on it.
            crate::operational::child_invocation::resolve_parent_invoke_in_tx(
                tx,
                execution_id,
                outcome,
                parent_invoke.as_ref(),
            )?;
            let seq = record_transition(
                tx,
                &TransitionWrite {
                    execution_id,
                    kind: "terminalized",
                    effect: TransitionEffect::Lifecycle(outcome),
                    payload_json: b"{}",
                    idempotency_key: None,
                },
            )?;
            tx.execute(
                "UPDATE execution_lifecycle SET state = ?2, finished_at_ms = ?3
                  WHERE execution_id = ?1 AND state = 'terminalizing' AND terminal_outcome = ?2",
                params![execution_id.to_bytes().as_ref(), outcome.as_str(), now_ms()],
            )
            .map_err(|error| KataError::Storage(format!("publish terminal lifecycle: {error}")))?;
            Ok(ClaimOutcome::Recorded { seq })
        })
    }

    // -- test-support fixture / fault seams --------------------------------

    /// Insert an OPAQUE program row with no invocation and no lifecycle.
    ///
    /// Test-only. The production writer cannot produce this shape (submission
    /// inserts program + invocation + lifecycle in one commit), which is exactly
    /// why the seam exists: several recovery tests need a durable program the
    /// runtime can READ while proving it is not dispatchable authority. The stored
    /// `program_hash` is `blake3(program_json)` — a real hash of the bytes, not the
    /// program's declared identity, because the fixture bytes need not carry that
    /// field at all.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn debug_put_raw_program(&self, execution_id: Ulid, program_json: &[u8]) -> KataResult<()> {
        let schema_version = serde_json::from_slice::<serde_json::Value>(program_json)
            .ok()
            .and_then(|value| {
                value
                    .get("schema_version")
                    .and_then(serde_json::Value::as_i64)
            })
            .unwrap_or(0);
        self.in_writer_txn(|tx| {
            tx.execute(
                "INSERT INTO programs
                     (execution_id, program_hash, schema_version, program_json, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(execution_id) DO NOTHING",
                params![
                    execution_id.to_bytes().as_ref(),
                    blake3::hash(program_json).as_bytes().as_slice(),
                    schema_version,
                    program_json,
                    now_ms(),
                ],
            )
            .map_err(|error| KataError::Storage(format!("debug put raw program: {error}")))?;
            Ok(())
        })
    }

    /// Delete an execution's `programs`-rooted row set. `programs` cascades to
    /// `invocations`, `execution_lifecycle`, `transitions`, `attempts` (and its
    /// commands), `cas_roots`, `schedule_firings`, the two projections,
    /// `event_inbox` and `event_inbox_watermark`.
    ///
    /// Test-only: production has no execution-deletion path at all.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn debug_delete_execution(&self, execution_id: Ulid) -> KataResult<()> {
        self.in_writer_txn(|tx| {
            tx.execute(
                "DELETE FROM programs WHERE execution_id = ?1",
                params![execution_id.to_bytes().as_ref()],
            )
            .map_err(|error| KataError::Storage(format!("debug delete execution: {error}")))?;
            // The cascade removed transitions, so the chain head moved. Bring the
            // global cursors back to it in the SAME transaction, or the global watermark invariant
            // (`projection_watermark == transition_sequence == max(seq)`) is
            // violated for as long as the unwound state persists.
            resync_global_cursors_to_chain_head(tx)?;
            Ok(())
        })
    }

    /// Drop the lifecycle table. The fault seam proving recovery and the
    /// dispatch/promotion/parking gates fail CLOSED when lifecycle discovery is
    /// unreadable — not merely when it is empty.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn debug_drop_lifecycle_table(&self) -> KataResult<()> {
        self.with_read(|conn| {
            conn.execute_batch("DROP TABLE execution_lifecycle")
                .map_err(|error| KataError::Storage(format!("debug drop lifecycle table: {error}")))
        })
    }

    /// Make every subsequent `execution_lifecycle` UPDATE fail while READS keep
    /// working.
    ///
    /// It isolates exactly the window this proves (recovery can load a candidate, then the
    /// terminal latch write fails and must escalate to a whole-node fatal instead of
    /// silently leaving an execution mid-decision). Dropping the table would break the read
    /// too and prove a different, weaker thing.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn debug_reject_lifecycle_updates(&self) -> KataResult<()> {
        self.with_read(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER IF NOT EXISTS debug_reject_lifecycle_updates
                 BEFORE UPDATE ON execution_lifecycle
                 BEGIN SELECT RAISE(ABORT, 'injected lifecycle write failure'); END",
            )
            .map_err(|error| KataError::Storage(format!("debug reject lifecycle updates: {error}")))
        })
    }

    /// Make every subsequent `programs` INSERT fail, so admission cannot persist.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn debug_reject_program_inserts(&self) -> KataResult<()> {
        self.with_read(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER IF NOT EXISTS debug_reject_program_inserts
                 BEFORE INSERT ON programs
                 BEGIN SELECT RAISE(ABORT, 'injected program write failure'); END",
            )
            .map_err(|error| KataError::Storage(format!("debug reject program inserts: {error}")))
        })
    }

    // -- dynamic child -----------------------------------------------------

    /// Spawn a dynamic child: consume the parent's bound (idempotently, via the
    /// `bound_key` transition idempotency), then submit the child program /
    /// invocation / lifecycle — all atomically.
    ///
    /// Returns the child submit transition's sequence, or
    /// [`ClaimOutcome::AlreadyRecorded`] if the bound was already consumed.
    pub fn dynamic_child(
        &self,
        parent_execution_id: Ulid,
        child_execution_id: Ulid,
        child_program: &ProgramRecord,
        child_invocation: &InvocationRecord,
        bound_key: &[u8],
    ) -> KataResult<ClaimOutcome> {
        self.in_writer_txn(|tx| {
            dynamic_child_in_tx(
                tx,
                parent_execution_id,
                child_execution_id,
                child_program,
                child_invocation,
                bound_key,
            )
        })
    }

    /// The child execution a parent bound ALREADY produced, if that bound has
    /// been consumed.
    ///
    /// # Why this read has to exist
    ///
    /// [`Self::dynamic_child`]'s idempotency is first-writer-wins on `bound_key`,
    /// so a re-presented bound is a no-op — but `AlreadyRecorded` does not say
    /// WHICH child won, and without that the only recourse a caller has on a
    /// re-entered spawn is to fail, which defeats the point of the bound (the
    /// first child stays authoritative). It is also the answer to "which child did
    /// this parent's bound spawn?", which is otherwise unobtainable without
    /// scanning and parsing the transition chain.
    ///
    /// Reads the `dynamic_child_spawned` transition's payload, which
    /// [`Self::dynamic_child`] writes as the child id inside the same transaction
    /// that claims the bound — so the answer cannot disagree with the claim.
    #[cfg(any(test, feature = "test-support"))]
    pub fn dynamic_child_bound(&self, bound_key: &[u8]) -> KataResult<Option<Ulid>> {
        if bound_key.is_empty() {
            return Err(KataError::Validation(
                "operational.db dynamic_child_bound requires a non-empty bound key".to_string(),
            ));
        }
        self.with_read(|conn| {
            // `kind` is in the predicate because `idx_transitions_idempotency` is
            // UNIQUE across EVERY kind: the key namespace is shared. If some other
            // writer ever held these bytes, this returns None rather than a
            // foreign payload — and since `dynamic_child` refuses that same key
            // kind-agnostically, the caller gets a loud "claimed but no child
            // recorded" rather than a wrong child.
            let payload: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT payload_json FROM transitions
                      WHERE idempotency_key = ?1 AND kind = 'dynamic_child_spawned'",
                    params![bound_key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|error| {
                    KataError::Storage(format!("read dynamic child bound: {error}"))
                })?;
            let Some(payload) = payload else {
                return Ok(None);
            };
            let text = std::str::from_utf8(&payload).map_err(|error| {
                KataError::Storage(format!(
                    "dynamic child bound payload is not UTF-8 text: {error}"
                ))
            })?;
            Ulid::from_string(text).map(Some).map_err(|error| {
                KataError::Storage(format!(
                    "dynamic child bound payload {text:?} is not a ULID: {error}"
                ))
            })
        })
    }

    /// Every child admitted by this execution, including children whose parent
    /// never reached its park transition or has since cleared its wait link.
    /// Reads only spawn payloads through the execution transition index; a bad
    /// payload refuses the read instead of forgetting a live child obligation.
    pub fn dynamic_children_for_execution(&self, execution_id: Ulid) -> KataResult<Vec<Ulid>> {
        self.with_read(|conn| {
            let mut statement = conn.prepare(
                "SELECT payload_json FROM transitions WHERE execution_id = ?1 AND kind = 'dynamic_child_spawned' ORDER BY seq"
            ).map_err(|error| KataError::Storage(format!("prepare execution child read: {error}")))?;
            let rows = statement.query_map(params![execution_id.to_bytes().as_ref()], |row| row.get::<_, Vec<u8>>(0))
                .map_err(|error| KataError::Storage(format!("query execution children: {error}")))?;
            rows.map(|row| {
                let payload = row.map_err(|error| KataError::Storage(format!("read execution child: {error}")))?;
                let text = std::str::from_utf8(&payload).map_err(|error| KataError::Storage(format!("execution child payload is not UTF-8: {error}")))?;
                Ulid::from_string(text).map_err(|error| KataError::Storage(format!("execution child payload is not a ULID: {error}")))
            }).collect()
        })
    }
}

/// Bring `projection_watermark.applied_through_seq` and
/// `transition_sequence.value` back to `max(transitions.seq)` after an UNWIND.
///
/// # Failure mode
///
/// The global watermark invariant is `projection_watermark == transition_sequence ==
/// max(transitions.seq)`, and every FORWARD writer maintains it by construction
/// (a transition reserves, folds, and advances in one commit). An unwind is the
/// one direction that breaks it: cascading transitions away lowers
/// `max(seq)` while both cursors stay where the deleted chain left them. Nothing
/// observes that today — the rollback path deletes and the re-apply immediately
/// pushes the cursors past the gap again — but boot's global watermark check now
/// runs on EVERY boot, so a crash between a rollback and its re-apply would leave
/// a data dir that refuses to start with no execution to blame.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn resync_global_cursors_to_chain_head(tx: &Transaction<'_>) -> KataResult<()> {
    tx.execute(
        "UPDATE projection_watermark
            SET applied_through_seq = (SELECT COALESCE(MAX(seq), 0) FROM transitions)
          WHERE id = 0",
        [],
    )
    .map_err(|error| KataError::Storage(format!("resync projection watermark: {error}")))?;
    tx.execute(
        "UPDATE transition_sequence
            SET value = (SELECT COALESCE(MAX(seq), 0) FROM transitions)
          WHERE id = 0",
        [],
    )
    .map_err(|error| KataError::Storage(format!("resync transition sequence: {error}")))?;
    Ok(())
}

/// The body of [`OperationalDb::dynamic_child`] on the CALLER's transaction — for a verb
/// that must admit a child in the same commit as another fact
/// (`OperationalDb::invoke_child_execution`, which claims the parent's `Invoke` attempt in
/// it): consume the parent's bound (the `dynamic_child_spawned` record, keyed by
/// `bound_key`), then submit the child program, invocation and lifecycle. The record is an
/// execution-scope append on the PARENT, so the chain's terminal latch
/// (`refuse_transition_after_terminal`) refuses it once the parent is terminal, and the
/// caller's whole transaction rolls back.
pub(in crate::operational) fn dynamic_child_in_tx(
    tx: &Transaction<'_>,
    parent_execution_id: Ulid,
    child_execution_id: Ulid,
    child_program: &ProgramRecord,
    child_invocation: &InvocationRecord,
    bound_key: &[u8],
) -> KataResult<ClaimOutcome> {
    if bound_key.is_empty() {
        return Err(KataError::Validation(
            "operational.db dynamic_child requires a non-empty bound key".to_string(),
        ));
    }
    if transition_exists_for_key(tx, bound_key)? {
        return Ok(ClaimOutcome::AlreadyRecorded);
    }
    // Consume the parent bound: a transition keyed by `bound_key` so the
    // same bound cannot be consumed twice.
    record_transition(
        tx,
        &TransitionWrite {
            execution_id: parent_execution_id,
            kind: "dynamic_child_spawned",
            // RECORD-ONLY. Spawning a child is NOT a parent lifecycle
            // edge. Folding a hardcoded `running` onto the parent was
            // reachable and unrepairable: a cancel/timeout latches
            // `terminalizing` while a stage spawns a child, the terminal
            // chain latch is TERMINAL-scoped so the child is admitted, and
            // the fold then un-terminalized the parent. The window
            // self-healed only if `finish_terminalization` ran; a crash
            // inside it left a RECOVERABLE execution whose three-way check
            // failed at every subsequent boot — and boot refuses. The
            // parent's lifecycle belongs solely to the three lifecycle
            // mutators; the bound consumption's authority is its
            // `bound_key`, which this transaction still claims.
            effect: TransitionEffect::RecordOnly {
                scope: TransitionScope::Execution,
                resulting_state: "dynamic_child_spawned",
            },
            payload_json: child_execution_id.to_string().as_bytes(),
            idempotency_key: Some(bound_key),
        },
    )?;
    // Inherit the parent's `(submitted_by, principal_spend_cap_micros)` inside
    // the SAME writer transaction so a capped principal cannot escape its
    // `principal:<submitted_by>` spend cap by spawning `subworkflow(...)`
    // children (transitively across arbitrarily nested subworkflows).
    let parent_principal = read_execution_submission_principal(tx, parent_execution_id)?;
    match submit_execution_in_tx(
        tx,
        child_execution_id,
        child_program,
        child_invocation,
        b"{}",
        parent_principal.as_ref(),
    )? {
        SubmitOutcome::Submitted { seq } => Ok(ClaimOutcome::Recorded { seq }),
        // The caller mints a fresh child id per bound consumption.
        SubmitOutcome::AlreadySubmitted => Err(KataError::Validation(format!(
            "operational.db dynamic_child presented an already-submitted child execution \
                 id {child_execution_id}; a bound consumption must mint a fresh child"
        ))),
    }
}

/// Persist a program + invocation + `admitting` lifecycle and fold the initial
/// `submitted` execution transition. The shared submission core used by
/// `submit_execution`, `fire_schedule`, and `dynamic_child`.
///
/// Converge-or-refuse: an existing execution with the same program hash AND
/// admission digest is [`SubmitOutcome::AlreadySubmitted`]; a divergent one is a
/// typed refusal.
///
/// `submit_payload` is the `submitted` transition's `payload_json`. An ordinary
/// submit passes `b"{}"`; a schedule fire passes its provenance, so the link from
/// a retained execution back to the schedule that fired it survives in the
/// RETAINED TRANSITION CHAIN even after `remove_schedule` CASCADEs the
/// `schedule_firings` row away.
pub(super) fn submit_execution_in_tx(
    tx: &Transaction<'_>,
    execution_id: Ulid,
    program: &ProgramRecord,
    invocation: &InvocationRecord,
    submit_payload: &[u8],
    principal: Option<&ExecutionSubmissionPrincipal>,
) -> KataResult<SubmitOutcome> {
    crate::operational::imports::require_imports_reconciled(tx)?;
    let (submitted_by, cap_i64) = match principal {
        Some(p) => {
            if p.submitted_by.trim().is_empty() || p.submitted_by.trim() != p.submitted_by {
                return Err(KataError::Validation(
                    "execution submitted_by principal must be non-empty and trimmed".to_owned(),
                ));
            }
            let cap = p
                .spend_cap_micros
                .map(|cap| {
                    i64::try_from(cap).map_err(|_| {
                        KataError::Validation(
                            "principal_spend_cap_micros exceeds i64 range".to_owned(),
                        )
                    })
                })
                .transpose()?;
            (Some(p.submitted_by.as_str()), cap)
        }
        None => (None, None),
    };
    if let Some(outcome) =
        converge_existing_execution(tx, execution_id, program, invocation, principal)?
    {
        return Ok(outcome);
    }
    let now = now_ms();
    tx.execute(
        "INSERT INTO programs (execution_id, program_hash, schema_version, program_json, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            execution_id.to_bytes().as_ref(),
            program.program_hash.as_bytes(),
            program.schema_version,
            program.program_json,
            now,
        ],
    )
    .map_err(|error| KataError::Storage(format!("insert program: {error}")))?;
    tx.execute(
        "INSERT INTO invocations
             (execution_id, schema_version, kind, admission_digest, invocation_json, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            execution_id.to_bytes().as_ref(),
            invocation.schema_version,
            invocation.kind.as_str(),
            invocation.admission_digest.0.as_bytes(),
            invocation.invocation_json,
            now,
        ],
    )
    .map_err(|error| KataError::Storage(format!("insert invocation: {error}")))?;
    tx.execute(
        "INSERT INTO execution_lifecycle
             (execution_id, state, created_at_ms, terminal_outcome, terminal_reason_json, finished_at_ms, submitted_by, principal_spend_cap_micros)
         VALUES (?1, 'admitting', ?2, NULL, NULL, NULL, ?3, ?4)",
        params![execution_id.to_bytes().as_ref(), now, submitted_by, cap_i64],
    )
    .map_err(|error| KataError::Storage(format!("insert lifecycle: {error}")))?;
    let seq = record_transition(
        tx,
        &TransitionWrite {
            execution_id,
            kind: "submitted",
            effect: TransitionEffect::Lifecycle(LifecycleState::Admitting),
            payload_json: submit_payload,
            idempotency_key: None,
        },
    )?;
    Ok(SubmitOutcome::Submitted { seq })
}

fn read_execution_submission_principal(
    conn: &Connection,
    execution_id: Ulid,
) -> KataResult<Option<ExecutionSubmissionPrincipal>> {
    let row: Option<(Option<String>, Option<i64>)> = conn
        .query_row(
            "SELECT submitted_by, principal_spend_cap_micros
               FROM execution_lifecycle
              WHERE execution_id = ?1",
            [execution_id.to_bytes().as_ref()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|e| {
            KataError::Storage(format!(
                "operational.db read execution submission principal: {e}"
            ))
        })?;
    let Some((Some(submitted_by), cap)) = row else {
        return Ok(None);
    };
    if submitted_by.trim().is_empty() {
        return Ok(None);
    }
    let spend_cap_micros = cap
        .map(|v| {
            u64::try_from(v).map_err(|_| {
                KataError::Storage(format!(
                    "operational.db negative principal_spend_cap_micros {v} on execution {execution_id}"
                ))
            })
        })
        .transpose()?;
    Ok(Some(ExecutionSubmissionPrincipal {
        submitted_by,
        spend_cap_micros,
    }))
}

/// `Some(AlreadySubmitted)` when an identical submission already exists, `None`
/// when the execution is new, or a typed refusal when the stored program hash,
/// admission digest, or submission principal diverges from the presented one.
fn converge_existing_execution(
    tx: &Transaction<'_>,
    execution_id: Ulid,
    program: &ProgramRecord,
    invocation: &InvocationRecord,
    principal: Option<&ExecutionSubmissionPrincipal>,
) -> KataResult<Option<SubmitOutcome>> {
    let existing: Option<(Vec<u8>, Option<Vec<u8>>)> = tx
        .query_row(
            "SELECT p.program_hash, i.admission_digest
               FROM programs p LEFT JOIN invocations i USING (execution_id)
              WHERE p.execution_id = ?1",
            params![execution_id.to_bytes().as_ref()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|error| KataError::Storage(format!("read submitted execution: {error}")))?;
    let Some((stored_hash, stored_digest)) = existing else {
        return Ok(None);
    };
    if stored_hash.as_slice() != program.program_hash.as_bytes() {
        return Err(KataError::Validation(format!(
            "operational.db refuses to re-submit execution {execution_id} with a different \
             program hash: an execution's checked program is immutable"
        )));
    }
    if stored_digest.as_deref() != Some(invocation.admission_digest.0.as_bytes()) {
        return Err(KataError::Validation(format!(
            "operational.db refuses to re-submit execution {execution_id} with a different \
             admission digest: one invocation binds to exactly one resolved typed-input set"
        )));
    }
    let stored_principal = read_execution_submission_principal(tx, execution_id)?;
    if stored_principal.as_ref() != principal {
        return Err(KataError::Validation(format!(
            "operational.db refuses to re-submit execution {execution_id} with a different \
             submission principal: an execution's principal and spend cap are immutable"
        )));
    }
    Ok(Some(SubmitOutcome::AlreadySubmitted))
}

/// The two header fields the operational plane needs out of an opaque checked
/// program. Both are COPIED from the JSON, never recomputed.
pub(crate) struct ProgramHeader {
    pub(crate) program_hash: Vec<u8>,
    pub(crate) schema_version: i64,
}

/// Decode a checked program's stable header. `subject` names the row under
/// inspection so the refusal is actionable.
pub(crate) fn decode_program_header(
    program_json: &[u8],
    subject: &str,
) -> KataResult<ProgramHeader> {
    let value: serde_json::Value = serde_json::from_slice(program_json).map_err(|error| {
        KataError::Serialization(format!("{subject} is not valid JSON: {error}"))
    })?;
    let schema_version = value
        .get("schema_version")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| KataError::Validation(format!("{subject} has no integer schema_version")))?;
    let hex = value
        .get("program_hash")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| KataError::Validation(format!("{subject} has no program_hash")))?;
    let program_hash = decode_hex32(hex).ok_or_else(|| {
        KataError::Validation(format!(
            "{subject} program_hash {hex:?} is not 32 hex-encoded bytes"
        ))
    })?;
    Ok(ProgramHeader {
        program_hash,
        schema_version,
    })
}

/// The two header fields the operational plane needs out of an opaque invocation
/// envelope. `schedules` has no column for either, and the pinned bytes are the
/// only honest source.
pub(crate) struct InvocationHeader {
    pub(crate) schema_version: i64,
    pub(crate) kind: crate::operational::InvocationKind,
}

pub(crate) fn decode_invocation_header(
    invocation_json: &[u8],
    subject: &str,
) -> KataResult<InvocationHeader> {
    let value: serde_json::Value = serde_json::from_slice(invocation_json).map_err(|error| {
        KataError::Serialization(format!("{subject} is not valid JSON: {error}"))
    })?;
    let schema_version = value
        .get("schema_version")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| KataError::Validation(format!("{subject} has no integer schema_version")))?;
    let kind = match value.get("kind").and_then(serde_json::Value::as_str) {
        Some("workflow") => crate::operational::InvocationKind::Workflow,
        Some("direct_agent") => crate::operational::InvocationKind::DirectAgent,
        other => {
            return Err(KataError::Validation(format!(
                "{subject} has invalid invocation kind {other:?}"
            )));
        }
    };
    Ok(InvocationHeader {
        schema_version,
        kind,
    })
}

pub(crate) fn decode_hex32(hex: &str) -> Option<Vec<u8>> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = Vec::with_capacity(32);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(u8::try_from(hi * 16 + lo).ok()?);
    }
    Some(out)
}

/// Read the full lifecycle row for an execution. Works on the writer connection
/// and inside a transaction (`&Transaction` derefs to `&Connection`).
/// [`OperationalDb::begin_terminalization_with_cleanup`] on the CALLER's transaction — for
/// a verb that must latch an execution's intent in the same commit as another fact (a
/// parent ending its `Invoke` latches its child's cancel, `child_invocation`).
pub(in crate::operational) fn latch_terminal_intent_in_tx(
    tx: &Transaction<'_>,
    execution_id: Ulid,
    outcome: LifecycleState,
    terminal_reason_json: &[u8],
    disposition: &str,
) -> KataResult<ClaimOutcome> {
    let Some(existing) = read_lifecycle(tx, execution_id)? else {
        return Err(KataError::Storage(format!(
            "operational.db execution {execution_id} has no durable lifecycle"
        )));
    };
    if existing.state != LifecycleState::Admitting && existing.state != LifecycleState::Running {
        // Already terminalizing or terminal: idempotent iff the intent
        // matches, a refusal otherwise.
        if existing.terminal_outcome == Some(outcome)
            && existing.terminal_reason_json.as_deref() == Some(terminal_reason_json)
        {
            return Ok(ClaimOutcome::AlreadyRecorded);
        }
        return Err(KataError::Validation(format!(
            "operational.db execution {execution_id} lifecycle is {} with terminal \
             intent {:?}; refusing a conflicting {} terminalization",
            existing.state.as_str(),
            existing.terminal_outcome.map(LifecycleState::as_str),
            outcome.as_str()
        )));
    }
    let seq = record_transition(
        tx,
        &TransitionWrite {
            execution_id,
            kind: "terminal_intent",
            effect: TransitionEffect::Lifecycle(LifecycleState::Terminalizing),
            payload_json: terminal_reason_json,
            idempotency_key: None,
        },
    )?;
    tx.execute(
        "UPDATE execution_lifecycle
            SET state = 'terminalizing', terminal_outcome = ?2,
                terminal_reason_json = ?3, terminal_started_at_ms = ?4
          WHERE execution_id = ?1 AND state IN ('admitting', 'running')",
        params![
            execution_id.to_bytes().as_ref(),
            outcome.as_str(),
            terminal_reason_json,
            now_ms(),
        ],
    )
    .map_err(|error| KataError::Storage(format!("latch terminal intent: {error}")))?;
    tx.execute(
        "INSERT INTO execution_cleanup_obligations
            (execution_id, disposition, next_retry_at_ms)
         VALUES (?1, ?2, ?3)",
        params![execution_id.to_bytes().as_ref(), disposition, now_ms()],
    )
    .map_err(|error| KataError::Storage(format!("create cleanup obligation: {error}")))?;
    Ok(ClaimOutcome::Recorded { seq })
}

pub(in crate::operational) fn read_lifecycle(
    conn: &rusqlite::Connection,
    execution_id: Ulid,
) -> KataResult<Option<LifecycleRow>> {
    #[allow(clippy::type_complexity)]
    let row: Option<(
        String,
        i64,
        Option<String>,
        Option<Vec<u8>>,
        Option<i64>,
        Option<i64>,
    )> = conn
        .query_row(
            "SELECT state, created_at_ms, terminal_outcome, terminal_reason_json,
                    terminal_started_at_ms, finished_at_ms
               FROM execution_lifecycle WHERE execution_id = ?1",
            params![execution_id.to_bytes().as_ref()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()
        .map_err(|error| KataError::Storage(format!("read execution lifecycle: {error}")))?;
    let Some((
        state,
        created_at_ms,
        terminal_outcome,
        terminal_reason_json,
        terminal_started_at_ms,
        finished_at_ms,
    )) = row
    else {
        return Ok(None);
    };
    let terminal_outcome = terminal_outcome
        .as_deref()
        .map(LifecycleState::parse)
        .transpose()?;
    Ok(Some(LifecycleRow {
        execution_id,
        state: LifecycleState::parse(&state)?,
        created_at_ms,
        terminal_outcome,
        terminal_reason_json,
        terminal_started_at_ms,
        finished_at_ms,
    }))
}

/// Whether a transition with the given non-null idempotency key already exists.
pub(super) fn transition_exists_for_key(tx: &Transaction<'_>, key: &[u8]) -> KataResult<bool> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM transitions WHERE idempotency_key = ?1)",
        params![key],
        |row| row.get(0),
    )
    .map_err(|error| KataError::Storage(format!("probe transition idempotency: {error}")))
}
