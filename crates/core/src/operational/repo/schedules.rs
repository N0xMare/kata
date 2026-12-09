//! Schedule install, rebind, remove and fire: the pinned-admission surface.

use kata_types::error::{KataError, KataResult};
use kata_types::primitives::ContentHash;
use kata_types::target::{ExecutionTarget, INVOCATION_TARGET_MEMBER};
use rusqlite::{OptionalExtension, Transaction, params};
use ulid::Ulid;

use crate::operational::{
    FireOutcome, InstallOutcome, InvocationRecord, MissedFirePolicy, OperationalDb, ProgramRecord,
    RebindOutcome, RefusedFireOutcome, ScheduleFiringOutcome, ScheduleFiringRow, ScheduleInstall,
    ScheduleRow, SubmitOutcome, now_ms, ulid_from_bytes,
};

use super::executions::{decode_invocation_header, decode_program_header, submit_execution_in_tx};

impl OperationalDb {
    // -- schedule install / rebind / remove / fire --------------------------

    /// Install a schedule, pinning the bound program hash + admission digest and
    /// the program / invocation JSON AT INSTALL (a later fire loads the pinned
    /// program instead of recompiling by name).
    ///
    /// # Invariant
    ///
    /// The pin is DERIVED, never accepted: `bound_program_hash` comes from
    /// `program.program_hash` and `bound_admission_digest` from
    /// `invocation.admission_digest`, and both are cross-checked against the bytes
    /// stored beside them ([`assert_pin_binds_its_bytes`]). There is no argument
    /// through which an incoherent pin can enter.
    ///
    /// # Failure
    ///
    /// Re-installing an IDENTICAL schedule is a typed
    /// [`InstallOutcome::AlreadyInstalled`] that preserves the durable cursor.
    /// Re-installing the same id with a different binding, trigger, policy, or
    /// submit target refuses — a schedule's pinned program is immutable at
    /// install, and [`Self::rebind_schedule`] is the ONE function in the workspace
    /// that may change it.
    pub fn install_schedule(
        &self,
        schedule: &ScheduleInstall,
        program: &ProgramRecord,
        invocation: &InvocationRecord,
    ) -> KataResult<InstallOutcome> {
        assert_pin_binds_its_bytes(&schedule.schedule_id, program, invocation)?;
        self.in_writer_txn(|tx| {
            if let Some(outcome) = converge_existing_schedule(tx, schedule, program, invocation)? {
                return Ok(outcome);
            }
            tx.execute(
                "INSERT INTO schedules
                     (schedule_id, submit_pack, \"trigger\", on_missed, bound_program_hash,
                      bound_admission_digest, program_json, invocation_json, cursor_ms,
                      created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    schedule.schedule_id,
                    schedule.submit_pack,
                    schedule.trigger,
                    schedule.on_missed.as_str(),
                    program.program_hash.as_bytes(),
                    invocation.admission_digest.0.as_bytes(),
                    program.program_json,
                    invocation.invocation_json,
                    schedule.cursor_ms,
                    now_ms(),
                ],
            )
            .map_err(|error| KataError::Storage(format!("install schedule: {error}")))?;
            Ok(InstallOutcome::Installed)
        })
    }

    /// Replace an installed schedule's pin (and its trigger / policy / submit
    /// target) — the ONE function in the workspace that may change a binding.
    ///
    /// # Invariant
    ///
    /// A rebind is an OPERATOR act (boot's declarative library reconciliation),
    /// never a timer's. A pack edit may not *silently* alter a scheduled
    /// execution; a logged, restart-scoped reconciliation is not silent,
    /// and a fire can never reach this method because the sweep does not call it.
    /// Executions already fired from the previous binding are untouched: the fire
    /// copied the pinned `program_json` into that execution's own `programs` row.
    ///
    /// The cursor is PRESERVED when the trigger is unchanged and re-anchored to
    /// `schedule.cursor_ms` when it changed. A trigger change is therefore the ONE
    /// path on which the cursor may move backwards; it is an explicit operator act,
    /// it is logged, and it is self-healing (a re-presented instant is [`FireOutcome::AlreadyFired`],
    /// which still advances the cursor).
    ///
    /// # Failure
    ///
    /// Refuses when the schedule is not installed — a rebind is not an install.
    pub fn rebind_schedule(
        &self,
        schedule: &ScheduleInstall,
        program: &ProgramRecord,
        invocation: &InvocationRecord,
    ) -> KataResult<RebindOutcome> {
        assert_pin_binds_its_bytes(&schedule.schedule_id, program, invocation)?;
        self.in_writer_txn(|tx| {
            let Some(existing) = read_schedule_row(tx, &schedule.schedule_id)? else {
                return Err(KataError::Validation(format!(
                    "operational.db refuses to rebind schedule {}: it is not installed",
                    schedule.schedule_id
                )));
            };
            if schedule_binding_matches(&existing, schedule, program, invocation) {
                return Ok(RebindOutcome::Unchanged);
            }
            let trigger_changed = existing.trigger != schedule.trigger;
            let cursor_ms = if trigger_changed {
                schedule.cursor_ms
            } else {
                existing.cursor_ms
            };
            tx.execute(
                "UPDATE schedules
                    SET submit_pack = ?2, \"trigger\" = ?3, on_missed = ?4,
                        bound_program_hash = ?5, bound_admission_digest = ?6,
                        program_json = ?7, invocation_json = ?8, cursor_ms = ?9
                  WHERE schedule_id = ?1",
                params![
                    schedule.schedule_id,
                    schedule.submit_pack,
                    schedule.trigger,
                    schedule.on_missed.as_str(),
                    program.program_hash.as_bytes(),
                    invocation.admission_digest.0.as_bytes(),
                    program.program_json,
                    invocation.invocation_json,
                    cursor_ms,
                ],
            )
            .map_err(|error| KataError::Storage(format!("rebind schedule: {error}")))?;
            Ok(RebindOutcome::Rebound {
                cursor_ms,
                trigger_changed,
            })
        })
    }

    /// Remove a schedule the library no longer declares. Returns whether a row was
    /// present.
    ///
    /// # Failure mode
    ///
    /// `schedule_firings` CASCADEs, so this deletes the firing history and with it
    /// the only `schedule_firings` link from a retained execution back to the
    /// schedule that fired it. Provenance survives in the authority plane: every
    /// fire's `submitted` transition carries `{"source":"schedule",...}` in its
    /// `payload_json`, and the transition chain is retained until the execution
    /// reaches its declared history-deletion boundary. The executions themselves
    /// are untouched.
    pub fn remove_schedule(&self, schedule_id: &str) -> KataResult<bool> {
        self.in_writer_txn(|tx| {
            let removed = tx
                .execute(
                    "DELETE FROM schedules WHERE schedule_id = ?1",
                    params![schedule_id],
                )
                .map_err(|error| KataError::Storage(format!("remove schedule: {error}")))?;
            Ok(removed > 0)
        })
    }

    /// Advance a schedule's cursor WITHOUT firing — the `Skip` missed-policy path.
    /// Monotone: it can only ever move the cursor forward.
    pub fn skip_schedule_to(&self, schedule_id: &str, next_cursor_ms: i64) -> KataResult<()> {
        self.in_writer_txn(|tx| {
            if read_schedule_cursor(tx, schedule_id)?.is_none() {
                return Err(KataError::Validation(format!(
                    "operational.db refuses to skip schedule {schedule_id}: it is not installed"
                )));
            }
            advance_cursor_monotonically(tx, schedule_id, next_cursor_ms)
        })
    }

    /// Fire a schedule: atomically claim the `(schedule_id, fire_instant)` due
    /// claim, advance the cursor, and submit THE PINNED EXECUTION — one
    /// transaction, no half-commit.
    ///
    /// # Invariant
    ///
    /// This method takes NO program and NO invocation. It reads
    /// `program_json` / `invocation_json` / `bound_program_hash` /
    /// `bound_admission_digest` out of the `schedules` row INSIDE the transaction
    /// and materializes the records there, so there is no argument at any call
    /// site through which a freshly recompiled program could enter (the runtime
    /// never consults a newly compiled replacement to decide an existing run). Deleting the
    /// parameter is what makes that structural: a comparison
    /// against the pin is a check a "helpfully re-compiled and then re-pinned"
    /// refactor can satisfy, whereas an absent parameter is an absent affordance.
    ///
    /// The one thing a fire adds to the pin is `target`: the execution target
    /// THIS fire resolved for a `worktree_isolated` program (a schedule's target
    /// is resolved at every fire, never pinned — "review trunk nightly" reviews
    /// that night's trunk). It is spliced into the pinned envelope as its
    /// [`INVOCATION_TARGET_MEMBER`] member, and the admission digest is the
    /// digest of the spliced bytes — the same canonical bytes the typed
    /// chokepoint derived when `ScheduleFace::fire` checked the pin plus this
    /// target before calling here. `None` fires the pinned envelope verbatim. A
    /// pin that already carries a target member is refused.
    ///
    /// `fire_instant` is the DUE instant — `schedules.cursor_ms` as the caller read
    /// it — and a FRESH claim is refused when it is anything else. With `now_ms`
    /// the claim key changes on every retry and the firing primary key provides
    /// zero idempotency.
    ///
    /// # Failure
    ///
    /// * `next_cursor_ms <= fire_instant` refuses: a fire that does not move the
    ///   cursor strictly past the instant it claims re-presents that instant on the
    ///   next tick and wedges the schedule permanently.
    /// * A redelivered claim for the same instant is [`FireOutcome::AlreadyFired`]
    ///   — and STILL advances the cursor monotonically, so the idempotent path is
    ///   self-healing rather than absorbing.
    /// * An unreadable, absent, or FORGED pin refuses before anything is admitted
    ///   (fail closed: never fire what cannot be verified).
    pub fn fire_schedule(
        &self,
        schedule_id: &str,
        fire_instant: i64,
        execution_id: Ulid,
        next_cursor_ms: i64,
        target: Option<&ExecutionTarget>,
    ) -> KataResult<FireOutcome> {
        require_strict_cursor_advance(schedule_id, fire_instant, next_cursor_ms)?;
        self.in_writer_txn(|tx| {
            crate::operational::imports::require_imports_reconciled(tx)?;
            let claim = FiringClaim::Submitted(execution_id);
            if claim_due_firing(tx, schedule_id, fire_instant, next_cursor_ms, &claim)?
                == DueClaim::AlreadySpent
            {
                return Ok(FireOutcome::AlreadyFired);
            }
            let (program, pinned) = pinned_admission(tx, schedule_id)?.ok_or_else(|| {
                KataError::Storage(format!(
                    "operational.db schedule {schedule_id} vanished mid-fire"
                ))
            })?;
            let invocation = match target {
                None => pinned,
                Some(target) => pinned_envelope_with_target(schedule_id, pinned, target)?,
            };
            let payload = schedule_fire_payload(schedule_id, fire_instant);
            let seq = match submit_execution_in_tx(
                tx,
                execution_id,
                &program,
                &invocation,
                &payload,
                None,
            )? {
                SubmitOutcome::Submitted { seq } => seq,
                // The caller mints a fresh execution id per fire, so this is an
                // invariant violation, not an idempotent path: refuse rather than
                // attach a fresh firing to a pre-existing execution.
                SubmitOutcome::AlreadySubmitted => {
                    return Err(KataError::Validation(format!(
                        "operational.db fire_schedule presented an already-submitted \
                             execution id {execution_id} for schedule {schedule_id}; a fire must \
                             mint a fresh execution"
                    )));
                }
            };
            Ok(FireOutcome::Fired { seq })
        })
    }

    /// Record a due occurrence whose fire was REFUSED before any execution
    /// existed — its execution target did not resolve, or did not pass the
    /// structural target check — as that instant's firing, and advance the
    /// cursor past it: one transaction, under the same due-claim rules as
    /// [`Self::fire_schedule`]. The firing row carries the refusal (bounded to
    /// 2 048 characters) and no execution.
    ///
    /// Without it a target refusal at fire left no claim and no cursor
    /// movement, and the sweep re-presented the instant every tick, forever,
    /// with no durable record of why: the refusal is recorded instead, and the
    /// next occurrence fires on schedule.
    ///
    /// # Failure
    ///
    /// The same as [`Self::fire_schedule`]'s claim half — a cursor that would
    /// not advance strictly, an uninstalled schedule, a fresh claim for an
    /// instant that is not the due cursor — plus an empty refusal.
    pub fn refuse_schedule_fire(
        &self,
        schedule_id: &str,
        fire_instant: i64,
        refusal: &str,
        next_cursor_ms: i64,
    ) -> KataResult<RefusedFireOutcome> {
        require_strict_cursor_advance(schedule_id, fire_instant, next_cursor_ms)?;
        let refusal: String = refusal.chars().take(2048).collect();
        if refusal.trim().is_empty() {
            return Err(KataError::Validation(format!(
                "operational.db refuses to record a refused fire of schedule {schedule_id} at \
                 instant {fire_instant} with no refusal text"
            )));
        }
        self.in_writer_txn(|tx| {
            crate::operational::imports::require_imports_reconciled(tx)?;
            let claim = FiringClaim::Refused(&refusal);
            Ok(
                match claim_due_firing(tx, schedule_id, fire_instant, next_cursor_ms, &claim)? {
                    DueClaim::Fresh => RefusedFireOutcome::Recorded,
                    DueClaim::AlreadySpent => RefusedFireOutcome::AlreadyFired,
                },
            )
        })
    }

    /// Every installed schedule's declaration columns and durable cursor, in
    /// stable id order. The sweep's and the boot reconciler's read shape.
    pub fn installed_schedules(&self) -> KataResult<Vec<ScheduleRow>> {
        self.with_read(read_schedule_rows)
    }

    /// One installed schedule's declaration columns and durable cursor.
    pub fn installed_schedule(&self, schedule_id: &str) -> KataResult<Option<ScheduleRow>> {
        self.with_read(|conn| read_schedule_row(conn, schedule_id))
    }

    /// The PINNED admission a schedule binds, materialized and verified.
    ///
    /// The same helper `fire_schedule` uses inside its transaction, so the typed
    /// face that re-runs the admission chokepoint at fire time and the writer that
    /// commits the fire agree on the pinned bytes by construction rather than by
    /// two parallel decodes.
    ///
    /// # Failure
    ///
    /// Refuses a pin that does not bind its own bytes — a hand-edited
    /// `program_json` or `invocation_json` is caught here, before admission.
    pub fn pinned_schedule_admission(
        &self,
        schedule_id: &str,
    ) -> KataResult<Option<(ProgramRecord, InvocationRecord)>> {
        self.with_read(|conn| pinned_admission(conn, schedule_id))
    }

    /// Every claimed firing of a schedule, oldest first: the schedule's last fire is
    /// `MAX(fired_at_ms)` over this list, and each row is the provenance link from a
    /// schedule to the execution it submitted.
    pub fn schedule_firings(&self, schedule_id: &str) -> KataResult<Vec<ScheduleFiringRow>> {
        self.with_read(|conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT fire_instant, execution_id, refusal, fired_at_ms
                       FROM schedule_firings WHERE schedule_id = ?1 ORDER BY fire_instant",
                )
                .map_err(|error| {
                    KataError::Storage(format!("prepare schedule firing scan: {error}"))
                })?;
            let rows = stmt
                .query_map(params![schedule_id], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<Vec<u8>>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })
                .map_err(|error| KataError::Storage(format!("scan schedule firings: {error}")))?;
            let mut out = Vec::new();
            for row in rows {
                let (fire_instant, execution_id, refusal, fired_at_ms) = row.map_err(|error| {
                    KataError::Storage(format!("read schedule firing row: {error}"))
                })?;
                let outcome = match (execution_id, refusal) {
                    (Some(execution_id), None) => {
                        ScheduleFiringOutcome::Submitted(ulid_from_bytes(&execution_id)?)
                    }
                    (None, Some(refusal)) => ScheduleFiringOutcome::Refused(refusal),
                    _ => {
                        return Err(KataError::Storage(format!(
                            "operational.db schedule {schedule_id} firing at {fire_instant} \
                             carries both or neither of an execution and a refusal"
                        )));
                    }
                };
                out.push(ScheduleFiringRow {
                    fire_instant,
                    outcome,
                    fired_at_ms,
                });
            }
            Ok(out)
        })
    }

    /// Force a schedule's durable cursor, bypassing monotonicity. The forging seam
    /// behind the half-commit reproduction — a cursor advance LOST to a crash is
    /// exactly a cursor rewound to the instant already claimed, and no in-tree
    /// writer can produce it. Test-only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn debug_force_schedule_cursor_ms(
        &self,
        schedule_id: &str,
        cursor_ms: i64,
    ) -> KataResult<()> {
        self.in_writer_txn(|tx| {
            tx.execute(
                "UPDATE schedules SET cursor_ms = ?1 WHERE schedule_id = ?2",
                params![cursor_ms, schedule_id],
            )
            .map_err(|error| KataError::Storage(format!("force schedule cursor: {error}")))?;
            Ok(())
        })
    }

    /// Overwrite a schedule's pinned `program_json` / `invocation_json` WITHOUT
    /// touching the pin columns, forging exactly the incoherent row a hand edit or
    /// a corrupt page produces. Test-only; the typed API cannot express it.
    #[cfg(any(test, feature = "test-support"))]
    pub fn debug_forge_schedule_pin(
        &self,
        schedule_id: &str,
        program_json: &[u8],
        invocation_json: &[u8],
    ) -> KataResult<()> {
        self.in_writer_txn(|tx| {
            tx.execute(
                "UPDATE schedules SET program_json = ?1, invocation_json = ?2
                  WHERE schedule_id = ?3",
                params![program_json, invocation_json, schedule_id],
            )
            .map_err(|error| KataError::Storage(format!("forge schedule pin: {error}")))?;
            Ok(())
        })
    }
}

/// `Some(AlreadyInstalled)` when an identical schedule already exists, `None`
/// when the schedule id is new, or a typed refusal when any pinned field
/// diverges.
fn converge_existing_schedule(
    tx: &Transaction<'_>,
    schedule: &ScheduleInstall,
    program: &ProgramRecord,
    invocation: &InvocationRecord,
) -> KataResult<Option<InstallOutcome>> {
    let Some(existing) = read_schedule_row(tx, &schedule.schedule_id)? else {
        return Ok(None);
    };
    if !schedule_binding_matches(&existing, schedule, program, invocation) {
        return Err(KataError::Validation(format!(
            "operational.db refuses to re-install schedule {} with a different binding \
             (submit target, trigger, missed-fire policy, pinned program hash, or admission \
             digest): a schedule's pinned program is immutable, and `rebind_schedule` is the one \
             function permitted to change it",
            schedule.schedule_id
        )));
    }
    Ok(Some(InstallOutcome::AlreadyInstalled))
}

/// Whether an installed row's declaration AND pin equal the presented ones.
fn schedule_binding_matches(
    existing: &ScheduleRow,
    schedule: &ScheduleInstall,
    program: &ProgramRecord,
    invocation: &InvocationRecord,
) -> bool {
    existing.submit_pack == schedule.submit_pack
        && existing.trigger == schedule.trigger
        && existing.on_missed == schedule.on_missed
        && existing.bound_program_hash == program.program_hash
        && existing.bound_admission_digest == invocation.admission_digest.0
}

/// Refuse a pin that does not BIND the bytes stored beside it.
///
/// The checkable half is the INVOCATION one: `bound_admission_digest` is by
/// construction `blake3` over the canonical invocation bytes
/// (`kata_workflow::admission::validated_invocation_bytes`), so the operational
/// plane can re-derive and compare it without seeing the typed envelope. The
/// PROGRAM hash is a semantic hash over the typed IR rather than a hash of the
/// bytes, so it cannot be re-derived here; what IS checkable is that the stored
/// `program_json`'s own `program_hash` header equals the pin, which is the same
/// bit-for-bit copy check a durable program read applies.
fn assert_pin_binds_its_bytes(
    schedule_id: &str,
    program: &ProgramRecord,
    invocation: &InvocationRecord,
) -> KataResult<()> {
    let derived = *blake3::hash(&invocation.invocation_json).as_bytes();
    if derived != invocation.admission_digest.0.into_array() {
        return Err(KataError::Validation(format!(
            "operational.db refuses to pin schedule {schedule_id}: the presented admission digest \
             does not bind the presented invocation bytes"
        )));
    }
    let header = decode_program_header(
        &program.program_json,
        &format!("schedule {schedule_id} pinned program"),
    )?;
    if header.program_hash.as_slice() != program.program_hash.as_bytes() {
        return Err(KataError::Validation(format!(
            "operational.db refuses to pin schedule {schedule_id}: the presented program hash does \
             not match the pinned program bytes' own program_hash header"
        )));
    }
    Ok(())
}

/// What a due claim records: the execution it submits, or the refusal of a fire
/// that submitted none.
enum FiringClaim<'a> {
    Submitted(Ulid),
    Refused(&'a str),
}

/// Whether a due claim was fresh or found its instant already spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DueClaim {
    Fresh,
    AlreadySpent,
}

/// A fire must move the cursor STRICTLY past the instant it claims, or the next
/// sweep re-presents that instant forever.
fn require_strict_cursor_advance(
    schedule_id: &str,
    fire_instant: i64,
    next_cursor_ms: i64,
) -> KataResult<()> {
    if next_cursor_ms <= fire_instant {
        return Err(KataError::Validation(format!(
            "operational.db refuses to fire schedule {schedule_id} at instant {fire_instant} \
             with next cursor {next_cursor_ms}: the cursor must advance STRICTLY past the \
             claimed instant, or the next sweep re-presents it forever"
        )));
    }
    Ok(())
}

/// Claim `(schedule_id, fire_instant)` for `claim` and advance the cursor —
/// the half [`OperationalDb::fire_schedule`] and
/// [`OperationalDb::refuse_schedule_fire`] share. An already-claimed instant
/// is [`DueClaim::AlreadySpent`] and STILL advances the cursor (self-healing,
/// not absorbing); a FRESH claim must name the durable due cursor.
fn claim_due_firing(
    tx: &rusqlite::Transaction<'_>,
    schedule_id: &str,
    fire_instant: i64,
    next_cursor_ms: i64,
    claim: &FiringClaim<'_>,
) -> KataResult<DueClaim> {
    // Fail closed on an absent schedule: a firing claim whose parent row cannot
    // be read must not admit anything.
    let Some(cursor_ms) = read_schedule_cursor(tx, schedule_id)? else {
        return Err(KataError::Validation(format!(
            "operational.db refuses to fire schedule {schedule_id}: it is not installed"
        )));
    };
    let (execution_id, refusal) = match claim {
        FiringClaim::Submitted(execution_id) => (Some(execution_id.to_bytes()), None),
        FiringClaim::Refused(refusal) => (None, Some(*refusal)),
    };
    let claimed = tx
        .execute(
            "INSERT INTO schedule_firings
                 (schedule_id, fire_instant, execution_id, refusal, fired_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(schedule_id, fire_instant) DO NOTHING",
            params![
                schedule_id,
                fire_instant,
                execution_id.as_ref().map(<[u8; 16]>::as_slice),
                refusal,
                now_ms()
            ],
        )
        .map_err(|error| KataError::Storage(format!("claim schedule firing: {error}")))?;
    if claimed == 0 {
        // Self-healing, not absorbing: the instant is spent, so the cursor must
        // move past it even though this call claims nothing.
        advance_cursor_monotonically(tx, schedule_id, next_cursor_ms)?;
        return Ok(DueClaim::AlreadySpent);
    }
    if fire_instant != cursor_ms {
        return Err(KataError::Validation(format!(
            "operational.db refuses a fresh firing claim for schedule {schedule_id} at \
             instant {fire_instant}: the durable due cursor is {cursor_ms}, and a fire \
             must claim the DUE instant (a wall-clock `now` claim key makes the firing \
             primary key non-idempotent)"
        )));
    }
    advance_cursor_monotonically(tx, schedule_id, next_cursor_ms)?;
    Ok(DueClaim::Fresh)
}

/// The pinned envelope plus THIS fire's execution target, as the invocation the
/// fired execution is admitted under: the pin's canonical JSON with the target
/// spliced in as its [`INVOCATION_TARGET_MEMBER`] member, re-canonicalized, and
/// its admission digest re-derived over those bytes. These are the bytes the
/// typed chokepoint derived for the pin plus this target when
/// `ScheduleFace::fire` checked it before asking this writer to commit.
fn pinned_envelope_with_target(
    schedule_id: &str,
    pinned: InvocationRecord,
    target: &ExecutionTarget,
) -> KataResult<InvocationRecord> {
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&pinned.invocation_json).map_err(|error| {
            KataError::Storage(format!(
                "operational.db schedule {schedule_id} pinned invocation is not JSON: {error}"
            ))
        })?;
    let Some(members) = envelope.as_object_mut() else {
        return Err(KataError::Storage(format!(
            "operational.db schedule {schedule_id} pinned invocation is not a JSON object"
        )));
    };
    if members.contains_key(INVOCATION_TARGET_MEMBER) {
        return Err(KataError::Validation(format!(
            "operational.db schedule {schedule_id} pins an invocation that already carries a \
             target; a schedule's target is resolved at every fire, never pinned"
        )));
    }
    let target = serde_json::to_value(target).map_err(|error| {
        KataError::Serialization(format!("serialize the fire's execution target: {error}"))
    })?;
    members.insert(INVOCATION_TARGET_MEMBER.to_owned(), target);
    let invocation_json = kata_types::idempotency::canonicalize_args(&envelope);
    let digest = kata_types::identity_algebra::AdmissionDigest(ContentHash::new(
        *blake3::hash(&invocation_json).as_bytes(),
    ));
    Ok(InvocationRecord::from_verified_durable_bytes(
        pinned.schema_version,
        pinned.kind,
        digest,
        invocation_json,
    ))
}

/// The `submitted` transition payload a schedule fire records: the provenance
/// link from a retained execution back to the schedule and the DUE instant that
/// fired it. Canonical bytes, so two derivations of the same fact are
/// byte-identical.
fn schedule_fire_payload(schedule_id: &str, fire_instant: i64) -> Vec<u8> {
    kata_types::idempotency::canonicalize_args(&serde_json::json!({
        "source": "schedule",
        "schedule_id": schedule_id,
        "fire_instant": fire_instant,
    }))
}

/// Move a schedule's cursor forward, never backward.
///
/// `MAX` rather than assignment: an unconditional write lets a backward wall-clock
/// step (NTP) rewind the cursor onto an already-claimed instant, and the sweep then
/// re-presents that instant on every tick with no fire and no error.
fn advance_cursor_monotonically(
    tx: &Transaction<'_>,
    schedule_id: &str,
    next_cursor_ms: i64,
) -> KataResult<()> {
    tx.execute(
        "UPDATE schedules SET cursor_ms = MAX(cursor_ms, ?1) WHERE schedule_id = ?2",
        params![next_cursor_ms, schedule_id],
    )
    .map_err(|error| KataError::Storage(format!("advance schedule cursor: {error}")))?;
    Ok(())
}

/// The durable cursor of one schedule, or `None` when it is not installed.
fn read_schedule_cursor(conn: &rusqlite::Connection, schedule_id: &str) -> KataResult<Option<i64>> {
    conn.query_row(
        "SELECT cursor_ms FROM schedules WHERE schedule_id = ?1",
        params![schedule_id],
        |row| row.get(0),
    )
    .optional()
    .map_err(|error| KataError::Storage(format!("read schedule cursor: {error}")))
}

const SCHEDULE_ROW_COLUMNS: &str = "schedule_id, submit_pack, \"trigger\", on_missed, \
                                    bound_program_hash, bound_admission_digest, cursor_ms";

/// A `schedules` declaration row exactly as SQLite hands it over, before the
/// vocabulary and fixed-width decodes that turn it into a [`ScheduleRow`]. Named
/// rather than tupled inline because `query_map` and the decode have to agree on it.
struct RawScheduleRow {
    schedule_id: String,
    submit_pack: String,
    trigger: String,
    on_missed: String,
    bound_program_hash: Vec<u8>,
    bound_admission_digest: Vec<u8>,
    cursor_ms: i64,
}

fn schedule_row_from(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawScheduleRow> {
    Ok(RawScheduleRow {
        schedule_id: row.get(0)?,
        submit_pack: row.get(1)?,
        trigger: row.get(2)?,
        on_missed: row.get(3)?,
        bound_program_hash: row.get(4)?,
        bound_admission_digest: row.get(5)?,
        cursor_ms: row.get(6)?,
    })
}

fn decode_schedule_row(raw: RawScheduleRow) -> KataResult<ScheduleRow> {
    Ok(ScheduleRow {
        schedule_id: raw.schedule_id,
        submit_pack: raw.submit_pack,
        trigger: raw.trigger,
        on_missed: MissedFirePolicy::parse(&raw.on_missed)?,
        bound_program_hash: content_hash_from(&raw.bound_program_hash, "bound_program_hash")?,
        bound_admission_digest: content_hash_from(
            &raw.bound_admission_digest,
            "bound_admission_digest",
        )?,
        cursor_ms: raw.cursor_ms,
    })
}

fn read_schedule_row(
    conn: &rusqlite::Connection,
    schedule_id: &str,
) -> KataResult<Option<ScheduleRow>> {
    let raw = conn
        .query_row(
            &format!("SELECT {SCHEDULE_ROW_COLUMNS} FROM schedules WHERE schedule_id = ?1"),
            params![schedule_id],
            schedule_row_from,
        )
        .optional()
        .map_err(|error| KataError::Storage(format!("read installed schedule: {error}")))?;
    raw.map(decode_schedule_row).transpose()
}

fn read_schedule_rows(conn: &rusqlite::Connection) -> KataResult<Vec<ScheduleRow>> {
    let mut stmt = conn
        .prepare(&format!(
            "SELECT {SCHEDULE_ROW_COLUMNS} FROM schedules ORDER BY schedule_id"
        ))
        .map_err(|error| KataError::Storage(format!("prepare schedule scan: {error}")))?;
    let rows = stmt
        .query_map([], schedule_row_from)
        .map_err(|error| KataError::Storage(format!("scan schedules: {error}")))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_schedule_row(row.map_err(|error| {
            KataError::Storage(format!("read schedule row: {error}"))
        })?)?);
    }
    Ok(out)
}

fn content_hash_from(bytes: &[u8], field: &str) -> KataResult<ContentHash> {
    let array: [u8; 32] = bytes.try_into().map_err(|_| {
        KataError::Storage(format!(
            "operational.db schedules.{field} must be 32 bytes, got {}",
            bytes.len()
        ))
    })?;
    Ok(ContentHash::new(array))
}

/// Materialize the PINNED `(ProgramRecord, InvocationRecord)` a schedule binds,
/// refusing a pin that does not bind its own bytes.
///
/// This is the whole of the fire path's program resolution: no name, no library,
/// no compiler. The `programs` / `invocations` column values a fire needs but
/// `schedules` has no column for (the two schema versions and the invocation kind)
/// are read out of the PINNED bytes' own headers, so they describe exactly the
/// bytes being submitted rather than whatever a caller asserted.
fn pinned_admission(
    conn: &rusqlite::Connection,
    schedule_id: &str,
) -> KataResult<Option<(ProgramRecord, InvocationRecord)>> {
    #[allow(clippy::type_complexity)]
    let pinned: Option<(Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)> = conn
        .query_row(
            "SELECT bound_program_hash, bound_admission_digest, program_json, invocation_json
               FROM schedules WHERE schedule_id = ?1",
            params![schedule_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(|error| KataError::Storage(format!("read pinned schedule admission: {error}")))?;
    let Some((bound_program_hash, bound_admission_digest, program_json, invocation_json)) = pinned
    else {
        return Ok(None);
    };

    // Anti-forgery: a hand-edited or corrupted pinned payload is refused BEFORE
    // any execution is admitted.
    if *blake3::hash(&invocation_json).as_bytes() != bound_admission_digest.as_slice() {
        return Err(KataError::Validation(format!(
            "operational.db schedule {schedule_id} pinned invocation bytes do not bind its \
             bound_admission_digest; refusing to fire an unverifiable pin"
        )));
    }
    let header = decode_program_header(
        &program_json,
        &format!("schedule {schedule_id} pinned program"),
    )?;
    if header.program_hash != bound_program_hash {
        return Err(KataError::Validation(format!(
            "operational.db schedule {schedule_id} pinned program bytes do not carry its \
             bound_program_hash; refusing to fire an unverifiable pin"
        )));
    }
    let invocation_header = decode_invocation_header(
        &invocation_json,
        &format!("schedule {schedule_id} pinned invocation"),
    )?;
    Ok(Some((
        // NOT a fresh mint, and NOT a body proof: the header was re-checked against
        // the column two statements ago, which is all this plane can check. The BODY
        // proof is the typed chokepoint's `rederive_program_hash`, which
        // `ScheduleFace::fire` applies before this writer is asked to commit
        // See `ProgramRecord::from_verified_durable_bytes`.
        ProgramRecord::from_verified_durable_bytes(
            content_hash_from(&bound_program_hash, "bound_program_hash")?,
            header.schema_version,
            program_json,
        ),
        // NOT a fresh mint: the digest was re-verified against these exact bytes
        // three statements ago, so this re-materializes an admission the typed
        // chokepoint already validated at install. See
        // `InvocationRecord::from_verified_durable_bytes`.
        InvocationRecord::from_verified_durable_bytes(
            invocation_header.schema_version,
            invocation_header.kind,
            kata_types::identity_algebra::AdmissionDigest(content_hash_from(
                &bound_admission_digest,
                "bound_admission_digest",
            )?),
            invocation_json,
        ),
    )))
}
