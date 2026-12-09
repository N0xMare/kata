//! Durable node intake journal and ADR 0003 §4 settlement verdicts.
//!
//! Before acknowledging a dispatch, `kata-node` fsyncs `Accepted(attempt,
//! lease_epoch)`. Before creating the OCI container, `kata-node` fsyncs
//! `Started(attempt, lease_epoch)`.
//!
//! When a node returns with `Hello`, open attempts from its previous
//! incarnation settle strictly by ADR 0003 §4's TLA+-checked table and
//! ADR 0008's `LostWithoutExternalEffect` rule for offline non-agent capsules:
//!
//! | Condition / Intake | Verdict |
//! | --- | --- |
//! | New generation (wiped journal) & no frame written | `ProvenNotPerformed` |
//! | New generation (wiped journal) & frame written (gateway marks) | `DeferToMarks` |
//! | New generation (wiped journal) & frame written (zero external effects) | `LostWithoutExternalEffect` |
//! | New generation (wiped journal) & frame written (external effects) | `ProvenAmbiguous` |
//! | Same generation, absent or `Accepted` without `Started` | `ProvenNotPerformed` |
//! | Same generation, `Started` (embedded harness with gateway marks) | `DeferToMarks` |
//! | Same generation, `Started` (zero external effects) | `LostWithoutExternalEffect` |
//! | Same generation, `Started` (external effects) | `ProvenAmbiguous` |

use std::path::Path;

use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension as _, params};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::enrollment::SessionError;

/// Durable SQLite `PRAGMA user_version` for the node intake journal.
pub const INTAKE_JOURNAL_SCHEMA_VERSION: i64 = 1;

/// Durable state of an attempt in a node's local intake journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum IntakeRecordState {
    /// Fsync'd BEFORE acknowledging a dispatch frame; container NOT yet created.
    Accepted {
        /// Control-plane lease epoch carried by the attempt fence.
        lease_epoch: u64,
    },
    /// Fsync'd BEFORE creating the OCI container; execution may have started.
    Started {
        /// Control-plane lease epoch carried by the attempt fence.
        lease_epoch: u64,
    },
}

/// One durable intake journal entry reported in `Hello` / `Resume`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct IntakeEntry {
    /// Attempt identifier (ULID string).
    pub attempt_id: String,
    /// Node incarnation that received this attempt.
    pub incarnation: u64,
    /// Node storage generation.
    pub generation: u64,
    /// Current durable intake phase (`Accepted` or `Started`).
    pub state: IntakeRecordState,
    /// Node `CLOCK_BOOTTIME` ms when this phase was fsync'd.
    pub updated_at_ms: u64,
    /// Whether this intake entry recorded external effects (e.g. `Egress`,
    /// gateway slice, or forge intent; ADR 0008). Control-plane authority
    /// always ORs this with its own authoritative `has_external_effects` bit so
    /// a lying node can never downgrade an external-effect attempt.
    #[serde(default)]
    pub has_external_effects: bool,
}

/// Settlement verdict computed by `kata-control` for an open prior-incarnation attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SettlementVerdict {
    /// Safe to re-run: no container was created.
    ProvenNotPerformed,
    /// Container may have started; cannot safely auto-re-run without operator or mark resolution.
    ProvenAmbiguous,
    /// Embedded harness with gateway marks (Layer 4 / S3): settle after `Welcome` when marks/slices close.
    DeferToMarks,
    /// Attempt was lost on a disconnected/expired node with zero external effects
    /// (`NetPolicy::Offline` non-agent shell capsule, zero gateway slices, zero
    /// forge intents; ADR 0008): settles without freezing budgets and permits
    /// automatic re-dispatch on another eligible worker.
    LostWithoutExternalEffect,
}

/// Whether an open attempt could have produced external effects (network egress,
/// Model Gateway slices, or forge intents) versus being a pure
/// `NetPolicy::Offline` non-agent shell capsule (ADR 0008).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptEffectClass {
    /// Pure `NetPolicy::Offline` non-agent shell capsule with zero gateway
    /// slices and zero forge intents.
    OfflineNoExternalEffect,
    /// Attempt may have produced external effects and must follow ADR 0003 §4
    /// fail-closed settlement.
    ExternalEffects,
}

impl AttemptEffectClass {
    /// Convert a boolean `has_external_effects` flag to its typed enum class.
    #[must_use]
    pub const fn from_has_external_effects(has_external_effects: bool) -> Self {
        if has_external_effects {
            Self::ExternalEffects
        } else {
            Self::OfflineNoExternalEffect
        }
    }
}

/// Pure settlement function implementing ADR 0003 §4's TLA+-checked verdict table
/// and ADR 0008's `LostWithoutExternalEffect` rule.
///
/// Crucially (`lease-order-mutant-trust-wiped-intake` in M0): when
/// `generation_changed` is `true` (the node wiped or replaced its local data
/// directory), `kata-control` NEVER trusts the node's intake table — it settles
/// strictly from `kata-control`'s own `frame_written`, `uses_gateway_marks`, and
/// `effect_class` records.
///
/// Any attempt with `uses_gateway_marks == true`,
/// `effect_class == AttemptEffectClass::ExternalEffects`, or
/// `intake_entry.has_external_effects == true` strictly follows ADR 0003 §4's
/// fail-closed settlement and NEVER settles as [`SettlementVerdict::LostWithoutExternalEffect`].
#[must_use]
pub const fn settle_open_attempt(
    intake_entry: Option<&IntakeEntry>,
    uses_gateway_marks: bool,
    effect_class: AttemptEffectClass,
    generation_changed: bool,
    frame_written: bool,
) -> SettlementVerdict {
    let external = matches!(effect_class, AttemptEffectClass::ExternalEffects)
        || match intake_entry {
            Some(entry) => entry.has_external_effects,
            None => false,
        };

    if generation_changed {
        if !frame_written {
            return SettlementVerdict::ProvenNotPerformed;
        }
        if uses_gateway_marks {
            return SettlementVerdict::DeferToMarks;
        }
        return if external {
            SettlementVerdict::ProvenAmbiguous
        } else {
            SettlementVerdict::LostWithoutExternalEffect
        };
    }

    match intake_entry {
        None
        | Some(IntakeEntry {
            state: IntakeRecordState::Accepted { .. },
            ..
        }) => SettlementVerdict::ProvenNotPerformed,
        Some(IntakeEntry {
            state: IntakeRecordState::Started { .. },
            ..
        }) => {
            if uses_gateway_marks {
                SettlementVerdict::DeferToMarks
            } else if external {
                SettlementVerdict::ProvenAmbiguous
            } else {
                SettlementVerdict::LostWithoutExternalEffect
            }
        }
    }
}

/// Node-local SQLite intake journal (`SYNCHRONOUS = FULL`, WAL).
pub struct NodeIntakeJournal {
    conn: Mutex<Connection>,
}

impl std::fmt::Debug for NodeIntakeJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIntakeJournal").finish_non_exhaustive()
    }
}

impl NodeIntakeJournal {
    /// Open or create a file-backed intake journal at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SessionError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                SessionError::Storage(format!(
                    "create intake journal parent {}: {err}",
                    parent.display()
                ))
            })?;
        }
        let existed = path.exists();
        let conn = Connection::open(path).map_err(|err| {
            SessionError::Storage(format!("open intake journal {}: {err}", path.display()))
        })?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|err| SessionError::Storage(format!("enable WAL: {err}")))?;
        Self::init_connection(conn, existed)
    }

    /// Open an in-memory intake journal for tests.
    pub fn open_in_memory() -> Result<Self, SessionError> {
        let conn = Connection::open_in_memory()
            .map_err(|err| SessionError::Storage(format!("open in-memory intake: {err}")))?;
        Self::init_connection(conn, false)
    }

    fn init_connection(conn: Connection, existed: bool) -> Result<Self, SessionError> {
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|err| SessionError::Storage(format!("set synchronous=FULL: {err}")))?;

        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|err| SessionError::Storage(format!("read intake user_version: {err}")))?;
        if existed && version != INTAKE_JOURNAL_SCHEMA_VERSION {
            return Err(SessionError::SchemaMismatch {
                found: version,
                expected: INTAKE_JOURNAL_SCHEMA_VERSION,
            });
        }

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS intake_entries (
                attempt_id TEXT PRIMARY KEY,
                incarnation INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                phase TEXT NOT NULL,
                lease_epoch INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );",
        )
        .map_err(|err| SessionError::Storage(format!("init intake schema: {err}")))?;

        if version == 0 {
            conn.pragma_update(None, "user_version", INTAKE_JOURNAL_SCHEMA_VERSION)
                .map_err(|err| {
                    SessionError::Storage(format!("stamp intake user_version: {err}"))
                })?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Fsync `Accepted(attempt_id, lease_epoch)` BEFORE acknowledging dispatch.
    ///
    /// Idempotent for identical `Accepted`; refuses regressing a `Started`
    /// entry back to `Accepted`.
    pub fn record_accepted(
        &self,
        attempt_id: &str,
        incarnation: u64,
        generation: u64,
        lease_epoch: u64,
        updated_at_ms: u64,
    ) -> Result<(), SessionError> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|err| SessionError::Storage(format!("begin record_accepted tx: {err}")))?;

        let existing: Option<String> = tx
            .query_row(
                "SELECT phase FROM intake_entries WHERE attempt_id = ?1",
                params![attempt_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|err| SessionError::Storage(format!("check existing intake: {err}")))?;

        if existing.as_deref() == Some("started") {
            return Err(SessionError::Storage(format!(
                "refused intake regression: attempt {attempt_id:?} is already Started"
            )));
        }

        tx.execute(
            "INSERT INTO intake_entries (attempt_id, incarnation, generation, phase, lease_epoch, updated_at_ms)
             VALUES (?1, ?2, ?3, 'accepted', ?4, ?5)
             ON CONFLICT(attempt_id) DO UPDATE SET
                incarnation = excluded.incarnation,
                generation = excluded.generation,
                lease_epoch = excluded.lease_epoch,
                updated_at_ms = excluded.updated_at_ms",
            params![
                attempt_id,
                i64::try_from(incarnation).unwrap_or(i64::MAX),
                i64::try_from(generation).unwrap_or(i64::MAX),
                i64::try_from(lease_epoch).unwrap_or(i64::MAX),
                i64::try_from(updated_at_ms).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|err| SessionError::Storage(format!("upsert Accepted intake: {err}")))?;

        tx.commit()
            .map_err(|err| SessionError::Storage(format!("commit Accepted intake: {err}")))
    }

    /// Fsync `Started(attempt_id, lease_epoch)` BEFORE creating the OCI container.
    ///
    /// Refuses starting an attempt that was never `Accepted` first
    /// (`start_before_intake` invariant in M0).
    pub fn record_started(
        &self,
        attempt_id: &str,
        incarnation: u64,
        generation: u64,
        lease_epoch: u64,
        updated_at_ms: u64,
    ) -> Result<(), SessionError> {
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|err| SessionError::Storage(format!("begin record_started tx: {err}")))?;

        let existing: Option<(i64, i64)> = tx
            .query_row(
                "SELECT incarnation, lease_epoch FROM intake_entries WHERE attempt_id = ?1",
                params![attempt_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|err| {
                SessionError::Storage(format!("check Accepted before Started: {err}"))
            })?;

        let Some((prev_inc, prev_epoch)) = existing else {
            return Err(SessionError::Storage(format!(
                "refused Started before Accepted for attempt {attempt_id:?}"
            )));
        };
        if u64::try_from(prev_inc).unwrap_or(0) != incarnation
            || u64::try_from(prev_epoch).unwrap_or(0) != lease_epoch
        {
            return Err(SessionError::Storage(format!(
                "Started fence mismatch for attempt {attempt_id:?}: accepted=({prev_inc},{prev_epoch}) vs ({incarnation},{lease_epoch})"
            )));
        }

        tx.execute(
            "UPDATE intake_entries SET phase = 'started', generation = ?1, updated_at_ms = ?2
             WHERE attempt_id = ?3",
            params![
                i64::try_from(generation).unwrap_or(i64::MAX),
                i64::try_from(updated_at_ms).unwrap_or(i64::MAX),
                attempt_id,
            ],
        )
        .map_err(|err| SessionError::Storage(format!("update Started intake: {err}")))?;

        tx.commit()
            .map_err(|err| SessionError::Storage(format!("commit Started intake: {err}")))
    }

    /// Snapshot all durable entries (ordered by `attempt_id`) for `Hello`/`Resume`.
    pub fn snapshot(&self) -> Result<Vec<IntakeEntry>, SessionError> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT attempt_id, incarnation, generation, phase, lease_epoch, updated_at_ms
                 FROM intake_entries ORDER BY attempt_id ASC",
            )
            .map_err(|err| SessionError::Storage(format!("prepare intake snapshot: {err}")))?;
        let rows = stmt
            .query_map([], |row| {
                let attempt_id: String = row.get(0)?;
                let incarnation: i64 = row.get(1)?;
                let generation: i64 = row.get(2)?;
                let phase: String = row.get(3)?;
                let lease_epoch: i64 = row.get(4)?;
                let updated_at_ms: i64 = row.get(5)?;
                Ok((
                    attempt_id,
                    incarnation,
                    generation,
                    phase,
                    lease_epoch,
                    updated_at_ms,
                ))
            })
            .map_err(|err| SessionError::Storage(format!("query intake snapshot: {err}")))?;

        let mut out = Vec::new();
        for row in rows {
            let (attempt_id, incarnation, generation, phase, lease_epoch, updated_at_ms) =
                row.map_err(|err| SessionError::Storage(err.to_string()))?;
            let epoch = u64::try_from(lease_epoch).unwrap_or(0);
            let state = match phase.as_str() {
                "accepted" => IntakeRecordState::Accepted { lease_epoch: epoch },
                "started" => IntakeRecordState::Started { lease_epoch: epoch },
                other => {
                    return Err(SessionError::Storage(format!(
                        "corrupt intake phase {other:?}"
                    )));
                }
            };
            out.push(IntakeEntry {
                attempt_id,
                incarnation: u64::try_from(incarnation).unwrap_or(0),
                generation: u64::try_from(generation).unwrap_or(0),
                state,
                updated_at_ms: u64::try_from(updated_at_ms).unwrap_or(0),
                has_external_effects: false,
            });
        }
        Ok(out)
    }

    /// Drop every entry a VERIFIED `ControlWelcome` has settled: those of an older
    /// generation, and those of an older incarnation within `keep_generation`.
    ///
    /// Called only after a `HelloMode::Hello` handshake verified the control plane's
    /// signed welcome — that welcome settled every prior-incarnation attempt the
    /// `Hello` reported, so their entries are spent. Never after `Resume` (the same
    /// incarnation's entries are still live) and never on an attempt's completion
    /// mid-incarnation (a crash after it must still report the entry). Entries of the
    /// current incarnation, and of any newer one, are preserved.
    pub fn prune_before(
        &self,
        keep_generation: u64,
        keep_incarnation: u64,
    ) -> Result<(), SessionError> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM intake_entries
             WHERE generation < ?1 OR (generation = ?1 AND incarnation < ?2)",
            params![
                i64::try_from(keep_generation).unwrap_or(i64::MAX),
                i64::try_from(keep_incarnation).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|err| SessionError::Storage(format!("prune settled intake entries: {err}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_before_drops_prior_incarnations_and_preserves_current_and_newer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("intake.db");
        let journal = NodeIntakeJournal::open(&path).unwrap();
        // (attempt, generation, incarnation)
        let rows = [
            ("old-gen", 1, 9),
            ("prior-inc", 2, 3),
            ("prior-inc-started", 2, 4),
            ("current", 2, 5),
            ("newer-inc", 2, 6),
            ("newer-gen", 3, 1),
        ];
        for (attempt, generation, incarnation) in rows {
            journal
                .record_accepted(attempt, incarnation, generation, 7, 100)
                .unwrap();
        }
        journal
            .record_started("prior-inc-started", 4, 2, 7, 101)
            .unwrap();

        journal.prune_before(2, 5).unwrap();

        // External observer: a second, read-only connection to the same file.
        let observer = Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        let mut stmt = observer
            .prepare(
                "SELECT attempt_id, generation, incarnation FROM intake_entries
                 ORDER BY attempt_id ASC",
            )
            .unwrap();
        let left: Vec<(String, i64, i64)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            left,
            vec![
                ("current".to_owned(), 2, 5),
                ("newer-gen".to_owned(), 3, 1),
                ("newer-inc".to_owned(), 2, 6),
            ]
        );
    }

    #[test]
    fn intake_journal_enforces_accepted_before_started_and_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("intake.db");
        let journal = NodeIntakeJournal::open(&path).unwrap();

        // Starting before Accepting is refused (M0 start-before-intake invariant).
        assert!(journal.record_started("att-1", 1, 1, 7, 100).is_err());

        journal.record_accepted("att-1", 1, 1, 7, 100).unwrap();
        journal.record_accepted("att-2", 1, 1, 8, 101).unwrap();
        journal.record_started("att-2", 1, 1, 8, 105).unwrap();

        // Regressing Started back to Accepted is refused.
        assert!(journal.record_accepted("att-2", 1, 1, 8, 110).is_err());
        drop(journal);

        // External observer: reopen journal from disk and verify exact entries.
        let reopened = NodeIntakeJournal::open(&path).unwrap();
        let snap = reopened.snapshot().unwrap();
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0].attempt_id, "att-1");
        assert_eq!(
            snap[0].state,
            IntakeRecordState::Accepted { lease_epoch: 7 }
        );
        assert_eq!(snap[1].attempt_id, "att-2");
        assert_eq!(snap[1].state, IntakeRecordState::Started { lease_epoch: 8 });

        // Verify settlement verdict matrix (ADR 0003 §4 + ADR 0008).
        assert_eq!(
            settle_open_attempt(
                None,
                false,
                AttemptEffectClass::ExternalEffects,
                false,
                true
            ),
            SettlementVerdict::ProvenNotPerformed
        );
        assert_eq!(
            settle_open_attempt(
                Some(&snap[0]),
                false,
                AttemptEffectClass::ExternalEffects,
                false,
                true
            ),
            SettlementVerdict::ProvenNotPerformed
        );
        assert_eq!(
            settle_open_attempt(
                Some(&snap[1]),
                false,
                AttemptEffectClass::ExternalEffects,
                false,
                true
            ),
            SettlementVerdict::ProvenAmbiguous
        );
        assert_eq!(
            settle_open_attempt(
                Some(&snap[1]),
                true,
                AttemptEffectClass::OfflineNoExternalEffect,
                false,
                true
            ),
            SettlementVerdict::DeferToMarks
        );
        // ADR 0008: started offline non-agent attempt with zero external effects ->
        // LostWithoutExternalEffect (zero budget freeze, auto-retryable).
        assert_eq!(
            settle_open_attempt(
                Some(&snap[1]),
                false,
                AttemptEffectClass::OfflineNoExternalEffect,
                false,
                true
            ),
            SettlementVerdict::LostWithoutExternalEffect
        );
        // If intake entry itself records external effects, fail closed to ProvenAmbiguous.
        let mut started_with_effect = snap[1].clone();
        started_with_effect.has_external_effects = true;
        assert_eq!(
            settle_open_attempt(
                Some(&started_with_effect),
                false,
                AttemptEffectClass::OfflineNoExternalEffect,
                false,
                true
            ),
            SettlementVerdict::ProvenAmbiguous
        );

        // Wiped/changed generation NEVER trusts an empty or Accepted intake table
        // if kata-control already wrote the dispatch frame!
        assert_eq!(
            settle_open_attempt(
                Some(&snap[0]),
                false,
                AttemptEffectClass::ExternalEffects,
                true,
                true
            ),
            SettlementVerdict::ProvenAmbiguous
        );
        assert_eq!(
            settle_open_attempt(
                Some(&snap[0]),
                false,
                AttemptEffectClass::OfflineNoExternalEffect,
                true,
                true
            ),
            SettlementVerdict::LostWithoutExternalEffect
        );
        assert_eq!(
            settle_open_attempt(
                None,
                true,
                AttemptEffectClass::OfflineNoExternalEffect,
                true,
                true
            ),
            SettlementVerdict::DeferToMarks
        );
        assert_eq!(
            settle_open_attempt(
                None,
                false,
                AttemptEffectClass::ExternalEffects,
                true,
                false
            ),
            SettlementVerdict::ProvenNotPerformed
        );
    }
}
