//! The webhook state store: `<state_dir>/webhooks.db`.
//!
//! A dedicated SQLite file, never `operational.db`: it owns three tables and
//! nothing else reads them.
//!
//! * `webhook_deliveries` — the dedupe ledger. One row per `(delivery_id,
//!   trigger_id)` claim; a GitHub `X-GitHub-Delivery` GUID or a cron slot key
//!   (`cron:<trigger>:<minute>`). A claim is INSERTed in one immediate
//!   transaction BEFORE admission, so of any number of concurrent or replayed
//!   deliveries exactly one claims each pair, and only the claimant admits.
//! * `webhook_triggers` — registered [`TriggerRule`]s.
//! * `webhook_reports` — admitted executions whose GitHub reports are kept
//!   current, and the last status reported.
//!
//! # Crash windows
//!
//! A claim is written `admitting`, admission runs, and the outcome
//! (`admitted` + execution id, `refused`, `failed`) is written after. A crash
//! between the two leaves `admitting`: the main cannot tell whether the
//! admission committed, so a redelivery answers `deduplicated` with
//! `status: "admitting"` and admits nothing (at most once, never twice). A
//! refusal the executor classes retriable (`503`: admission closed, no
//! capacity) proves nothing was admitted, so its claim is RELEASED and a
//! redelivery may claim again.
//!
//! # Durable schema
//!
//! `PRAGMA user_version` is [`SCHEMA_VERSION`]. A file at any other version is
//! refused, naming the recourse: point the webhook state path at a new, empty
//! directory. The file is opened `SQLITE_OPEN_NOFOLLOW` inside a directory
//! that must not itself be a symlink, created owner-only.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;

use super::WebhookError;
use super::trigger::TriggerRule;

/// The `webhooks.db` schema version this build reads and writes.
pub const SCHEMA_VERSION: i64 = 1;
/// The store's file name inside the configured state directory.
pub const DB_FILE: &str = "webhooks.db";

const SCHEMA: &str = "
CREATE TABLE webhook_deliveries (
    delivery_id    TEXT NOT NULL,
    trigger_id     TEXT NOT NULL,
    event          TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    execution_id   TEXT,
    received_at_ms INTEGER NOT NULL,
    status         TEXT NOT NULL
        CHECK (status IN ('admitting', 'admitted', 'refused', 'failed')),
    detail         TEXT,
    PRIMARY KEY (delivery_id, trigger_id)
) WITHOUT ROWID;
CREATE TABLE webhook_triggers (
    trigger_id      TEXT PRIMARY KEY NOT NULL,
    definition_json TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE webhook_reports (
    execution_id  TEXT PRIMARY KEY NOT NULL,
    delivery_id   TEXT NOT NULL,
    trigger_id    TEXT NOT NULL,
    repo          TEXT NOT NULL,
    number        INTEGER,
    head_sha      TEXT,
    comment       INTEGER NOT NULL,
    check_run     INTEGER NOT NULL,
    last_reported TEXT,
    terminal      INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL
) WITHOUT ROWID;
";

/// A claim's recorded state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Admitting,
    Admitted,
    Refused,
    Failed,
}

impl DeliveryStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Admitting => "admitting",
            Self::Admitted => "admitted",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }

    fn parse(raw: &str) -> Result<Self, WebhookError> {
        Ok(match raw {
            "admitting" => Self::Admitting,
            "admitted" => Self::Admitted,
            "refused" => Self::Refused,
            "failed" => Self::Failed,
            other => {
                return Err(WebhookError::Storage(format!(
                    "webhook_deliveries holds unknown status {other:?}"
                )));
            }
        })
    }
}

/// One `webhook_deliveries` row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeliveryRow {
    pub delivery_id: String,
    pub trigger_id: String,
    pub event: String,
    #[serde(skip)]
    pub payload_sha256: String,
    pub execution_id: Option<String>,
    pub received_at_ms: i64,
    pub status: DeliveryStatus,
    pub detail: Option<String>,
}

/// What one claim attempt found and took.
#[derive(Clone, Debug, Default)]
pub struct Claim {
    /// The trigger ids this call claimed (and so must admit).
    pub claimed: Vec<String>,
    /// The rows for this delivery that already existed.
    pub existing: Vec<DeliveryRow>,
}

/// The outcome of registering a trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutTrigger {
    Created,
    /// The identical rule was already registered.
    Unchanged,
}

/// A `webhook_reports` row: one execution whose GitHub reports are kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportRow {
    pub execution_id: String,
    pub delivery_id: String,
    pub trigger_id: String,
    pub repo: String,
    pub number: Option<u64>,
    pub head_sha: Option<String>,
    pub comment: bool,
    pub check_run: bool,
    pub last_reported: Option<String>,
}

/// The `webhooks.db` handle. One connection, serialised by a mutex: every
/// statement is a short indexed read or write.
pub struct WebhookStore {
    conn: Mutex<Connection>,
    path: PathBuf,
}

impl std::fmt::Debug for WebhookStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn storage(context: &str) -> impl Fn(rusqlite::Error) -> WebhookError + '_ {
    move |error| WebhookError::Storage(format!("{context}: {error}"))
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn row_to_delivery(row: &rusqlite::Row<'_>) -> rusqlite::Result<(DeliveryRow, String)> {
    let status: String = row.get(6)?;
    Ok((
        DeliveryRow {
            delivery_id: row.get(0)?,
            trigger_id: row.get(1)?,
            event: row.get(2)?,
            payload_sha256: row.get(3)?,
            execution_id: row.get(4)?,
            received_at_ms: row.get(5)?,
            status: DeliveryStatus::Admitting,
            detail: row.get(7)?,
        },
        status,
    ))
}

const DELIVERY_COLUMNS: &str = "delivery_id, trigger_id, event, payload_sha256, execution_id, \
                                received_at_ms, status, detail";

impl WebhookStore {
    /// Open (creating when absent) `<state_dir>/webhooks.db`.
    ///
    /// # Errors
    ///
    /// Refuses a `state_dir` or db path that is a symlink, a schema version other
    /// than [`SCHEMA_VERSION`], and any SQLite failure.
    pub fn open(state_dir: &Path) -> Result<Self, WebhookError> {
        match std::fs::symlink_metadata(state_dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(WebhookError::Config(format!(
                    "webhook state path {} is not a real directory (a symlink or a file)",
                    state_dir.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_owner_only_dir(state_dir)?;
            }
            Err(error) => {
                return Err(WebhookError::Config(format!(
                    "webhook state path {}: {error}",
                    state_dir.display()
                )));
            }
        }
        let path = state_dir.join(DB_FILE);
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let conn = Connection::open_with_flags(&path, flags)
            .map_err(|error| WebhookError::Config(format!("open {}: {error}", path.display())))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(storage("busy_timeout"))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(storage("journal_mode"))?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(storage("synchronous"))?;
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(storage("user_version"))?;
        match version {
            0 => {
                let tables: i64 = conn
                    .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
                    .map_err(storage("inspect schema"))?;
                if tables != 0 {
                    return Err(WebhookError::Config(format!(
                        "{} has tables but no webhook schema version; point the webhook \
                         state path at a new, empty directory",
                        path.display()
                    )));
                }
                conn.execute_batch(&format!(
                    "BEGIN IMMEDIATE; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
                ))
                .map_err(storage("create schema"))?;
            }
            SCHEMA_VERSION => {}
            other => {
                return Err(WebhookError::Config(format!(
                    "{} is webhook schema version {other}; this build reads version \
                     {SCHEMA_VERSION}. Point the webhook state path at a new, empty directory",
                    path.display()
                )));
            }
        }
        Ok(Self {
            conn: Mutex::new(conn),
            path,
        })
    }

    /// The db file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        // A panic while holding the lock leaves SQLite itself consistent (a
        // statement either committed or rolled back), so the guard is reusable.
        self.conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    // -- the delivery ledger -------------------------------------------------

    /// Atomically claim `(delivery_id, t)` for every `t` in `trigger_ids` that
    /// is not claimed yet, and return what already existed.
    ///
    /// # Errors
    ///
    /// [`WebhookError::Conflict`] when an existing row for `delivery_id` was
    /// recorded over a different payload digest — the same delivery id naming
    /// different bytes is never deduplicated silently.
    pub fn claim(
        &self,
        delivery_id: &str,
        event: &str,
        payload_sha256: &str,
        trigger_ids: &[String],
    ) -> Result<Claim, WebhookError> {
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage("begin claim"))?;
        let existing = Self::rows_for(&tx, delivery_id)?;
        if let Some(row) = existing.iter().find(|r| r.payload_sha256 != payload_sha256) {
            return Err(WebhookError::Conflict(format!(
                "delivery {delivery_id} was already recorded (trigger {:?}) over a different \
                 payload",
                row.trigger_id
            )));
        }
        let received = now_ms();
        let mut claimed = Vec::new();
        for trigger_id in trigger_ids {
            if existing.iter().any(|row| &row.trigger_id == trigger_id) {
                continue;
            }
            tx.execute(
                "INSERT INTO webhook_deliveries
                     (delivery_id, trigger_id, event, payload_sha256, received_at_ms, status)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'admitting')",
                params![delivery_id, trigger_id, event, payload_sha256, received],
            )
            .map_err(storage("insert claim"))?;
            claimed.push(trigger_id.clone());
        }
        tx.commit().map_err(storage("commit claim"))?;
        Ok(Claim { claimed, existing })
    }

    fn rows_for(conn: &Connection, delivery_id: &str) -> Result<Vec<DeliveryRow>, WebhookError> {
        let mut stmt = conn
            .prepare_cached(&format!(
                "SELECT {DELIVERY_COLUMNS} FROM webhook_deliveries WHERE delivery_id = ?1 \
                 ORDER BY trigger_id"
            ))
            .map_err(storage("prepare deliveries"))?;
        let rows = stmt
            .query_map([delivery_id], row_to_delivery)
            .map_err(storage("query deliveries"))?;
        rows.map(|row| {
            let (mut row, status) = row.map_err(storage("read delivery"))?;
            row.status = DeliveryStatus::parse(&status)?;
            Ok(row)
        })
        .collect()
    }

    /// Every row recorded for `delivery_id`.
    ///
    /// # Errors
    ///
    /// A SQLite failure.
    pub fn deliveries(&self, delivery_id: &str) -> Result<Vec<DeliveryRow>, WebhookError> {
        Self::rows_for(&self.conn(), delivery_id)
    }

    /// Record the outcome of a claim this process holds.
    ///
    /// # Errors
    ///
    /// A SQLite failure, or no `admitting` claim for the pair.
    pub fn record_outcome(
        &self,
        delivery_id: &str,
        trigger_id: &str,
        status: DeliveryStatus,
        execution_id: Option<&str>,
        detail: Option<&str>,
    ) -> Result<(), WebhookError> {
        let changed = self
            .conn()
            .execute(
                "UPDATE webhook_deliveries SET status = ?3, execution_id = ?4, detail = ?5
                 WHERE delivery_id = ?1 AND trigger_id = ?2 AND status = 'admitting'",
                params![
                    delivery_id,
                    trigger_id,
                    status.as_str(),
                    execution_id,
                    detail
                ],
            )
            .map_err(storage("record outcome"))?;
        if changed != 1 {
            return Err(WebhookError::Storage(format!(
                "no admitting claim for delivery {delivery_id} trigger {trigger_id}"
            )));
        }
        Ok(())
    }

    /// Drop an `admitting` claim whose admission was refused retriably — the
    /// executor proved nothing was admitted, so a redelivery may claim again.
    ///
    /// # Errors
    ///
    /// A SQLite failure.
    pub fn release(&self, delivery_id: &str, trigger_id: &str) -> Result<(), WebhookError> {
        self.conn()
            .execute(
                "DELETE FROM webhook_deliveries
                 WHERE delivery_id = ?1 AND trigger_id = ?2 AND status = 'admitting'",
                params![delivery_id, trigger_id],
            )
            .map_err(storage("release claim"))?;
        Ok(())
    }

    // -- triggers ------------------------------------------------------------

    /// Register `rule` (already validated).
    ///
    /// # Errors
    ///
    /// [`WebhookError::Conflict`] when a DIFFERENT rule holds the id.
    pub fn put_trigger(&self, rule: &TriggerRule) -> Result<PutTrigger, WebhookError> {
        let json = serde_json::to_string(rule)
            .map_err(|e| WebhookError::Storage(format!("encode trigger: {e}")))?;
        let mut conn = self.conn();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage("begin put trigger"))?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT definition_json FROM webhook_triggers WHERE trigger_id = ?1",
                [&rule.id],
                |row| row.get(0),
            )
            .optional()
            .map_err(storage("read trigger"))?;
        let outcome = match existing {
            Some(stored) if stored == json => PutTrigger::Unchanged,
            Some(_) => {
                return Err(WebhookError::Conflict(format!(
                    "trigger {:?} is registered with a different definition; remove it first",
                    rule.id
                )));
            }
            None => {
                tx.execute(
                    "INSERT INTO webhook_triggers (trigger_id, definition_json, created_at_ms)
                     VALUES (?1, ?2, ?3)",
                    params![rule.id, json, now_ms()],
                )
                .map_err(storage("insert trigger"))?;
                PutTrigger::Created
            }
        };
        tx.commit().map_err(storage("commit trigger"))?;
        Ok(outcome)
    }

    /// Every registered rule, by id.
    ///
    /// # Errors
    ///
    /// A SQLite failure, or a stored definition that no longer decodes.
    pub fn triggers(&self) -> Result<Vec<TriggerRule>, WebhookError> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare_cached("SELECT definition_json FROM webhook_triggers ORDER BY trigger_id")
            .map_err(storage("prepare triggers"))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(storage("query triggers"))?;
        rows.map(|json| {
            let json = json.map_err(storage("read trigger"))?;
            serde_json::from_str(&json)
                .map_err(|e| WebhookError::Storage(format!("decode stored trigger: {e}")))
        })
        .collect()
    }

    /// Unregister trigger `id`; `false` when none was registered. Its ledger
    /// rows stay, so re-registering the id never re-admits a claimed slot.
    ///
    /// # Errors
    ///
    /// A SQLite failure.
    pub fn remove_trigger(&self, id: &str) -> Result<bool, WebhookError> {
        let changed = self
            .conn()
            .execute("DELETE FROM webhook_triggers WHERE trigger_id = ?1", [id])
            .map_err(storage("remove trigger"))?;
        Ok(changed == 1)
    }

    // -- reports -------------------------------------------------------------

    /// Start keeping reports for an admitted execution (idempotent).
    ///
    /// # Errors
    ///
    /// A SQLite failure.
    pub fn track_report(&self, row: &ReportRow) -> Result<(), WebhookError> {
        self.conn()
            .execute(
                "INSERT INTO webhook_reports
                     (execution_id, delivery_id, trigger_id, repo, number, head_sha, comment,
                      check_run, last_reported, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9)
                 ON CONFLICT (execution_id) DO NOTHING",
                params![
                    row.execution_id,
                    row.delivery_id,
                    row.trigger_id,
                    row.repo,
                    row.number,
                    row.head_sha,
                    row.comment,
                    row.check_run,
                    now_ms()
                ],
            )
            .map_err(storage("track report"))?;
        Ok(())
    }

    /// Reports whose execution has not been reported terminal yet.
    ///
    /// # Errors
    ///
    /// A SQLite failure.
    pub fn open_reports(&self) -> Result<Vec<ReportRow>, WebhookError> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare_cached(
                "SELECT execution_id, delivery_id, trigger_id, repo, number, head_sha, comment,
                        check_run, last_reported
                 FROM webhook_reports WHERE terminal = 0 ORDER BY execution_id",
            )
            .map_err(storage("prepare reports"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(ReportRow {
                    execution_id: row.get(0)?,
                    delivery_id: row.get(1)?,
                    trigger_id: row.get(2)?,
                    repo: row.get(3)?,
                    number: row.get(4)?,
                    head_sha: row.get(5)?,
                    comment: row.get(6)?,
                    check_run: row.get(7)?,
                    last_reported: row.get(8)?,
                })
            })
            .map_err(storage("query reports"))?;
        rows.map(|row| row.map_err(storage("read report")))
            .collect()
    }

    /// Record that `execution_id`'s reports now show `reported`.
    ///
    /// # Errors
    ///
    /// A SQLite failure.
    pub fn mark_reported(
        &self,
        execution_id: &str,
        reported: &str,
        terminal: bool,
    ) -> Result<(), WebhookError> {
        self.conn()
            .execute(
                "UPDATE webhook_reports SET last_reported = ?2, terminal = ?3, updated_at_ms = ?4
                 WHERE execution_id = ?1",
                params![execution_id, reported, terminal, now_ms()],
            )
            .map_err(storage("mark reported"))?;
        Ok(())
    }
}

fn create_owner_only_dir(dir: &Path) -> Result<(), WebhookError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|error| {
        WebhookError::Config(format!(
            "create webhook state directory {}: {error}",
            dir.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_are_taken_once_and_a_different_payload_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let store = WebhookStore::open(&dir.path().join("state")).unwrap();
        let ids = vec!["a".to_owned(), "b".to_owned()];
        let first = store.claim("d1", "pull_request", "h1", &ids).unwrap();
        assert_eq!(first.claimed, ids);
        assert!(first.existing.is_empty());
        let again = store.claim("d1", "pull_request", "h1", &ids).unwrap();
        assert!(again.claimed.is_empty());
        assert_eq!(again.existing.len(), 2);
        assert!(matches!(
            store.claim("d1", "pull_request", "h2", &ids),
            Err(WebhookError::Conflict(_))
        ));
        // A released claim can be taken again; a recorded one cannot.
        store
            .record_outcome("d1", "a", DeliveryStatus::Admitted, Some("E1"), None)
            .unwrap();
        store.release("d1", "a").unwrap();
        store.release("d1", "b").unwrap();
        let retry = store.claim("d1", "pull_request", "h1", &ids).unwrap();
        assert_eq!(retry.claimed, ["b"]);
    }

    #[test]
    fn a_foreign_schema_version_and_a_symlinked_state_dir_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        drop(WebhookStore::open(&state).unwrap());
        let conn = Connection::open(state.join(DB_FILE)).unwrap();
        conn.pragma_update(None, "user_version", 99).unwrap();
        drop(conn);
        let error = WebhookStore::open(&state).unwrap_err().to_string();
        assert!(error.contains("new, empty directory"), "{error}");

        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&state, &link).unwrap();
            assert!(WebhookStore::open(&link).is_err());
            let fresh = dir.path().join("fresh");
            std::fs::create_dir(&fresh).unwrap();
            std::os::unix::fs::symlink(state.join(DB_FILE), fresh.join(DB_FILE)).unwrap();
            assert!(WebhookStore::open(&fresh).is_err());
        }
    }
}
