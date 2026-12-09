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
//! refused untouched, naming the recourse: point the webhook state path at a
//! new, empty directory. The directory (`0700`) and file (`0600`) must be
//! owner-only and not symlinks; [`WebhookStore::open`] states every refusal.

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
    /// Every refusal below is decided BEFORE the first pragma or write, so a
    /// refused file is left byte-for-byte as found, with no WAL sidecar spawned:
    ///
    /// * `state_dir` must be a real directory (not a symlink) owned by this
    ///   process's effective uid with no group or other access (`0700`); it is
    ///   created that way when absent.
    /// * `webhooks.db` must be a regular file (not a symlink) owned by the same
    ///   uid with no group or other access (`0600`); it is created `0600` when
    ///   absent, and SQLite gives its `-wal` / `-shm` the same mode.
    /// * An existing non-empty file must be a SQLite database whose header
    ///   `user_version` is [`SCHEMA_VERSION`]; a header at any other version
    ///   (including `0`: this store stamps its version in the very transaction
    ///   that first writes the file) is refused. The stamp is read again on the
    ///   open connection, which also sees one held in an uncheckpointed WAL.
    ///
    /// # Errors
    ///
    /// [`WebhookError::Config`] for each refusal above (naming the recourse), and
    /// any SQLite failure.
    pub fn open(state_dir: &Path) -> Result<Self, WebhookError> {
        let target_dir = prepare_state_dir(state_dir)?;
        let path = target_dir.join(DB_FILE);
        let fresh = prepare_db_file(&path)? || refuse_foreign_header(&path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let conn = Connection::open_with_flags(&path, flags)
            .map_err(|error| WebhookError::Config(format!("open {}: {error}", path.display())))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(storage("busy_timeout"))?;
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(storage("user_version"))?;
        match version {
            0 if fresh => {
                // In rollback-journal mode, so the version is stamped in the same
                // transaction that first writes the file; WAL is switched on after.
                conn.execute_batch(&format!(
                    "BEGIN IMMEDIATE; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
                ))
                .map_err(storage("create schema"))?;
            }
            SCHEMA_VERSION => {}
            other => return Err(foreign_version(&path, other)),
        }
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(storage("journal_mode"))?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(storage("synchronous"))?;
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
            if existing.iter().any(|row| &row.trigger_id == trigger_id)
                || claimed.iter().any(|id| id == trigger_id)
            {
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

    /// The open report of `execution_id` — `None` when it is untracked or
    /// already reported terminal.
    ///
    /// # Errors
    ///
    /// A SQLite failure.
    pub fn open_report(&self, execution_id: &str) -> Result<Option<ReportRow>, WebhookError> {
        Ok(self
            .open_reports()?
            .into_iter()
            .find(|row| row.execution_id == execution_id))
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

const RECOURSE: &str = "point the webhook state path at a new, empty directory";

fn foreign_version(path: &Path, version: i64) -> WebhookError {
    WebhookError::Config(format!(
        "{} is webhook schema version {version}; this build reads version {SCHEMA_VERSION}. \
         Refusing it untouched: {RECOURSE}",
        path.display()
    ))
}

/// Refuse `meta` unless it is owned by this process's effective uid with no
/// group or other permission bits.
fn require_owner_only(
    path: &Path,
    meta: &std::fs::Metadata,
    want: &str,
) -> Result<(), WebhookError> {
    use std::os::unix::fs::MetadataExt;
    let euid = rustix::process::geteuid().as_raw();
    let mode = meta.mode() & 0o7777;
    if meta.uid() != euid || mode & 0o077 != 0 {
        return Err(WebhookError::Config(format!(
            "{} must be owned by uid {euid} with mode {want} (no group or other access); it is \
             uid {} mode {mode:04o}",
            path.display(),
            meta.uid()
        )));
    }
    Ok(())
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;

    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                None | Some(Component::ParentDir | Component::CurDir) => {
                    out.push(comp.as_os_str());
                }
            },
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() && !path.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Refuse any existing symlink or non-directory component (leaf or ancestor)
/// along `state_dir` before creating or opening anything beneath it.
fn reject_symlink_or_nondir_ancestors(state_dir: &Path) -> Result<(), WebhookError> {
    let check_walk = |walk_path: &Path| -> Result<(), WebhookError> {
        let mut cur = PathBuf::new();
        for comp in walk_path.components() {
            cur.push(comp.as_os_str());
            match std::fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if !meta.file_type().is_dir() {
                        return Err(WebhookError::Config(format!(
                            "webhook state path {} component {} is not a real directory (a \
                             symlink or a file)",
                            state_dir.display(),
                            cur.display()
                        )));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(WebhookError::Config(format!(
                        "webhook state path {}: {error}",
                        cur.display()
                    )));
                }
            }
        }
        Ok(())
    };

    check_walk(state_dir)?;
    if state_dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        check_walk(&lexical_normalize_path(state_dir))?;
    }
    Ok(())
}

/// Create `state_dir` `0700` when absent; otherwise require a real, owner-only
/// directory (with zero symlink or non-directory ancestors).
fn prepare_state_dir(state_dir: &Path) -> Result<PathBuf, WebhookError> {
    use std::os::unix::fs::DirBuilderExt;
    if state_dir.as_os_str().is_empty() {
        return Err(WebhookError::Config(
            "webhook state path must not be empty".to_owned(),
        ));
    }
    reject_symlink_or_nondir_ancestors(state_dir)?;
    let target = lexical_normalize_path(state_dir);
    let meta = match std::fs::symlink_metadata(&target) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&target)
                .map_err(|error| {
                    WebhookError::Config(format!(
                        "create webhook state directory {}: {error}",
                        state_dir.display()
                    ))
                })?;
            std::fs::symlink_metadata(&target).map_err(|error| {
                WebhookError::Config(format!(
                    "webhook state path {}: {error}",
                    state_dir.display()
                ))
            })?
        }
        Err(error) => {
            return Err(WebhookError::Config(format!(
                "webhook state path {}: {error}",
                state_dir.display()
            )));
        }
    };
    if !meta.file_type().is_dir() {
        return Err(WebhookError::Config(format!(
            "webhook state path {} is not a real directory (a symlink or a file)",
            state_dir.display()
        )));
    }
    require_owner_only(state_dir, &meta, "0700")?;
    Ok(target)
}

/// Create `webhooks.db` `0600` when absent (returning `true`); otherwise require
/// a regular, owner-only file (returning `false`).
fn prepare_db_file(path: &Path) -> Result<bool, WebhookError> {
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(WebhookError::Config(format!(
                    "{} is not a regular file (a symlink, directory or device)",
                    path.display()
                )));
            }
            require_owner_only(path, &meta, "0600")?;
            for sidecar in ["-wal", "-shm", "-journal"] {
                let mut name = path.as_os_str().to_owned();
                name.push(sidecar);
                let sidecar_path = Path::new(&name);
                match std::fs::symlink_metadata(sidecar_path) {
                    Ok(sidecar_meta) => {
                        if !sidecar_meta.file_type().is_file() {
                            return Err(WebhookError::Config(format!(
                                "{} is not a regular file (a symlink, directory or device)",
                                sidecar_path.display()
                            )));
                        }
                        require_owner_only(sidecar_path, &sidecar_meta, "0600")?;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(WebhookError::Config(format!(
                            "{}: {error}",
                            sidecar_path.display()
                        )));
                    }
                }
            }
            Ok(false)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            for sidecar in ["-wal", "-shm", "-journal"] {
                let mut name = path.as_os_str().to_owned();
                name.push(sidecar);
                if std::fs::symlink_metadata(&name).is_ok() {
                    return Err(WebhookError::Config(format!(
                        "{} is absent but its {sidecar} sidecar is present; {RECOURSE}",
                        path.display()
                    )));
                }
            }
            // `create_new` is O_CREAT|O_EXCL: it never follows a symlink.
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|error| {
                    WebhookError::Config(format!("create {}: {error}", path.display()))
                })?;
            Ok(true)
        }
        Err(error) => Err(WebhookError::Config(format!("{}: {error}", path.display()))),
    }
}

/// Decide an existing file's schema version from its header bytes, opening it
/// `O_NOFOLLOW` read-only, before SQLite touches it. `Ok(true)`: the file is
/// empty (an earlier open crashed before its first write) and is fresh.
fn refuse_foreign_header(path: &Path) -> Result<bool, WebhookError> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut header = Vec::with_capacity(100);
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
        .and_then(|file| file.take(100).read_to_end(&mut header))
        .map_err(|error| WebhookError::Config(format!("read {}: {error}", path.display())))?;
    if header.is_empty() {
        return Ok(true);
    }
    if header.len() < 100 || !header.starts_with(b"SQLite format 3\0") {
        return Err(WebhookError::Config(format!(
            "{} is not a SQLite database; {RECOURSE}",
            path.display()
        )));
    }
    let version = i64::from(u32::from_be_bytes([
        header[60], header[61], header[62], header[63],
    ]));
    if version == SCHEMA_VERSION {
        Ok(false)
    } else {
        Err(foreign_version(path, version))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    /// A fresh store is owner-only end to end: the directory `0700`, the db and
    /// both WAL sidecars `0600`.
    #[cfg(unix)]
    #[test]
    fn a_fresh_store_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let store = WebhookStore::open(&state).unwrap();
        store.claim("d", "ping", "h", &["t".to_owned()]).unwrap();
        assert_eq!(mode(&state), 0o700);
        for file in [DB_FILE, "webhooks.db-wal", "webhooks.db-shm"] {
            assert_eq!(mode(&state.join(file)), 0o600, "{file}");
        }
    }

    /// An existing state directory or db file readable by group or other is
    /// refused, not silently used.
    #[cfg(unix)]
    #[test]
    fn a_group_readable_state_dir_or_db_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let open_dir = dir.path().join("open-dir");
        std::fs::create_dir(&open_dir).unwrap();
        std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let error = WebhookStore::open(&open_dir).unwrap_err().to_string();
        assert!(error.contains("0700"), "{error}");
        assert!(!open_dir.join(DB_FILE).exists(), "nothing was created");

        let state = dir.path().join("state");
        drop(WebhookStore::open(&state).unwrap());
        std::fs::set_permissions(state.join(DB_FILE), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        let error = WebhookStore::open(&state).unwrap_err().to_string();
        assert!(error.contains("0600"), "{error}");
    }

    /// A db at a foreign schema version is refused BEFORE any pragma: its bytes
    /// are unchanged and no WAL sidecar appears.
    #[cfg(unix)]
    #[test]
    fn a_foreign_version_db_is_refused_without_being_touched() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = state.join(DB_FILE);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE other (x); PRAGMA user_version = 7;")
            .unwrap();
        drop(conn);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = Sha256::digest(std::fs::read(&path).unwrap());
        let error = WebhookStore::open(&state).unwrap_err().to_string();
        assert!(error.contains("version 7"), "{error}");
        assert_eq!(Sha256::digest(std::fs::read(&path).unwrap()), before);
        assert!(!state.join("webhooks.db-wal").exists());
        assert!(!state.join("webhooks.db-shm").exists());

        std::fs::write(&path, b"not a database at all, just text").unwrap();
        assert!(WebhookStore::open(&state).is_err());
    }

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
        let dup = store
            .claim(
                "d-dup",
                "pull_request",
                "h1",
                &["x".to_owned(), "x".to_owned()],
            )
            .unwrap();
        assert_eq!(dup.claimed, ["x"]);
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
            use std::os::unix::fs::PermissionsExt;
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&state, &link).unwrap();
            assert!(WebhookStore::open(&link).is_err());
            let fresh = dir.path().join("fresh");
            std::fs::create_dir(&fresh).unwrap();
            std::fs::set_permissions(&fresh, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::os::unix::fs::symlink(state.join(DB_FILE), fresh.join(DB_FILE)).unwrap();
            let err = WebhookStore::open(&fresh).unwrap_err().to_string();
            assert!(err.contains("not a regular file"), "{err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_ancestor_state_dir_is_refused_without_touching_target() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real-target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let existing_0700 = target.join("existing");
        std::fs::create_dir(&existing_0700).unwrap();
        std::fs::set_permissions(&existing_0700, std::fs::Permissions::from_mode(0o700)).unwrap();

        let link = dir.path().join("ancestor-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        // Non-existent nested leaf beneath a symlinked ancestor must be refused
        // before DirBuilder creates anything inside the symlink target.
        let err = WebhookStore::open(&link.join("nested/state"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a real directory"), "{err}");
        assert!(!target.join("nested").exists());
        assert_eq!(mode(&target), 0o755);

        // Existing 0700 leaf reached through a symlinked ancestor must also be refused.
        let err = WebhookStore::open(&link.join("existing"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a real directory"), "{err}");
        assert!(!existing_0700.join(DB_FILE).exists());

        // Trailing slash on a leaf symlink must still be refused (not followed).
        let trailing = PathBuf::from(format!("{}/", link.display()));
        let err = WebhookStore::open(&trailing).unwrap_err().to_string();
        assert!(err.contains("not a real directory"), "{err}");
        assert!(!target.join(DB_FILE).exists());

        // Dangling symlink ancestor must be refused cleanly.
        let dangling = dir.path().join("dangling-link");
        std::os::unix::fs::symlink(dir.path().join("missing-target"), &dangling).unwrap();
        let err = WebhookStore::open(&dangling.join("state"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a real directory"), "{err}");

        // Regular file ancestor must be refused cleanly.
        let file = dir.path().join("plain-file");
        std::fs::write(&file, b"x").unwrap();
        let err = WebhookStore::open(&file.join("state"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a real directory"), "{err}");

        // Missing intermediate segment collapsing onto an existing loose 0755 dir must refuse.
        let err = WebhookStore::open(&target.join("ghost/.."))
            .unwrap_err()
            .to_string();
        assert!(err.contains("0700"), "{err}");
        assert!(!target.join("ghost").exists());
        assert_eq!(mode(&target), 0o755);

        // Unreadable (0000) ancestor must surface a config error rather than treating EACCES as absent.
        let blocked = dir.path().join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let blocked_anc = reject_symlink_or_nondir_ancestors(&blocked.join("child"));
        let blocked_err = WebhookStore::open(&blocked.join("child"));
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(blocked_anc.is_err(), "ancestor check must fail on EACCES");
        assert!(blocked_err.is_err(), "unreadable ancestor must fail closed");
    }

    #[cfg(unix)]
    #[test]
    fn reopen_crash_empty_db_foreign_v0_truncated_header_and_wal_sidecar_checks() {
        use sha2::{Digest, Sha256};
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();

        // 1. Re-opening a valid v1 store while its `-wal`/`-shm` sidecars exist must succeed.
        let live_state = dir.path().join("live-state");
        {
            let store = WebhookStore::open(&live_state).unwrap();
            store
                .claim("d-reopen", "ping", "h", &["t".to_owned()])
                .unwrap();
            // Open a second handle while the first still holds WAL/SHM sidecars on disk.
            let reopened = WebhookStore::open(&live_state).unwrap();
            assert_eq!(reopened.deliveries("d-reopen").unwrap().len(), 1);
        }

        // 2. A symlinked `-wal` sidecar alongside an existing db must be refused.
        let wal_target = dir.path().join("wal-target");
        std::fs::write(&wal_target, b"").unwrap();
        let wal_path = live_state.join("webhooks.db-wal");
        let _ = std::fs::remove_file(&wal_path);
        std::os::unix::fs::symlink(&wal_target, &wal_path).unwrap();
        let err = WebhookStore::open(&live_state).unwrap_err().to_string();
        assert!(err.contains("not a regular file"), "{err}");

        // 3. A 0-byte 0600 `webhooks.db` (crash before first write) initializes cleanly.
        let empty_state = dir.path().join("empty-db-state");
        std::fs::create_dir(&empty_state).unwrap();
        std::fs::set_permissions(&empty_state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let empty_db = empty_state.join(DB_FILE);
        std::fs::write(&empty_db, b"").unwrap();
        std::fs::set_permissions(&empty_db, std::fs::Permissions::from_mode(0o600)).unwrap();
        let store = WebhookStore::open(&empty_state).expect("0-byte db recovers as fresh");
        assert!(store.claim("d0", "ping", "h", &["t".to_owned()]).is_ok());

        // 4. A foreign SQLite DB with user_version = 0 must be refused untouched.
        let v0_state = dir.path().join("v0-state");
        std::fs::create_dir(&v0_state).unwrap();
        std::fs::set_permissions(&v0_state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let v0_db = v0_state.join(DB_FILE);
        let conn = Connection::open(&v0_db).unwrap();
        conn.execute_batch("CREATE TABLE foreign_t (x);").unwrap();
        drop(conn);
        std::fs::set_permissions(&v0_db, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = Sha256::digest(std::fs::read(&v0_db).unwrap());
        let err = WebhookStore::open(&v0_state).unwrap_err().to_string();
        assert!(err.contains("version 0"), "{err}");
        assert_eq!(Sha256::digest(std::fs::read(&v0_db).unwrap()), before);

        // 5. A truncated (< 100 byte) SQLite magic header must be refused cleanly without panic.
        let trunc_state = dir.path().join("trunc-state");
        std::fs::create_dir(&trunc_state).unwrap();
        std::fs::set_permissions(&trunc_state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let trunc_db = trunc_state.join(DB_FILE);
        std::fs::write(&trunc_db, b"SQLite format 3\0short-truncated!").unwrap();
        std::fs::set_permissions(&trunc_db, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = WebhookStore::open(&trunc_state).unwrap_err().to_string();
        assert!(err.contains("not a SQLite database"), "{err}");
    }

    #[test]
    fn relative_dot_and_parent_state_dir_enforces_owner_only_fail_closed() {
        use std::os::unix::fs::PermissionsExt as _;

        assert_eq!(lexical_normalize_path(Path::new(".")), PathBuf::from("."));
        assert_eq!(lexical_normalize_path(Path::new("./")), PathBuf::from("."));
        assert_eq!(
            lexical_normalize_path(Path::new("sub/..")),
            PathBuf::from(".")
        );
        assert_eq!(
            lexical_normalize_path(Path::new("a/b/../..")),
            PathBuf::from(".")
        );
        assert_eq!(lexical_normalize_path(Path::new("/")), PathBuf::from("/"));
        assert_eq!(lexical_normalize_path(Path::new("/..")), PathBuf::from("/"));
        assert_eq!(
            lexical_normalize_path(Path::new("../x")),
            PathBuf::from("../x")
        );
        assert_eq!(lexical_normalize_path(Path::new("")), PathBuf::new());

        let orig_cwd = std::env::current_dir().unwrap();
        let dir = tempfile::tempdir().unwrap();

        // 1. Loose 0755 CWD: "." and "sub/.." MUST fail closed without touching CWD.
        let loose = dir.path().join("loose-cwd");
        std::fs::create_dir(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::env::set_current_dir(&loose).unwrap();
        let loose_dot = prepare_state_dir(Path::new("."));
        let loose_sub = prepare_state_dir(Path::new("sub/.."));

        // 2. Valid 0700 CWD: "." and "sub/.." MUST succeed and resolve to ".".
        let strict = dir.path().join("strict-cwd");
        std::fs::create_dir(&strict).unwrap();
        std::fs::set_permissions(&strict, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::env::set_current_dir(&strict).unwrap();
        let strict_dot = prepare_state_dir(Path::new("."));
        let strict_sub = prepare_state_dir(Path::new("sub/.."));
        let opened = WebhookStore::open(Path::new("."));

        std::env::set_current_dir(&orig_cwd).unwrap();

        for (case, res) in [("loose .", loose_dot), ("loose sub/..", loose_sub)] {
            let err = res
                .expect_err(&format!("{case} must refuse 0755 CWD"))
                .to_string();
            assert!(err.contains("0700"), "{case}: {err}");
        }
        assert_eq!(
            std::fs::metadata(&loose).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(!loose.join("sub").exists());

        assert_eq!(
            strict_dot.expect("0700 '.' must succeed"),
            PathBuf::from(".")
        );
        assert_eq!(
            strict_sub.expect("0700 'sub/..' must succeed"),
            PathBuf::from(".")
        );
        assert!(
            opened.is_ok(),
            "WebhookStore::open(\".\") in 0700 CWD must succeed"
        );
        assert!(strict.join(DB_FILE).exists());
        assert!(!strict.join("sub").exists());
    }
}
