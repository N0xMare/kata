//! Continuous local snapshot spool for `kata-control` (ADR 0003 §10).
//!
//! Captures verified, consistent backup bundles into a staging directory inside
//! `spool_dir`, fsyncs, atomically renames the staging directory to
//! `spool-<YYYYMMDDTHHMMSSZ>-<ulid>/`, atomically updates `spool-index.json`
//! and `LATEST`, and prunes committed snapshots beyond `retention_count` ONLY
//! AFTER the new snapshot is durably committed.
//!
//! # Crash-window invariants
//!
//! * Any leftover `.staging-*` entry from an interrupted prior run is swept on
//!   the next capture tick without touching committed snapshots or `LATEST`.
//! * Committed snapshots never share a name with a staging directory; readers
//!   and off-host shippers observe only fully fsynced `spool-*` directories.
//! * `kata-control` requires ZERO off-host shipping credentials to run this
//!   local spool (ADR 0003 §10).

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::path::{Component, Path, PathBuf};

use kata_types::time::now_ms;
use kata_types::{KataError, KataResult};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use super::MANIFEST_NAME;
use super::capture::{
    CaptureOutcome, backup_data_dir_databases_only, backup_data_dir_with_consistency_token,
};
use super::directories::create_real_directory;
use super::files::{fsync_dir, read_regular_file_bounded};
use super::limits::MAX_MANIFEST_BYTES;
use super::manifest::read_manifest;

/// Default interval between continuous spool snapshots (5 minutes, ADR 0003 §10).
pub const DEFAULT_SPOOL_INTERVAL_SECS: u64 = 300;

/// Minimum allowed interval between continuous spool snapshots (10 seconds).
pub const MIN_SPOOL_INTERVAL_SECS: u64 = 10;

/// Default number of committed snapshots retained locally (1 hour at 5-minute cadence).
pub const DEFAULT_SPOOL_RETENTION_COUNT: usize = 12;

/// Minimum allowed local snapshot retention count.
pub const MIN_SPOOL_RETENTION_COUNT: usize = 1;

/// Current on-disk schema version of [`SpoolIndex`].
pub const SPOOL_INDEX_SCHEMA_VERSION: u32 = 1;

/// Filename of the atomic JSON index at the root of `spool_dir`.
pub const SPOOL_INDEX_NAME: &str = "spool-index.json";

/// Filename of the atomic plain-text pointer naming the newest committed snapshot ID.
pub const SPOOL_LATEST_NAME: &str = "LATEST";

/// Advisory `flock(2)` lock file at the root of `spool_dir` serializing spool
/// writers (`capture_to_spool`, `mark_snapshot_shipped`,
/// `sweep_abandoned_staging_dirs`) against concurrent readers/shippers
/// (`lock_spool_shared`).
pub const SPOOL_LOCK_NAME: &str = ".spool.lock";

/// Prefix for uncommitted in-flight staging directories inside `spool_dir`.
pub const SPOOL_STAGING_PREFIX: &str = ".staging-";

/// Held advisory `flock(2)` guard on `<spool_dir>/.spool.lock`.
///
/// Dropping the guard closes the underlying file descriptor and releases the
/// advisory lock automatically.
#[derive(Debug)]
pub struct SpoolLock {
    #[cfg(unix)]
    _file: std::fs::File,
}

/// Acquire an exclusive advisory lock on `<spool_dir>/.spool.lock`, creating
/// `spool_dir` (refusing symlinks) if needed.
///
/// # Errors
///
/// Returns [`KataError::Storage`] if `spool_dir` is a symlink or `.spool.lock`
/// cannot be opened/locked.
pub fn lock_spool_exclusive(spool_dir: &Path) -> KataResult<SpoolLock> {
    create_real_directory(
        spool_dir,
        "backup spool",
        "the local snapshot spool root must be a real directory, never a symlink",
    )?;
    acquire_spool_lock(spool_dir, true)
}

/// Acquire a shared advisory lock on `<spool_dir>/.spool.lock` (used by
/// off-host shippers so retention pruning never deletes a snapshot directory
/// while it is being uploaded).
///
/// Callers must drop the returned [`SpoolLock`] before calling
/// [`mark_snapshot_shipped`] (which acquires an exclusive lock).
///
/// # Errors
///
/// Returns [`KataError::Storage`] if `.spool.lock` cannot be opened/locked.
pub fn lock_spool_shared(spool_dir: &Path) -> KataResult<SpoolLock> {
    acquire_spool_lock(spool_dir, false)
}

#[cfg(unix)]
fn acquire_spool_lock(spool_dir: &Path, exclusive: bool) -> KataResult<SpoolLock> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let lock_path = spool_dir.join(SPOOL_LOCK_NAME);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o660)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .map_err(|err| {
            KataError::Storage(format!(
                "backup spool: open lock file {} failed: {err}",
                lock_path.display()
            ))
        })?;
    let meta = file.metadata().map_err(|err| {
        KataError::Storage(format!(
            "backup spool: inspect lock file {} failed: {err}",
            lock_path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(KataError::Storage(format!(
            "backup spool: lock path {} is not a regular file",
            lock_path.display()
        )));
    }
    let op = if exclusive {
        rustix::fs::FlockOperation::LockExclusive
    } else {
        rustix::fs::FlockOperation::LockShared
    };
    loop {
        match rustix::fs::flock(&file, op) {
            Ok(()) => return Ok(SpoolLock { _file: file }),
            Err(rustix::io::Errno::INTR) => {}
            Err(err) => {
                return Err(KataError::Storage(format!(
                    "backup spool: flock {} failed: {err}",
                    lock_path.display()
                )));
            }
        }
    }
}

#[cfg(not(unix))]
fn acquire_spool_lock(_spool_dir: &Path, _exclusive: bool) -> KataResult<SpoolLock> {
    Ok(SpoolLock {})
}

/// Prefix for committed immutable snapshot directories inside `spool_dir`.
pub const SPOOL_SNAPSHOT_PREFIX: &str = "spool-";

/// Relative path inside a snapshot directory for the non-secret `admission.db` copy.
pub const SPOOL_ADMISSION_DB_REL: &str = "identity/admission.db";

/// Which durable assets a continuous spool snapshot captures.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotSpoolTier {
    /// Durable SQLite databases (and optional validated config) only, omitting
    /// file-backed `trees/cas` bytes.
    OperationalOnly,
    /// Full data-directory snapshot: durable SQLite databases, file-backed CAS
    /// tree bytes, and optional validated config.
    #[default]
    Full,
}

/// Configuration for the local continuous snapshot spool (ADR 0003 §10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotSpoolConfig {
    /// Local directory owned by `kata-control` storing committed `spool-*`
    /// directories, `spool-index.json`, and `LATEST`.
    pub spool_dir: PathBuf,
    /// Snapshot cadence in seconds (default `300`, minimum `10`).
    pub interval_secs: u64,
    /// Number of committed local snapshots to retain after each commit
    /// (default `12`, minimum `1`).
    pub retention_count: usize,
    /// Which durable assets each snapshot captures (`Full` or `OperationalOnly`).
    pub tier: SnapshotSpoolTier,
}

impl SnapshotSpoolConfig {
    /// Construct a [`SnapshotSpoolConfig`] with ADR 0003 §10 defaults
    /// (`interval_secs = 300`, `retention_count = 12`, `tier = Full`).
    #[must_use]
    pub fn new(spool_dir: PathBuf) -> Self {
        Self {
            spool_dir,
            interval_secs: DEFAULT_SPOOL_INTERVAL_SECS,
            retention_count: DEFAULT_SPOOL_RETENTION_COUNT,
            tier: SnapshotSpoolTier::Full,
        }
    }

    /// Validate all spool bounds fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`KataError::Config`] if `spool_dir` is empty or contains `..`,
    /// `interval_secs < MIN_SPOOL_INTERVAL_SECS`, or
    /// `retention_count < MIN_SPOOL_RETENTION_COUNT`.
    pub fn validate(&self) -> KataResult<()> {
        if self.spool_dir.as_os_str().is_empty() {
            return Err(KataError::Config(
                "backup spool: spool_dir must be non-empty".to_owned(),
            ));
        }
        if self
            .spool_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(KataError::Config(format!(
                "backup spool: spool_dir `{}` must not contain `..`",
                self.spool_dir.display()
            )));
        }
        if self.interval_secs < MIN_SPOOL_INTERVAL_SECS {
            return Err(KataError::Config(format!(
                "backup spool: interval_secs ({}) must be >= {MIN_SPOOL_INTERVAL_SECS}",
                self.interval_secs
            )));
        }
        if self.retention_count < MIN_SPOOL_RETENTION_COUNT {
            return Err(KataError::Config(format!(
                "backup spool: retention_count ({}) must be >= {MIN_SPOOL_RETENTION_COUNT}",
                self.retention_count
            )));
        }
        Ok(())
    }
}

/// Metadata for one durably committed snapshot directory inside `spool_dir`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpoolSnapshotEntry {
    /// Directory name under `spool_dir`: `spool-<YYYYMMDDTHHMMSSZ>-<ulid>`.
    pub snapshot_id: String,
    /// Wall-clock creation timestamp (Unix milliseconds).
    pub created_at_ms: u64,
    /// Inner [`super::BackupManifest::artifact_id`] if present.
    pub artifact_id: Option<String>,
    /// Capture tier used for this snapshot.
    pub tier: SnapshotSpoolTier,
    /// Captured SQLite database filenames.
    pub databases: Vec<String>,
    /// Captured durable tree roots (e.g. `["cas"]`).
    pub tree_roots: Vec<String>,
    /// Whether non-secret `identity/admission.db` was captured alongside stores.
    pub admission_included: bool,
    /// Unix millisecond timestamp when an off-host shipper marked this snapshot
    /// durably uploaded, or `None` if not yet shipped.
    pub shipped_at_ms: Option<u64>,
}

/// Atomic index written to `<spool_dir>/spool-index.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpoolIndex {
    /// Schema version (must equal [`SPOOL_INDEX_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Snapshot ID of the newest committed snapshot, matching `LATEST`.
    pub latest: Option<String>,
    /// Committed snapshots currently retained in `spool_dir`, ordered oldest -> newest.
    pub snapshots: Vec<SpoolSnapshotEntry>,
}

impl Default for SpoolIndex {
    fn default() -> Self {
        Self {
            schema_version: SPOOL_INDEX_SCHEMA_VERSION,
            latest: None,
            snapshots: Vec::new(),
        }
    }
}

/// Result of one atomic [`capture_to_spool`] or [`capture_to_spool_with_extra`] run.
#[derive(Clone, Debug)]
pub struct SpoolCaptureReport {
    /// Newly committed snapshot ID (`spool-<YYYYMMDDTHHMMSSZ>-<ulid>`).
    pub snapshot_id: String,
    /// Absolute or caller-rooted path to `<spool_dir>/<snapshot_id>`.
    pub snapshot_dir: PathBuf,
    /// Underlying backup capture outcome (manifest, consistency token, omissions).
    pub outcome: CaptureOutcome,
    /// Whether `identity/admission.db` was staged into this snapshot.
    pub admission_included: bool,
    /// Abandoned `.staging-*` entries swept before capturing this snapshot.
    pub swept_staging_dirs: Vec<String>,
    /// Superseded committed snapshots pruned AFTER this snapshot committed.
    pub pruned_snapshots: Vec<String>,
}

/// Validate a snapshot ID matches `spool-<YYYYMMDDTHHMMSSZ>-<ULID>` with no
/// path separators or traversal components.
pub fn validate_snapshot_id(snapshot_id: &str) -> KataResult<()> {
    if !snapshot_id.starts_with(SPOOL_SNAPSHOT_PREFIX)
        || snapshot_id.len() > 128
        || snapshot_id.contains('/')
        || snapshot_id.contains('\\')
        || snapshot_id.contains("..")
        || !snapshot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(KataError::Validation(format!(
            "backup spool: invalid snapshot_id `{snapshot_id}`"
        )));
    }
    Ok(())
}

/// Sweep any leftover `.staging-*` directories or files inside `spool_dir`
/// left behind by a prior crashed capture without touching committed snapshots.
///
/// Acquires the exclusive `.spool.lock` so an in-flight capture is never swept.
///
/// # Errors
///
/// Returns [`KataError::Storage`] if `spool_dir` cannot be enumerated or a
/// leftover staging entry cannot be removed.
pub fn sweep_abandoned_staging_dirs(spool_dir: &Path) -> KataResult<Vec<String>> {
    if spool_dir.symlink_metadata().is_err() {
        return Ok(Vec::new());
    }
    let _lock = lock_spool_exclusive(spool_dir)?;
    sweep_abandoned_staging_dirs_locked(spool_dir)
}

fn sweep_abandoned_staging_dirs_locked(spool_dir: &Path) -> KataResult<Vec<String>> {
    let entries = match std::fs::read_dir(spool_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(KataError::Storage(format!(
                "backup spool: read_dir {} failed: {err}",
                spool_dir.display()
            )));
        }
    };

    let mut swept = Vec::new();
    let mut removed_any_tmp = false;
    for entry in entries {
        let entry = entry.map_err(|err| {
            KataError::Storage(format!(
                "backup spool: read_dir entry in {} failed: {err}",
                spool_dir.display()
            ))
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let is_staging = name.starts_with(SPOOL_STAGING_PREFIX);
        let is_abandoned_publish_tmp = is_abandoned_spool_publish_tmp(name);
        if !is_staging && !is_abandoned_publish_tmp {
            continue;
        }
        let path = entry.path();
        // `file_type()` uses lstat semantics on Unix and does not follow symlinks.
        let file_type = entry.file_type().map_err(|err| {
            KataError::Storage(format!(
                "backup spool: inspect abandoned staging entry {} failed: {err}",
                path.display()
            ))
        })?;
        if file_type.is_dir() {
            if !is_staging {
                continue;
            }
            std::fs::remove_dir_all(&path).map_err(|err| {
                KataError::Storage(format!(
                    "backup spool: remove abandoned staging dir {} failed: {err}",
                    path.display()
                ))
            })?;
        } else {
            std::fs::remove_file(&path).map_err(|err| {
                KataError::Storage(format!(
                    "backup spool: remove abandoned staging file {} failed: {err}",
                    path.display()
                ))
            })?;
        }
        if is_staging {
            swept.push(name.to_owned());
        } else {
            removed_any_tmp = true;
        }
    }
    swept.sort();
    if !swept.is_empty() || removed_any_tmp {
        fsync_dir(spool_dir)?;
    }
    Ok(swept)
}

fn is_abandoned_spool_publish_tmp(name: &str) -> bool {
    let index_prefix = format!(".{SPOOL_INDEX_NAME}.");
    let latest_prefix = format!(".{SPOOL_LATEST_NAME}.");
    Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
        && (name.starts_with(&index_prefix) || name.starts_with(&latest_prefix))
}

/// Capture one verified, consistent snapshot of `data_dir` into `spool_cfg.spool_dir`,
/// atomically commit it (`spool-<utc>-<ulid>/`, `spool-index.json`, `LATEST`),
/// and prune superseded snapshots ONLY AFTER the new snapshot is durable.
///
/// # Errors
///
/// Returns [`KataError::Config`] on invalid spool configuration, or
/// [`KataError::Storage`] / [`KataError::Serialization`] on capture/fsync/publish
/// failure.
pub fn capture_to_spool(
    data_dir: &Path,
    config: Option<&crate::ConfigManager>,
    spool_cfg: &SnapshotSpoolConfig,
) -> KataResult<SpoolCaptureReport> {
    capture_to_spool_with_extra(data_dir, config, spool_cfg, |_staging_dir| Ok(false))
}

/// Like [`capture_to_spool`], allowing the caller (such as `kata-control`) to
/// stage non-secret sibling state (specifically `identity/admission.db`) inside
/// the staging directory BEFORE the directory is fsynced and atomically renamed.
///
/// `stage_extra` returns `Ok(true)` when `identity/admission.db` was staged, or
/// `Ok(false)` otherwise. If `stage_extra` returns `Err`, the staging directory
/// is removed and no committed state or `LATEST` pointer is modified.
///
/// # Errors
///
/// As [`capture_to_spool`], plus any error returned by `stage_extra`.
pub fn capture_to_spool_with_extra(
    data_dir: &Path,
    config: Option<&crate::ConfigManager>,
    spool_cfg: &SnapshotSpoolConfig,
    stage_extra: impl FnOnce(&Path) -> KataResult<bool>,
) -> KataResult<SpoolCaptureReport> {
    spool_cfg.validate()?;

    let spool_dir = &spool_cfg.spool_dir;
    let existed_before = spool_dir.symlink_metadata().is_ok();
    create_real_directory(
        spool_dir,
        "backup spool",
        "the local snapshot spool root must be a real directory, never a symlink",
    )?;
    #[cfg(unix)]
    if !existed_before {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(spool_dir, std::fs::Permissions::from_mode(0o700));
    }

    // Serialize all spool mutations (staging sweep, index/LATEST publish, and
    // post-commit retention pruning) against concurrent captures, `mark_snapshot_shipped`,
    // and shared-lock readers/shippers.
    let _spool_lock = acquire_spool_lock(spool_dir, true)?;

    // 1. Cleanly sweep any `.staging-*` directories abandoned by a prior crash.
    let swept_staging_dirs = sweep_abandoned_staging_dirs_locked(spool_dir)?;

    // 2. Allocate staging directory inside `spool_dir` (same filesystem for atomic rename).
    let created_at_ms = now_ms();
    let ulid = Ulid::new();
    let utc_compact = format_utc_compact(created_at_ms);
    let snapshot_id = format!("{SPOOL_SNAPSHOT_PREFIX}{utc_compact}-{ulid}");
    let staging_name = format!("{SPOOL_STAGING_PREFIX}{snapshot_id}");
    let staging_dir = spool_dir.join(&staging_name);
    let final_dir = spool_dir.join(&snapshot_id);

    std::fs::create_dir(&staging_dir).map_err(|err| {
        KataError::Storage(format!(
            "backup spool: create staging directory {} failed: {err}",
            staging_dir.display()
        ))
    })?;

    let staged_result = (|| -> KataResult<(CaptureOutcome, bool)> {
        let outcome = match spool_cfg.tier {
            SnapshotSpoolTier::Full => {
                backup_data_dir_with_consistency_token(data_dir, &staging_dir, config)?
            }
            SnapshotSpoolTier::OperationalOnly => {
                backup_data_dir_databases_only(data_dir, &staging_dir, config)?
            }
        };
        let admission_included = stage_extra(&staging_dir)?;
        // Fsync the staging root (and optional `identity/` child) before atomic rename.
        if admission_included {
            let id_dir = staging_dir.join("identity");
            if id_dir.is_dir() {
                fsync_dir(&id_dir)?;
            }
        }
        fsync_dir(&staging_dir)?;
        Ok((outcome, admission_included))
    })();

    let (outcome, admission_included) = match staged_result {
        Ok(res) => res,
        Err(err) => {
            let _ = std::fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    // 3. Atomically promote `.staging-<id>/` -> `spool-<utc>-<ulid>/` and fsync `spool_dir`.
    std::fs::rename(&staging_dir, &final_dir).map_err(|err| {
        let _ = std::fs::remove_dir_all(&staging_dir);
        KataError::Storage(format!(
            "backup spool: atomic commit rename {} -> {} failed: {err}",
            staging_dir.display(),
            final_dir.display()
        ))
    })?;
    fsync_dir(spool_dir)?;

    // 4. Durably update `spool-index.json` and `LATEST` pointer BEFORE any pruning.
    let mut index = load_or_reconcile_spool_index(spool_dir)?;
    let entry = SpoolSnapshotEntry {
        snapshot_id: snapshot_id.clone(),
        created_at_ms: outcome.manifest.created_at_ms,
        artifact_id: outcome.manifest.artifact_id.map(|id| id.to_string()),
        tier: spool_cfg.tier,
        databases: outcome.manifest.databases.clone(),
        tree_roots: outcome.manifest.tree_roots.clone(),
        admission_included,
        shipped_at_ms: None,
    };
    index
        .snapshots
        .retain(|existing| existing.snapshot_id != snapshot_id);
    index.snapshots.push(entry);
    index.snapshots.sort_by(|a, b| {
        a.created_at_ms
            .cmp(&b.created_at_ms)
            .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
    });
    index.latest = Some(snapshot_id.clone());

    publish_spool_index(spool_dir, &index)?;
    publish_spool_file_unique(
        spool_dir,
        SPOOL_LATEST_NAME,
        format!("{snapshot_id}\n").as_bytes(),
        "spool LATEST pointer",
    )?;

    // 5. Prune snapshots beyond `retention_count` ONLY AFTER the new snapshot is durably committed.
    let mut pruned_snapshots = Vec::new();
    if index.snapshots.len() > spool_cfg.retention_count {
        let excess = index.snapshots.len() - spool_cfg.retention_count;
        let to_prune: Vec<String> = index
            .snapshots
            .iter()
            .filter(|s| s.snapshot_id != snapshot_id)
            .take(excess)
            .map(|s| s.snapshot_id.clone())
            .collect();

        for doomed_id in &to_prune {
            let doomed_dir = spool_dir.join(doomed_id);
            if doomed_dir.symlink_metadata().is_ok() {
                std::fs::remove_dir_all(&doomed_dir).map_err(|err| {
                    KataError::Storage(format!(
                        "backup spool: prune superseded snapshot {} failed: {err}",
                        doomed_dir.display()
                    ))
                })?;
            }
            pruned_snapshots.push(doomed_id.clone());
        }
        if !pruned_snapshots.is_empty() {
            index
                .snapshots
                .retain(|s| !pruned_snapshots.contains(&s.snapshot_id));
            publish_spool_index(spool_dir, &index)?;
            fsync_dir(spool_dir)?;
        }
    }

    Ok(SpoolCaptureReport {
        snapshot_id,
        snapshot_dir: final_dir,
        outcome,
        admission_included,
        swept_staging_dirs,
        pruned_snapshots,
    })
}

/// Read `<spool_dir>/spool-index.json`, reconciling against committed
/// `spool-*` directories on disk so crash recovery after a directory rename
/// never loses visibility of a committed snapshot.
///
/// # Errors
///
/// Returns [`KataError::Storage`] on I/O failure or malformed index schema.
pub fn read_spool_index(spool_dir: &Path) -> KataResult<SpoolIndex> {
    let _lock = if spool_dir.is_dir() {
        Some(lock_spool_shared(spool_dir)?)
    } else {
        None
    };
    load_or_reconcile_spool_index(spool_dir)
}

/// Read `<spool_dir>/LATEST`, returning `Ok(None)` when absent.
///
/// # Errors
///
/// Returns [`KataError::Storage`] / [`KataError::Validation`] if `LATEST` is
/// unreadable or carries an invalid snapshot ID.
pub fn read_spool_latest(spool_dir: &Path) -> KataResult<Option<String>> {
    let _lock = if spool_dir.is_dir() {
        Some(lock_spool_shared(spool_dir)?)
    } else {
        None
    };
    let path = spool_dir.join(SPOOL_LATEST_NAME);
    if path.symlink_metadata().is_err() {
        return Ok(None);
    }
    let bytes = read_regular_file_bounded(&path, 512, "spool LATEST pointer")?;
    let text = String::from_utf8(bytes).map_err(|err| {
        KataError::Storage(format!(
            "backup spool: LATEST {} is not UTF-8: {err}",
            path.display()
        ))
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    validate_snapshot_id(trimmed)?;
    Ok(Some(trimmed.to_owned()))
}

/// List all committed snapshots currently in `spool_dir` (oldest -> newest).
///
/// # Errors
///
/// As [`read_spool_index`].
pub fn list_committed_snapshots(spool_dir: &Path) -> KataResult<Vec<SpoolSnapshotEntry>> {
    Ok(read_spool_index(spool_dir)?.snapshots)
}

/// Durably record `shipped_at_ms` on `snapshot_id` in `<spool_dir>/spool-index.json`
/// so off-host shippers skip already-shipped snapshots idempotently.
///
/// Acquires the exclusive `.spool.lock` around the index read-modify-write so
/// concurrent `capture_to_spool` runs never lose `shipped_at_ms` updates or
/// corrupt `spool-index.json`.
///
/// # Errors
///
/// Returns [`KataError::Validation`] if `snapshot_id` is invalid or absent, or
/// [`KataError::Storage`] if the index cannot be updated durably.
pub fn mark_snapshot_shipped(
    spool_dir: &Path,
    snapshot_id: &str,
    shipped_at_ms: u64,
) -> KataResult<()> {
    validate_snapshot_id(snapshot_id)?;
    if !spool_dir.is_dir() {
        return Err(KataError::Validation(format!(
            "backup spool: snapshot `{snapshot_id}` not found in {}",
            spool_dir.display()
        )));
    }
    let _spool_lock = lock_spool_exclusive(spool_dir)?;
    let mut index = load_or_reconcile_spool_index(spool_dir)?;
    let Some(entry) = index
        .snapshots
        .iter_mut()
        .find(|e| e.snapshot_id == snapshot_id)
    else {
        return Err(KataError::Validation(format!(
            "backup spool: snapshot `{snapshot_id}` not found in {}",
            spool_dir.display()
        )));
    };
    entry.shipped_at_ms = Some(shipped_at_ms);
    publish_spool_index(spool_dir, &index)
}

fn publish_spool_index(spool_dir: &Path, index: &SpoolIndex) -> KataResult<()> {
    let bytes = serde_json::to_vec_pretty(index)
        .map_err(|err| KataError::Serialization(format!("backup spool: encode index: {err}")))?;
    publish_spool_file_unique(spool_dir, SPOOL_INDEX_NAME, &bytes, "spool index")
}

/// Atomically publish `name` inside `spool_dir` through a unique per-write temp
/// file (`.<name>.<pid>.<ulid>.tmp` opened `O_CREAT | O_EXCL | O_NOFOLLOW`),
/// `sync_all`, `rename`, and `fsync_dir`.
fn publish_spool_file_unique(
    spool_dir: &Path,
    name: &str,
    bytes: &[u8],
    label: &str,
) -> KataResult<()> {
    let target = spool_dir.join(name);
    if let Ok(meta) = target.symlink_metadata()
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(KataError::Storage(format!(
            "backup spool: refuse to publish {label} over non-regular target {}",
            target.display()
        )));
    }

    let tmp_name = format!(".{name}.{}.{}.tmp", std::process::id(), Ulid::new());
    let tmp_path = spool_dir.join(&tmp_name);
    let write_res: KataResult<()> = (|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&tmp_path).map_err(|err| {
            KataError::Storage(format!(
                "backup spool: create temp {label} {} failed: {err}",
                tmp_path.display()
            ))
        })?;
        file.write_all(bytes).map_err(|err| {
            KataError::Storage(format!(
                "backup spool: write temp {label} {} failed: {err}",
                tmp_path.display()
            ))
        })?;
        file.sync_all().map_err(|err| {
            KataError::Storage(format!(
                "backup spool: sync temp {label} {} failed: {err}",
                tmp_path.display()
            ))
        })?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = std::fs::rename(&tmp_path, &target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(KataError::Storage(format!(
            "backup spool: publish {label} {} -> {} failed: {err}",
            tmp_path.display(),
            target.display()
        )));
    }
    fsync_dir(spool_dir)
}

fn load_or_reconcile_spool_index(spool_dir: &Path) -> KataResult<SpoolIndex> {
    let mut prior_by_id: BTreeMap<String, SpoolSnapshotEntry> = BTreeMap::new();
    let index_path = spool_dir.join(SPOOL_INDEX_NAME);
    if index_path.symlink_metadata().is_ok() {
        let raw = read_regular_file_bounded(&index_path, MAX_MANIFEST_BYTES, "spool index")?;
        let parsed: SpoolIndex = serde_json::from_slice(&raw).map_err(|err| {
            KataError::Serialization(format!(
                "backup spool: parse {}: {err}",
                index_path.display()
            ))
        })?;
        if parsed.schema_version != SPOOL_INDEX_SCHEMA_VERSION {
            return Err(KataError::Storage(format!(
                "backup spool: unsupported index schema_version {} (expected {SPOOL_INDEX_SCHEMA_VERSION})",
                parsed.schema_version
            )));
        }
        for entry in parsed.snapshots {
            prior_by_id.insert(entry.snapshot_id.clone(), entry);
        }
    }

    let entries = match std::fs::read_dir(spool_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(SpoolIndex::default()),
        Err(err) => {
            return Err(KataError::Storage(format!(
                "backup spool: read_dir {} failed: {err}",
                spool_dir.display()
            )));
        }
    };

    let mut committed = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            KataError::Storage(format!(
                "backup spool: read_dir entry in {} failed: {err}",
                spool_dir.display()
            ))
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !name.starts_with(SPOOL_SNAPSHOT_PREFIX) || validate_snapshot_id(name).is_err() {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let snap_dir = entry.path();
        if snap_dir.join(MANIFEST_NAME).symlink_metadata().is_err() {
            continue;
        }
        if let Some(existing) = prior_by_id.remove(name) {
            committed.push(existing);
        } else if let Ok(manifest) = read_manifest(&snap_dir) {
            let tier = if manifest.tree_roots.is_empty() {
                SnapshotSpoolTier::OperationalOnly
            } else {
                SnapshotSpoolTier::Full
            };
            let admission_included = snap_dir
                .join(SPOOL_ADMISSION_DB_REL)
                .symlink_metadata()
                .is_ok_and(|m| m.is_file());
            committed.push(SpoolSnapshotEntry {
                snapshot_id: name.to_owned(),
                created_at_ms: manifest.created_at_ms,
                artifact_id: manifest.artifact_id.map(|id| id.to_string()),
                tier,
                databases: manifest.databases,
                tree_roots: manifest.tree_roots,
                admission_included,
                shipped_at_ms: None,
            });
        }
    }

    committed.sort_by(|a, b| {
        a.created_at_ms
            .cmp(&b.created_at_ms)
            .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
    });
    let latest = committed.last().map(|s| s.snapshot_id.clone());
    Ok(SpoolIndex {
        schema_version: SPOOL_INDEX_SCHEMA_VERSION,
        latest,
        snapshots: committed,
    })
}

/// Format Unix epoch milliseconds as compact UTC `YYYYMMDDTHHMMSSZ` using
/// Howard Hinnant's civil-from-days algorithm (zero external date crates).
pub(crate) fn format_utc_compact(unix_ms: u64) -> String {
    let secs = unix_ms / 1_000;
    let secs_of_day = secs % 86_400;
    let days_since_epoch = i64::try_from(secs / 86_400).unwrap_or(0);

    // Civil date from days since 1970-01-01.
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    format!("{year:04}{m:02}{d:02}T{hour:02}{minute:02}{second:02}Z")
}
