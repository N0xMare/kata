//! Point-in-time SQLite/config/CAS-tree snapshot + restore for a Kata data
//! directory.
//!
//! This is an explicitly incomplete **data snapshot**, not a recoverable or
//! sealed-full backup of a Kata node. It does not capture jj state, identity or
//! credential material, workflow packs, provider assets, or external rebind
//! obligations, and it reaches only the main's `<data_dir>` — never a worker
//! node's own root.
//!
//! ## The CAS tree is captured with its metadata
//!
//! `cas.db` holds every `cas_objects` row, including `storage = 'file'` rows
//! whose bytes live in the sibling `cas/` DIRECTORY, and `operational.db` holds
//! the AUTHORITATIVE CAS roots object liveness is defined over. A database-only
//! capture would therefore restore a root and its metadata row with the bytes
//! absent.
//!
//! So the bytes are captured too. `discover_captured_trees` is a second
//! discovery pass driven by [`crate::durable_assets::DURABLE_ASSETS`] rather
//! than by a filename rule, `capture_tree` copies each member with its own
//! blake3 digest into `<artifact>/`[`TREES_SUBDIR`], the manifest records the
//! claim and the per-member evidence ([`BackupManifest::tree_roots`] /
//! [`BackupManifest::trees`]), and [`activate_captured_tree`] puts them back
//! member by member. `cas` is `Registration::Backup` in the map and does not
//! appear in the completeness report's omitted list.
//!
//! The backstop is `verify_authoritative_roots_resolve`, which refuses a data
//! directory whose unreleased authoritative roots do not resolve; with the tree
//! captured, that can only be a PARTIAL tree — a strict subset, because objects
//! are immutable and content-addressed. See [`activate_captured_tree`] for why
//! that soundness argument is `cas`'s and does not extend to `vcs.jj_repo`,
//! which stays uncaptured: it lives under an operator-declared root no shipped
//! mechanism resolves.
//!
//! Two properties of that capture are standing rules rather than details of one
//! function:
//!
//! * **A member's CONTENT is bound to its PATH wherever the asset says the path
//!   is derivable.** Checking a member against the digest the manifest records
//!   for it is a check of the manifest against itself, and the manifest is
//!   unauthenticated JSON. For `cas` the path IS a content address, so
//!   [`verify_member_address`] derives it from the bytes — with the manifest as
//!   neither input — at capture and at restore. Which assets have a derivable
//!   path is a field on the map row
//!   ([`crate::durable_assets::TreeMemberAddressing`]), never a name test here.
//! * **A BOUND overrun degrades; an INTEGRITY failure refuses.** The tree pass
//!   runs FIRST, so an error out of it fails the whole `kata backup` — databases
//!   included — which inverts *degrade capacity, refuse correctness* for any
//!   installation that outgrows a tree bound. [`TreeCapture`] carries the rule,
//!   the counter-case, and why an omission that is NAMED is not a silent loss.
//!
//! Operational decisions live in `operational.db`, which also holds the
//! execution-EVIDENCE tables (`execution_evidence`, `execution_evidence_claims`). The
//! delivery database retains derived event bytes plus authoritative cursor/high-water
//! metadata. There is no assignment mirror to capture: the authoritative heavy blob is
//! `operational.db`'s `attempts.assignment_json`. Memory, idempotency and CAS
//! retain their separate authority; the durable-asset map governs capture and
//! restore.
//!
//! This module copies those databases (and optionally the node config) into a
//! database-snapshot artifact and restores only those selected files into a
//! `data_dir`.
//!
//! **With ONE subtraction: `stage_cache.db` is not copied.**
//! *"A snapshot must capture what is on disk"* is the rule this exception is
//! argued against.
//! The stage cache is [`AssetAuthority::Rebuildable`], and the cheap tier a
//! rebuildable asset earns takes no digest — which models LOSING an asset, not
//! receiving an ALTERED one, and nothing rebuilds a database that is present
//! and wrong. The durable tier is not the answer either: it would let a
//! bit-rotted cache refuse the restore of the ledger. See
//! [`artifact_carries_database`] for the full argument and
//! [`clear_rebuildable_databases`] for the restore-side half that keeps a
//! restored node from holding hint rows its peers cannot verify.
//!
//! ## Consistency
//!
//! Each database is copied with SQLite's `VACUUM INTO`, which reads the
//! source inside a single read transaction and writes a fresh, fully
//! checkpointed database file. That yields a consistent snapshot **even
//! while another connection is concurrently writing** — the copy reflects
//! the state as of the transaction start and carries no `-journal` / `-wal` /
//! `-shm` sidecars of its own. Callers that own a live store may still call
//! [`crate::store::SqliteWorkflowStore::checkpoint`] first so its WAL is folded
//! in, but the copy is consistent regardless.
//!
//! Independent database snapshots do not establish a shared capture instant.
//! `backup_copy_order` copies operational authority after delivery metadata;
//! v4 additionally requires the source runtime's backup fence and verification
//! against the captured reference population. No status-adoption path repairs
//! or authorizes a restored execution.
//!
//! ## Restore
//!
//! [`restore_data_dir`] first validates and stages every selected artifact,
//! then activates each captured database into the target `data_dir`, first
//! removing any stale `-journal` / `-wal` / `-shm` sidecars so corrupt or
//! half-written journal state can't shadow the restored main file. Every
//! source/artifact failure therefore occurs before any target mutation.
//!
//! ## Durability (`MANIFEST_VERSION` 2)
//!
//! Target activation is crash-safe and tamper-evident through five durability
//! primitives — content digest, verify, `sync_all`,
//! tmp→fsync→rename→directory-fsync, and a restore journal. Without them a
//! restore could leave a partial target on power loss and could not detect a
//! byte-tampered but structurally valid database at all.
//!
//! See [`durable_publish`] for the ordering. The primitives are not applied
//! uniformly: [`DurabilityTier`] is a function of the durable-asset map's
//! `AssetAuthority`, because paying history-grade cost on an asset nothing
//! reads is the cost that makes backup slow for no correctness gain.
//! The journal lives under the TARGET, never the artifact —
//! [`restore_journal_path`] says why.
//!
//! ## A restore READS its artifact and WRITES its target
//!
//! Nothing on the restore path creates, renames, or removes anything inside
//! `backup_dir`. That is a property an operator can rely on — a mounted
//! snapshot, a directory copied out of an archive, a read-only share are all
//! legitimate artifacts — and
//! `a_read_only_artifact_directory_restores_wholly_and_mutates_nothing` measures
//! it rather than asserting it.
//!
//! ## The manifest's tier is NOT authority for the tier a restore enforces
//!
//! [`restore_tier`] derives it from the map. A manifest is unauthenticated JSON,
//! so a tier read out of one is a tier an attacker chose; see
//! [`refuse_weakened_tier`].
//!
//! ## File-backed CAS bytes round-trip
//!
//! Digests and atomic activation do nothing about an asset that was never
//! captured, so recovery of the CAS bytes is asserted directly:
//! `a_backup_restore_round_trip_recovers_file_backed_cas_bytes`.
//!
//! The ordinary snapshot API remains v2 and cannot earn recoverability. The v4
//! API requires a complete treatment map, generation-bound worker evidence and
//! a trusted runtime verifier of actual captured references and isolated remote
//! closure. Only `VerifiedRecoveryArtifact` carries that verified classification.
//! Restore extracts into an offline target; runtime activation still owes fresh
//! identity, explicit credential/endpoint rebinding and unresolved-effect quarantine.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};

use kata_types::{KataError, KataResult};

use crate::durable_assets::{
    CompletenessVerdict, DURABLE_ASSETS, assess_backup_class, classify_data_dir_entry,
};

mod capture;
mod checkpoint_files;
mod databases;
mod directories;
mod files;
mod import_catalog;
mod limits;
mod manifest;
mod proven_dir;
mod recovery_assets;
mod restore;
mod restore_journal;
mod spool;
mod tier;
mod tree_capture;
mod tree_restore;
mod workspace_checkpoints;

pub use capture::{
    CaptureOutcome, OmittedAsset, backup_data_dir, backup_data_dir_with_consistency_token,
    backup_recovery_data_dir,
};
pub use checkpoint_files::{
    capture_checkpoint_tree, restore_checkpoint_tree, verify_checkpoint_tree,
    verify_materialized_checkpoint_tree,
};
pub use import_catalog::{
    PreparedCloneImport, inherited_worker_generations, prepare_clone_import,
    verify_import_evidence, verify_import_evidence_before,
};
pub use limits::MAX_TREE_FILE_BYTES;
pub use manifest::{
    BackupManifest, CapturedAsset, CapturedTree, CapturedTreeEntry, MANIFEST_VERSION,
    ProducerIdentity, manifest_completeness, read_manifest,
};
pub use recovery_assets::{
    CapturedRecoveryReferences, ExternalRecoveryGeneration, InheritedRecoveryGeneration,
    RECOVERY_MANIFEST_VERSION, RecoveryAsset, RecoveryCapture, RecoveryMemberSource,
    RecoveryRebindTarget, RecoveryTreatment, RecoveryVerifier, RemoteRecoveryProof,
    VerifiedRecoveryArtifact, WorkerRecoveryReceipt, read_remote_recovery_proof,
    recovery_evidence_root,
};
pub use restore::{
    preflight_restore_artifact, restore_data_dir, restore_recovery_data_dir,
    verify_recovery_artifact,
};
pub use restore_journal::RestoreJournal;
pub use spool::{
    DEFAULT_SPOOL_INTERVAL_SECS, DEFAULT_SPOOL_RETENTION_COUNT, MIN_SPOOL_INTERVAL_SECS,
    MIN_SPOOL_RETENTION_COUNT, SPOOL_ADMISSION_DB_REL, SPOOL_INDEX_NAME,
    SPOOL_INDEX_SCHEMA_VERSION, SPOOL_LATEST_NAME, SPOOL_LOCK_NAME, SPOOL_SNAPSHOT_PREFIX,
    SPOOL_STAGING_PREFIX, SnapshotSpoolConfig, SnapshotSpoolTier, SpoolCaptureReport, SpoolIndex,
    SpoolLock, SpoolSnapshotEntry, capture_to_spool, capture_to_spool_with_extra,
    list_committed_snapshots, lock_spool_exclusive, lock_spool_shared, mark_snapshot_shipped,
    read_spool_index, read_spool_latest, sweep_abandoned_staging_dirs, validate_snapshot_id,
};
pub use tier::{DurabilityTier, durability_tier};
pub use workspace_checkpoints::{
    MAX_CHECKPOINT_BYTES, RecoveryCheckpointEntry, RecoveryCheckpointTree, RecoverySleepCheckpoint,
    RecoveryWorkspaceCheckpoint, recovery_workspace_checkpoints,
};

#[cfg(any(test, feature = "test-support"))]
pub use capture::backup_data_dir_with_tree_bounds;
#[cfg(any(test, feature = "test-support"))]
pub use restore::restore_data_dir_aborting_before_activation;
#[cfg(any(test, feature = "test-support"))]
pub use tree_capture::reseal_tree_entry_digest;

// The SQLite checks below and the pre-existing children (`checkpoint_files`,
// `import_catalog`, `recovery_assets`, `workspace_checkpoints`) reach these
// through `super::`.
use directories::claim_owned_path;
use files::{
    fsync_dir, hex_digest, regular_source_metadata, revalidate_source_after_read,
    validate_opened_source,
};
use limits::{MAX_DATABASE_BYTES, MAX_MANIFEST_BYTES, MAX_TOTAL_DATABASE_BYTES};
use manifest::{validate_asset_records, verify_captured_digest};
use proven_dir::ProvenDir;
use restore::preflight_restore_manifest;
use tree_capture::copy_hashing;

#[cfg(doc)]
use self::{
    databases::{
        artifact_carries_database, clear_rebuildable_databases, validate_stores_directory,
    },
    directories::create_owned_file,
    files::{activate_staged_file, durable_publish},
    tier::{refuse_weakened_tier, restore_tier},
    tree_capture::{TreeCapture, verify_member_address},
    tree_restore::activate_captured_tree,
};
#[cfg(doc)]
use crate::durable_assets::AssetAuthority;

/// Subdirectory of a backup artifact holding the copied SQLite databases.
pub const STORES_SUBDIR: &str = "stores";

/// Subdirectory of a backup artifact holding the copied DIRECTORY TREES, one
/// child per [`CapturedTree::name`].
///
/// Separate from [`STORES_SUBDIR`] rather than nested inside it, because
/// [`validate_stores_directory`] enumerates that directory and refuses anything
/// that looks like a SQLite sidecar — a rule about database copies that has
/// nothing to say about a CAS shard. Keeping the two roots disjoint means a
/// tree entry can never be mistaken for a database and vice versa, at the price
/// of one more `create_dir_all`.
pub const TREES_SUBDIR: &str = "trees";

/// Filename the node config is copied to inside a backup artifact.
pub const CONFIG_COPY_NAME: &str = "kata.toml";

/// Filename of the JSON manifest written at the root of every artifact.
pub const MANIFEST_NAME: &str = "backup-manifest.json";

/// Filename of the restore-progress journal a restore writes while it is
/// activating targets. See [`restore_journal_path`] for WHERE it goes and why
/// that is not the artifact directory.
pub const RESTORE_JOURNAL_NAME: &str = "backup-restore-journal.json";

/// The `<data_dir>`-relative directory holding [`RESTORE_JOURNAL_NAME`].
///
/// Already a recognized top-level data-directory root and a
/// [`crate::durable_assets::DURABLE_ASSETS`] row
/// (`AssetLocation::DataDirTree("recovery-generations")`). See
/// [`restore_journal_path`].
pub const RESTORE_JOURNAL_SUBDIR: &str = "recovery-generations";

/// Where a restore of `data_dir` keeps its [`RestoreJournal`].
///
/// # It is NOT in the artifact directory
///
/// A journal published INTO `backup_dir` — the operator's artifact — by
/// [`durable_publish`], which does `File::create` there, would make a restore
/// from a read-only artifact directory FAIL partway through activation and leave
/// the target half-restored: the mixed plane `MANIFEST_VERSION` 2 exists to
/// eliminate.
///
/// # Why the ARTIFACT is the wrong home even when it IS writable
///
/// A BACKUP artifact is operator-supplied — a mounted snapshot, a directory copied out of an archive,
/// a read-only share — and writing to it is wrong on three counts beyond
/// writability: it MUTATES the operator's backup, it is scoped to the artifact
/// rather than to the target so two targets restored from one artifact share one
/// journal, and it makes the *source* of a restore a thing the restore must be
/// able to modify. A restore reads its artifact and writes its target; nothing
/// else.
///
/// # Why not simply `<data_dir>/backup-restore-journal.json`
///
/// Restore work belongs under the existing recovery root, not a new top-level
/// asset family. Boot does not adopt an identity-less restored directory.
/// This module produces a data snapshot, not a bootable recovered authority.
/// Journal placement therefore does not discharge the complete recoverable
/// restore contract or authorize stamping an identity onto restored state.
///
/// # Residue this does NOT remove, disclosed rather than implied
///
/// `<target>.restore-tmp` (see [`activate_staged_file`]) is a top-level `<data_dir>` entry
/// and is foreign to the same inventory. Every in-process failure path removes it; a
/// SIGKILL or power loss between `File::create` and `rename` cannot, and that residue is
/// inherent to publish-through-rename rather than to this placement — `data_dir_lock`'s own
/// `.main-identity-<ulid>.tmp` is the same shape, and the inventory SKIPS that one by
/// prefix. Moving the temporary out of the target's own directory would buy an inventory
/// refusal at the price of making the atomic rename cross-directory, which is the one thing
/// in this module that must not become conditional on layout. So it stays beside its
/// target, and teaching the inventory about restore residue is a change to a shipped
/// production refusal in another crate — named here so it is a decision and not an
/// oversight.
#[must_use]
pub fn restore_journal_path(data_dir: &Path) -> PathBuf {
    data_dir
        .join(RESTORE_JOURNAL_SUBDIR)
        .join(RESTORE_JOURNAL_NAME)
}

/// Suffix of the transient file a capture `VACUUM INTO`s before renaming it
/// into the artifact.
const CAPTURE_TMP_SUFFIX: &str = ".capture-tmp";

/// Suffix of the transient file a restore streams into before renaming it over
/// the target.
const RESTORE_TMP_SUFFIX: &str = ".restore-tmp";

const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

const SQLITE_MINIMUM_BYTES: u64 = 100;

fn validate_sqlite(path: &Path) -> KataResult<()> {
    validate_sqlite_header(path)?;
    let result = crate::inspect_optional_immutable_sqlite(
        path,
        "restore artifact database",
        |connection| {
            connection
                .query_row("PRAGMA quick_check(1)", [], |row| row.get::<_, String>(0))
                .map_err(|e| {
                    KataError::Storage(format!(
                        "restore: SQLite integrity check {} failed: {e}",
                        path.display()
                    ))
                })
        },
    )?
    .ok_or_else(|| {
        KataError::Storage(format!(
            "restore: database source {} disappeared during inspection",
            path.display()
        ))
    })?;
    if result != "ok" {
        return Err(KataError::Storage(format!(
            "restore: SQLite integrity check {} reported {result:?}",
            path.display()
        )));
    }
    Ok(())
}

fn validate_sqlite_header(path: &Path) -> KataResult<()> {
    let metadata = regular_source_metadata(path, MAX_DATABASE_BYTES, "database")?;
    let mut file = File::open(path).map_err(|e| {
        KataError::Storage(format!(
            "restore: open SQLite artifact {} for header validation failed: {e}",
            path.display()
        ))
    })?;
    validate_opened_source(path, &metadata, &file, MAX_DATABASE_BYTES, "database")?;
    let length = metadata.len();
    if length < SQLITE_MINIMUM_BYTES {
        return Err(KataError::Storage(format!(
            "restore: SQLite artifact {} is truncated: {length} bytes; minimum is {SQLITE_MINIMUM_BYTES}",
            path.display()
        )));
    }
    let mut header = [0_u8; SQLITE_HEADER.len()];
    file.read_exact(&mut header).map_err(|e| {
        KataError::Storage(format!(
            "restore: read SQLite header {} failed: {e}",
            path.display()
        ))
    })?;
    revalidate_source_after_read(path, &metadata, &file, "database")?;
    if &header != SQLITE_HEADER {
        return Err(KataError::Storage(format!(
            "restore: SQLite artifact {} has an invalid file header",
            path.display()
        )));
    }
    Ok(())
}

/// Copy a single SQLite database from `src` to `dst` via `VACUUM INTO`.
///
/// The destination must not already exist (SQLite refuses to overwrite),
/// so any prior copy is removed first. The source is opened read-write but
/// only read from; `VACUUM INTO` runs inside a read transaction, so this is
/// safe against concurrent writers on `src`.
///
/// `VACUUM INTO` is the one write in this module whose `open(2)` takes no flags
/// from us, so the destination is cleared through [`claim_owned_path`] — the same
/// [`create_owned_file`] open every other write position uses, followed by an
/// `unlink(2)`. What that buys over the `if dst.exists()` guard it replaces: that
/// one RESOLVED the path, answered `false` for a dangling symlink, and left
/// SQLite creating the copy through the link.
fn vacuum_into(src: &Path, dst: &Path) -> KataResult<()> {
    claim_owned_path(
        dst,
        "backup",
        "a copy may not be vacuumed through a link, a hard link or a pipe: the bytes would land \
         outside the directory this stage publishes into while the rename moved the obstruction in",
    )?;
    let conn = Connection::open_with_flags(
        src,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| {
        KataError::Storage(format!("backup: open source {} failed: {e}", src.display()))
    })?;
    // `VACUUM INTO` takes a filename expression; a bound parameter is
    // supported, but we build an escaped single-quoted literal so the
    // statement is unambiguous across sqlite builds. Single quotes in the
    // path (rare, but legal on unix) are escaped by doubling.
    let dst_str = dst.to_string_lossy().replace('\'', "''");
    conn.execute_batch(&format!("VACUUM INTO '{dst_str}'"))
        .map_err(|e| {
            KataError::Storage(format!(
                "backup: VACUUM INTO {} from {} failed: {e}",
                dst.display(),
                src.display()
            ))
        })?;
    Ok(())
}

#[cfg(test)]
#[path = "backup_tests.rs"]
mod tests;
