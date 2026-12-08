//! Restore: preflighting an artifact, staging it privately, and activating it into
//! a data directory.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;

use kata_types::{KataError, KataResult};

use super::databases::{
    clear_rebuildable_databases, reject_ambient_sidecars, validate_stores_directory,
    validate_total_database_bytes,
};
use super::files::{
    activate_staged_file, regular_source_metadata, same_file_snapshot, stage_regular_file,
    validate_bundled_config, validate_config_restore_request,
};
use super::limits::MAX_DATABASE_BYTES;
use super::manifest::{BackupManifest, read_manifest, verify_captured_digest};
use super::proven_dir::ProvenDir;
use super::recovery_assets::{
    RECOVERY_MANIFEST_VERSION, RecoveryVerifier, VerifiedRecoveryArtifact,
};
use super::restore_journal::{
    clear_restore_journal, journal_records_activation, load_or_reset_restore_journal,
    record_activation,
};
use super::tier::{asset_record, restore_tier, restore_tree_tier};
use super::tree_restore::{activate_captured_tree, verify_captured_tree_sources};
use super::{CONFIG_COPY_NAME, STORES_SUBDIR, validate_sqlite};

#[cfg(doc)]
use super::{MANIFEST_NAME, capture::backup_data_dir, restore_journal_path};

static RESTORE_STAGE_NONCE: AtomicU64 = AtomicU64::new(0);

/// Restore the SQLite/config subset of a `data_dir` from an incomplete data
/// snapshot produced by [`backup_data_dir`].
///
/// Reads the manifest at `backup_dir/`[`MANIFEST_NAME`], creates
/// `data_dir` if absent, and copies each captured database back into it —
/// first deleting any stale `<name>-journal` / `<name>-wal` / `<name>-shm`
/// sidecar so a
/// corrupt WAL from a wiped/half-written data_dir cannot shadow the
/// restored main database. If the artifact bundled a config and
/// `restore_config_to` is `Some`, the config copy is restored there only when
/// its target-context `node.data_dir` resolves to this exact `data_dir`.
///
/// Existing files in an identity-less `data_dir` are overwritten. A target
/// containing `main-identity.json` is refused before artifact staging or target
/// mutation: a data snapshot is not authority to roll back an identified main.
/// Callers still own writer exclusion; `kata restore` supplies it through
/// installed-lifecycle coordination, the discovery lease, and kernel-held
/// data-directory authority.
///
/// # Errors
///
/// Returns `KataError::Config` for an incoherent config restore,
/// `KataError::Storage` on any filesystem failure, and
/// `KataError::Serialization` if the manifest cannot be decoded.
pub fn restore_data_dir(
    backup_dir: &Path,
    data_dir: &Path,
    restore_config_to: Option<&Path>,
) -> KataResult<BackupManifest> {
    restore_data_dir_with_hooks(
        backup_dir,
        data_dir,
        restore_config_to,
        |_name, _tmp| Ok(()),
    )
}

/// [`restore_data_dir`]'s real body, parameterized over a deterministic test
/// hook at the crash boundary that matters.
///
/// `before_activate(name, tmp)` fires when a `Durable` asset's replacement is
/// fully written and `fsync`ed at `tmp` and the target has NOT yet been
/// replaced. Returning `Err` aborts the restore exactly there, in-process.
pub(super) fn restore_data_dir_with_hooks(
    backup_dir: &Path,
    data_dir: &Path,
    restore_config_to: Option<&Path>,
    before_activate: impl FnMut(&str, &Path) -> KataResult<()>,
) -> KataResult<BackupManifest> {
    restore_data_dir_with_recovery(
        backup_dir,
        data_dir,
        restore_config_to,
        before_activate,
        None,
    )
}

/// Validate a v4 artifact's bytes and runtime closure without mutating a target.
pub fn verify_recovery_artifact(
    backup_dir: &Path,
    verifier: &dyn RecoveryVerifier,
) -> KataResult<VerifiedRecoveryArtifact> {
    let manifest = read_manifest(backup_dir)?;
    super::recovery_assets::verify(backup_dir, &manifest, verifier)?;
    Ok(VerifiedRecoveryArtifact::from_verified(manifest))
}

/// Extract a verified clone/import artifact into an identity-less offline target.
/// Runtime activation still owes fresh identity, explicit rebinds and quarantine.
pub fn restore_recovery_data_dir(
    backup_dir: &Path,
    data_dir: &Path,
    restore_config_to: Option<&Path>,
    verifier: &dyn RecoveryVerifier,
) -> KataResult<VerifiedRecoveryArtifact> {
    let manifest = restore_data_dir_with_recovery(
        backup_dir,
        data_dir,
        restore_config_to,
        |_, _| Ok(()),
        Some(verifier),
    )?;
    Ok(VerifiedRecoveryArtifact::from_verified(manifest))
}

fn restore_data_dir_with_recovery(
    backup_dir: &Path,
    data_dir: &Path,
    restore_config_to: Option<&Path>,
    mut before_activate: impl FnMut(&str, &Path) -> KataResult<()>,
    verifier: Option<&dyn RecoveryVerifier>,
) -> KataResult<BackupManifest> {
    refuse_identified_restore_target(data_dir)?;
    let manifest = read_manifest(backup_dir)?;
    if manifest.version == RECOVERY_MANIFEST_VERSION {
        let verifier = verifier.ok_or_else(|| {
            KataError::Storage(
                "v4 recovery restore requires runtime reference and remote verification".into(),
            )
        })?;
        super::recovery_assets::verify(backup_dir, &manifest, verifier)?;
        if data_dir.join("idempotency.db").symlink_metadata().is_ok() {
            return Err(KataError::Storage("verified clone extraction refuses an existing target replay store; preserve interrupted activation offline".into()));
        }
    } else if verifier.is_some() {
        return Err(KataError::Storage(
            "v2 data snapshot cannot become a recoverable artifact".into(),
        ));
    }
    let staged = preflight_and_stage_restore(backup_dir, data_dir, restore_config_to, &manifest)?;

    std::fs::create_dir_all(data_dir).map_err(|e| {
        KataError::Storage(format!(
            "restore: create_dir_all({}) failed: {e}",
            data_dir.display()
        ))
    })?;

    // The OTHER half of `artifact_carries_database`, and it is required rather
    // than tidy.
    //
    // Restore accepts only an identity-less offline extraction target, which may
    // still contain residue from an interrupted extraction. A rebuildable database
    // the artifact deliberately does not carry must not SURVIVE that retry beside
    // authority restored to the capture instant: `capsule_reuse_v1` hints name
    // occurrences `operational.db` owns, and a hint whose plane the restore
    // rolled back points at a source that may no longer be accepted — a miss
    // the operational re-verification answers correctly, but one the node is
    // better without.
    //
    // Removing it is licensed by the same row that licensed not carrying it:
    // `RetentionRule::Reclaimable` is *"reclaimable at any time without
    // correctness loss"*.
    //
    // AFTER the preflight, so an artifact that fails verification still mutates
    // nothing, and BEFORE the trees and databases, so no interleaving leaves the
    // target holding a cache row whose object the restore has already rolled
    // back. Sidecars first and the main file last: a crash between them leaves a
    // valid database missing its most recent WAL frames, which is rebuildable
    // cache content, while the reverse order can leave a stale `-wal` beside a
    // freshly created database.
    clear_rebuildable_databases(data_dir)?;

    // Scoped to ONE artifact by its `artifact_id`, so a journal left by a
    // different artifact's interrupted restore is discarded rather than misread
    // as progress. A v1 artifact has no id and therefore no journal — see
    // `BackupManifest::artifact_id`.
    //
    // Keyed on the TARGET, not on the artifact: `restore_journal_path` explains
    // why, and the artifact directory is opened strictly read-only from here on.
    let mut journal = manifest
        .artifact_id
        .map(|artifact_id| load_or_reset_restore_journal(data_dir, artifact_id))
        .transpose()?;

    // TREES BEFORE DATABASES, mirroring the capture order and for the sharper
    // reason: an interruption here leaves objects with no roots (an orphan,
    // which is safe) rather than roots with no objects (a dangling reference,
    // which is never safe to guess at). Reversing this would
    // put the unsafe side of that asymmetry on the crash path.
    for tree in &manifest.trees {
        let tier = restore_tree_tier(tree);
        activate_captured_tree(backup_dir, data_dir, tree, tier, &mut before_activate)?;
        // The journal entry is a RECORD that this tree completed, not the skip
        // token it is for a file asset: `activate_captured_tree` resumes per
        // MEMBER from the per-member digests, which is a strictly stronger
        // proof than a name in a list. Recording it anyway is what stops the
        // journal from under-reporting an entire asset rather than progress
        // within one.
        record_activation(data_dir, journal.as_mut(), &tree.name, tier)?;
    }

    // The RESUME probe's root, opened once. `<data_dir>` is operator-typed and
    // resolved; every database name under it is one plain component
    // (`validate_database_names`) reached by `openat` with `O_NOFOLLOW`.
    let data_root = ProvenDir::open_operator_root(
        data_dir,
        "restore",
        "a restore's target data directory must be a directory",
    )?;
    for name in &manifest.databases {
        let src = staged.stores_dir().join(name);
        if manifest.version == RECOVERY_MANIFEST_VERSION && name == "idempotency.db" {
            continue;
        }
        let dst = data_dir.join(name);
        let tier = restore_tier(&manifest, name);
        if journal_records_activation(journal.as_ref(), name, &data_root, &manifest)? {
            continue;
        }
        // Clear stale rollback/WAL/SHM sidecars before overwriting the main file.
        // A vacuumed copy is self-contained, so leftover sidecars from the
        // previous (possibly corrupt) database must not survive.
        for sidecar in [
            format!("{name}-journal"),
            format!("{name}-wal"),
            format!("{name}-shm"),
        ] {
            let sidecar_path = data_dir.join(&sidecar);
            match std::fs::remove_file(&sidecar_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(KataError::Storage(format!(
                        "restore: remove stale sidecar {} failed: {e}",
                        sidecar_path.display()
                    )));
                }
            }
        }
        activate_staged_file(&src, &dst, "database", tier, name, &mut before_activate)?;
        record_activation(data_dir, journal.as_mut(), name, tier)?;
    }

    if manifest.config_included
        && let Some(dst) = restore_config_to
    {
        let src = staged.root.join(CONFIG_COPY_NAME);
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                KataError::Storage(format!(
                    "restore: create config parent {} failed: {e}",
                    parent.display()
                ))
            })?;
        }
        let tier = restore_tier(&manifest, CONFIG_COPY_NAME);
        activate_staged_file(
            &src,
            dst,
            "config",
            tier,
            CONFIG_COPY_NAME,
            &mut before_activate,
        )?;
        record_activation(data_dir, journal.as_mut(), CONFIG_COPY_NAME, tier)?;
    }

    if manifest.version == RECOVERY_MANIFEST_VERSION {
        let deadline = verifier
            .ok_or_else(|| {
                KataError::Storage("recovery extraction requires runtime verifier".into())
            })?
            .deadline();
        super::recovery_assets::restore_evidence(backup_dir, data_dir, &manifest, deadline)?;
        super::import_catalog::preserve_source_manifest(data_dir, &manifest)?;
    }

    // Every target is durably in place, so the journal has nothing left to
    // resume. Removing it is what makes its PRESENCE mean "a restore of this
    // artifact was interrupted" — a journal that outlived a successful restore
    // would make the signal unreadable.
    if journal.is_some() {
        clear_restore_journal(data_dir)?;
    }

    Ok(manifest)
}

/// A data snapshot may populate only an identity-less offline target. Identity
/// proves this path already belongs to a runtime generation, and overwriting
/// files beneath it would be an authority rollback that this artifact cannot
/// authorize.
fn refuse_identified_restore_target(data_dir: &Path) -> KataResult<()> {
    let identity = data_dir.join("main-identity.json");
    match std::fs::symlink_metadata(&identity) {
        Ok(_) => Err(KataError::Storage(format!(
            "restore: identified runtime directory {} contains main-identity.json; use a separate identity-less target and preserve both directories offline",
            data_dir.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(KataError::Storage(format!(
            "restore: inspect runtime identity {} failed: {error}",
            identity.display()
        ))),
    }
}

/// Perform a bounded, read-only validation of a restore artifact.
///
/// This is suitable for callers that need to reject an invalid artifact
/// before acquiring lifecycle or data-directory authority. It validates the
/// manifest, source topology, sidecar absence, file-size bounds, and SQLite
/// integrity without creating staging or target paths. When the bundled config
/// will be restored, `restore_config_to` must be its eventual absolute target
/// and `expected_data_dir` its absolute database destination. The exact source
/// bytes are semantically validated in that path context and must select the
/// same normalized data directory. Requesting config restoration from an
/// artifact that has no bundled config is rejected.
/// [`restore_data_dir`] repeats the relevant checks on staged bytes under
/// authority; this method is an early fail-closed inspection, not a token that
/// suppresses revalidation.
///
/// # Read-only means read-only, and it does NOT check for writability
///
/// A restore never writes into `backup_dir` (the journal lives under the
/// target; see [`restore_journal_path`]), so there is no writability
/// requirement to check, and refusing a non-writable artifact up front would
/// only forbid a read-only artifact that restores correctly.
///
/// # Errors
///
/// Returns `KataError::Config` for an incoherent config restore,
/// `KataError::Storage` for unsafe, missing, oversized, non-regular, or corrupt
/// artifact content, and `KataError::Serialization` for a malformed manifest.
pub fn preflight_restore_artifact(
    backup_dir: &Path,
    expected_data_dir: &Path,
    restore_config_to: Option<&Path>,
) -> KataResult<BackupManifest> {
    let manifest = read_manifest(backup_dir)?;
    preflight_restore_manifest(backup_dir, expected_data_dir, restore_config_to, manifest)
}

pub(super) fn preflight_restore_manifest(
    backup_dir: &Path,
    expected_data_dir: &Path,
    restore_config_to: Option<&Path>,
    manifest: BackupManifest,
) -> KataResult<BackupManifest> {
    validate_config_restore_request(&manifest, restore_config_to)?;
    let stores_dir = backup_dir.join(STORES_SUBDIR);
    validate_stores_directory(&stores_dir)?;
    // The operator typed `<backup_dir>`, so every component of it is RESOLVED;
    // `stores` and the bundled config below it are the artifact's own layout and
    // are `openat`ed with `O_NOFOLLOW`. Held for the whole probe so both digest
    // positions below reach their bytes through a proven descriptor rather than
    // through a path a prepared artifact can redirect.
    let artifact_root = ProvenDir::open_operator_root(
        backup_dir,
        "restore",
        "a restore's artifact directory must be a directory",
    )?;
    let stores_root = artifact_root.open_child(
        OsStr::new(STORES_SUBDIR),
        "restore",
        "every database this restore digests lives under it, and a restore may not digest them \
         through a link out of the artifact",
    )?;
    let mut total_database_bytes = 0_u64;
    for name in &manifest.databases {
        reject_ambient_sidecars(&stores_dir, name)?;
        let source = stores_dir.join(name);
        let metadata = regular_source_metadata(&source, MAX_DATABASE_BYTES, "database")?;
        total_database_bytes = total_database_bytes
            .checked_add(metadata.len())
            .ok_or_else(|| {
                KataError::Storage("restore: total database size overflowed".to_string())
            })?;
        validate_total_database_bytes(total_database_bytes)?;
        validate_sqlite(&source)?;
        // The digest, on the ARTIFACT bytes, in the read-only probe — so a
        // tampered artifact is refused before a lifecycle lease, a discovery
        // lease or a data-directory identity can be materialized for it.
        if let Some(asset) = asset_record(&manifest, name) {
            let (file, _) = stores_root.open_source_file(
                OsStr::new(name.as_str()),
                MAX_DATABASE_BYTES,
                "restore",
                "database",
            )?;
            verify_captured_digest(file, &source, asset)?;
        }
        let after = regular_source_metadata(&source, MAX_DATABASE_BYTES, "database")?;
        if !same_file_snapshot(&metadata, &after) {
            return Err(KataError::Storage(format!(
                "restore: database source {} changed during preflight",
                source.display()
            )));
        }
    }
    if manifest.config_included {
        let bundled = backup_dir.join(CONFIG_COPY_NAME);
        // BEFORE the semantic validation, matching `preflight_and_stage_restore`.
        // The order is the operator-facing part: a bundled config that fails to
        // parse can only have been SUBSTITUTED (capture refuses to bundle one it
        // could not load), so "this artifact was modified since capture" is the
        // true diagnosis and `failed to parse` is the misleading one — it reads
        // as a complaint about the operator's own config.
        if let Some(asset) = asset_record(&manifest, CONFIG_COPY_NAME) {
            // Through the proven root, never a bare `File::open` on
            // `<artifact>/kata.toml`: that would follow a link out of the
            // artifact and could be SATISFIED by what it found, and a
            // reader-less FIFO there would hang `kata restore` forever in its
            // first gate. See `digest_reader`.
            let (file, _) = artifact_root.open_source_file(
                OsStr::new(CONFIG_COPY_NAME),
                crate::MAX_CONFIG_FILE_BYTES,
                "restore",
                "bundled config",
            )?;
            verify_captured_digest(file, &bundled, asset)?;
        }
        validate_bundled_config(&bundled, expected_data_dir, restore_config_to)?;
    }
    // Every captured tree member, digested in the artifact, in the probe that
    // runs before any lease is taken — so a tampered CAS object is refused by
    // name before a lifecycle lease, a discovery lease, or a data-directory
    // identity exists for it.
    verify_captured_tree_sources(backup_dir, &manifest)?;
    Ok(manifest)
}

/// A private, same-owner staging tree. Dropping it is best-effort cleanup;
/// none of its paths are restore authority.
pub(super) struct RestoreStage {
    root: PathBuf,
}

impl RestoreStage {
    fn create() -> KataResult<Self> {
        for _ in 0..64 {
            let nonce = RESTORE_STAGE_NONCE.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir()
                .join(format!("kata-restore-stage-{}-{nonce}", std::process::id()));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(&root) {
                Ok(()) => {
                    let stage = Self { root };
                    std::fs::create_dir(stage.stores_dir()).map_err(|e| {
                        KataError::Storage(format!(
                            "restore: create staging stores directory failed: {e}"
                        ))
                    })?;
                    return Ok(stage);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(KataError::Storage(format!(
                        "restore: create private staging directory failed: {e}"
                    )));
                }
            }
        }
        Err(KataError::Storage(
            "restore: could not allocate a unique private staging directory".to_string(),
        ))
    }

    fn stores_dir(&self) -> PathBuf {
        self.root.join(STORES_SUBDIR)
    }
}

impl Drop for RestoreStage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub(super) fn preflight_and_stage_restore(
    backup_dir: &Path,
    expected_data_dir: &Path,
    restore_config_to: Option<&Path>,
    manifest: &BackupManifest,
) -> KataResult<RestoreStage> {
    validate_config_restore_request(manifest, restore_config_to)?;
    let stores_dir = backup_dir.join(STORES_SUBDIR);
    validate_stores_directory(&stores_dir)?;

    let stage = RestoreStage::create()?;
    let stage_stores = stage.stores_dir();
    // `<tmpdir>` is the operator's (`TMPDIR`, `/tmp`, both commonly links);
    // `<stage>` and `stores` under it are this process's own, made moments ago
    // at `0700` with a fresh nonce, and are bound with `O_NOFOLLOW`. The digests
    // below read through these descriptors rather than re-joining the paths.
    let stage_root = ProvenDir::open(
        &stage.root,
        "restore",
        "a restore's private staging directory may not be a link to somewhere else",
    )?;
    let stage_stores_root = stage_root.open_child(
        OsStr::new(STORES_SUBDIR),
        "restore",
        "a restore's private staging stores directory may not be a link to somewhere else",
    )?;
    let mut total_database_bytes = 0_u64;
    for name in &manifest.databases {
        reject_ambient_sidecars(&stores_dir, name)?;
        let src = stores_dir.join(name);
        let dst = stage_stores.join(name);
        let bytes = stage_regular_file(&src, &dst, MAX_DATABASE_BYTES, "database")?;
        reject_ambient_sidecars(&stores_dir, name)?;
        total_database_bytes = total_database_bytes.checked_add(bytes).ok_or_else(|| {
            KataError::Storage("restore: total database size overflowed".to_string())
        })?;
        validate_total_database_bytes(total_database_bytes)?;
        validate_sqlite(&dst)?;
        // On the STAGED bytes, not the artifact's: these are the exact bytes
        // that will be activated, so this is what proves the thing that lands at
        // the target is the thing that was captured. The read-only preflight
        // digests the artifact instead, and neither is a token for the other.
        if let Some(asset) = asset_record(manifest, name) {
            let (file, _) = stage_stores_root.open_source_file(
                OsStr::new(name.as_str()),
                MAX_DATABASE_BYTES,
                "restore",
                "staged database",
            )?;
            verify_captured_digest(file, &dst, asset)?;
        }
    }
    validate_stores_directory(&stores_dir)?;

    if manifest.config_included {
        stage_regular_file(
            &backup_dir.join(CONFIG_COPY_NAME),
            &stage.root.join(CONFIG_COPY_NAME),
            crate::MAX_CONFIG_FILE_BYTES,
            "config",
        )?;
        if let Some(asset) = asset_record(manifest, CONFIG_COPY_NAME) {
            let (file, _) = stage_root.open_source_file(
                OsStr::new(CONFIG_COPY_NAME),
                crate::MAX_CONFIG_FILE_BYTES,
                "restore",
                "staged config",
            )?;
            verify_captured_digest(file, &stage.root.join(CONFIG_COPY_NAME), asset)?;
        }
        validate_bundled_config(
            &stage.root.join(CONFIG_COPY_NAME),
            expected_data_dir,
            restore_config_to,
        )?;
    }

    // Trees are verified IN PLACE rather than staged into `RestoreStage`.
    //
    // Staging exists so a database's bytes are proven readable and intact
    // before the target is touched, and it pays for that with one full extra
    // copy. For a CAS tree that copy is the whole asset — potentially the
    // largest thing in the artifact — and it buys strictly less than it does
    // for a database: `activate_captured_tree` hashes each member as it streams
    // it to the target and refuses before the rename, so the bytes that land are
    // proven regardless. What staging WOULD buy is the ordering property, and
    // this read-only pass buys that directly.
    verify_captured_tree_sources(backup_dir, manifest)?;

    Ok(stage)
}

// There is no pre-upgrade snapshot: a durable shape change on every plane is
// REFUSAL PLUS A FRESH DATA DIRECTORY (`OPERATIONAL_SCHEMA_VERSION`'s note), which
// never rewrites a database in place and so has nothing to snapshot.

/// Integration-test seam for the restore crash boundary.
///
/// `test-support` is disabled in shipped builds, so no production caller can
/// select it. It exists because the boundary this hook brackets — "the
/// replacement is durable at `<target>.restore-tmp` and the target has not been
/// replaced" — is the one a partial-target claim has to be measured at, and
/// `crates/core/tests/` cannot reach a `pub(crate)` function.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn restore_data_dir_aborting_before_activation(
    backup_dir: &Path,
    data_dir: &Path,
    restore_config_to: Option<&Path>,
    before_activate: impl FnMut(&str, &Path) -> KataResult<()>,
) -> KataResult<BackupManifest> {
    restore_data_dir_with_hooks(backup_dir, data_dir, restore_config_to, before_activate)
}
