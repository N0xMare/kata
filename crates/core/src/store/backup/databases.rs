//! Database inventory: the artifact's `stores/` bounds, the data directory's
//! databases, and the rebuildable planes a restore clears.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::io;
use std::path::{Component, Path};

use kata_types::{KataError, KataResult};

use crate::durable_assets::{
    AssetAuthority, AssetLocation, DURABLE_ASSETS, classify_data_dir_entry,
};

use super::directories::require_real_directory;
use super::limits::{
    MAX_DATABASE_COUNT, MAX_DATABASE_NAME_BYTES, MAX_STORES_ENTRIES, MAX_TOTAL_DATABASE_BYTES,
};

#[cfg(doc)]
use super::{
    capture::{backup_copy_order, backup_data_dir, backup_data_dir_with_hooks, capture_database},
    manifest::{BackupManifest, manifest_completeness},
    restore::restore_data_dir_with_hooks,
    tier::{DurabilityTier, durability_tier},
    tree_capture::discover_captured_trees,
};

pub(super) fn validate_total_database_bytes(total_database_bytes: u64) -> KataResult<()> {
    if total_database_bytes > MAX_TOTAL_DATABASE_BYTES {
        return Err(KataError::Storage(format!(
            "restore: total database size {total_database_bytes} exceeds bounded maximum {MAX_TOTAL_DATABASE_BYTES}"
        )));
    }
    Ok(())
}

pub(super) fn validate_database_names(databases: &[String]) -> KataResult<()> {
    if databases.len() > MAX_DATABASE_COUNT {
        return Err(KataError::Storage(format!(
            "restore: manifest database count {} exceeds bounded maximum {MAX_DATABASE_COUNT}",
            databases.len()
        )));
    }
    let mut names = HashSet::with_capacity(databases.len());
    for name in databases {
        let path = Path::new(name);
        let mut components = path.components();
        let only_component = components.next();
        let is_single_normal = matches!(only_component, Some(Component::Normal(value)) if value == OsStr::new(name))
            && components.next().is_none();
        let is_database = path
            .extension()
            .and_then(OsStr::to_str)
            .is_some_and(|extension| extension.eq_ignore_ascii_case("db"));
        if name.is_empty()
            || name.len() > MAX_DATABASE_NAME_BYTES
            || !is_single_normal
            || !is_database
            || name.contains(['/', '\\', ':'])
        {
            return Err(KataError::Storage(format!(
                "restore: unsafe database name {name:?} in manifest"
            )));
        }
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(KataError::Storage(format!(
                "restore: duplicate database name {name:?} in manifest"
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_stores_directory(stores_dir: &Path) -> KataResult<()> {
    require_real_directory(
        stores_dir,
        "restore",
        "every database this restore reads lives under it, and a restore may not read them \
         through a link out of the artifact",
    )?;
    let entries = std::fs::read_dir(stores_dir).map_err(|e| {
        KataError::Storage(format!(
            "restore: enumerate stores directory {} failed: {e}",
            stores_dir.display()
        ))
    })?;
    for (index, entry) in entries.enumerate() {
        if index >= MAX_STORES_ENTRIES {
            return Err(KataError::Storage(format!(
                "restore: stores directory entry count exceeds bounded maximum {MAX_STORES_ENTRIES}"
            )));
        }
        let entry = entry.map_err(|e| {
            KataError::Storage(format!(
                "restore: enumerate stores directory entry failed: {e}"
            ))
        })?;
        if let Some(name) = entry.file_name().to_str()
            && (name.ends_with("-journal") || name.ends_with("-wal") || name.ends_with("-shm"))
        {
            return Err(KataError::Storage(format!(
                "restore: ambient SQLite sidecar {} is forbidden in the backup artifact",
                entry.path().display()
            )));
        }
    }
    Ok(())
}

pub(super) fn reject_ambient_sidecars(stores_dir: &Path, name: &str) -> KataResult<()> {
    for suffix in ["-journal", "-wal", "-shm"] {
        let sidecar = stores_dir.join(format!("{name}{suffix}"));
        match std::fs::symlink_metadata(&sidecar) {
            Ok(_) => {
                return Err(KataError::Storage(format!(
                    "restore: ambient SQLite sidecar {} is forbidden in the backup artifact",
                    sidecar.display()
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(KataError::Storage(format!(
                    "restore: inspect SQLite sidecar {} failed: {e}",
                    sidecar.display()
                )));
            }
        }
    }
    Ok(())
}

/// The `<data_dir>` `*.db` names the durable-asset map classes
/// [`AssetAuthority::Rebuildable`].
///
/// This is the set [`discover_databases`] refuses to put in an artifact and the
/// set [`restore_data_dir_with_hooks`] clears from its target. Both halves are
/// enumerated from [`DURABLE_ASSETS`] rather than named here, so a future
/// rebuildable database inherits both without a second edit, and neither half
/// can drift from the other.
///
/// Today it is exactly `stage_cache.db`. The map's other `Rebuildable` rows are
/// trees (`recovery-generations`) or non-`.db` files
/// (`installed-main.shutdown.json`), none of which this pass reaches.
pub(super) fn rebuildable_data_dir_databases() -> impl Iterator<Item = &'static str> {
    DURABLE_ASSETS
        .iter()
        .filter_map(|asset| match asset.location {
            AssetLocation::DataDirFile(name)
                if matches!(asset.authority, AssetAuthority::Rebuildable { .. })
                    && Path::new(name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("db")) =>
            {
                Some(name)
            }
            _ => None,
        })
}

/// Whether a discovered top-level `*.db` name goes into the artifact AT ALL.
///
/// # The invariant, the failure mode, the enforcement point, the proof
///
/// * **INVARIANT** — an artifact never carries a database the durable-asset map
///   classes [`AssetAuthority::Rebuildable`].
/// * **FAILURE MODE** — [`durability_tier`] gives `Rebuildable` the
///   [`DurabilityTier::BestEffort`] treatment: no `PRAGMA quick_check`, no
///   digest at capture, and therefore no digest to check at restore. That models
///   LOSS, and rebuildability answers loss. It does not model ALTERATION, and
///   nothing rebuilds a database that is PRESENT and wrong — a restored node
///   reads it as valid. `stage_cache.db`, the one such row, is read on the live
///   reuse path: `capsule_reuse_v1` is a HINT into the operational plane, so an
///   altered row is a miss or a failed re-verification — never a wrong answer —
///   but an unverified copy still has no business being installed.
/// * **WHY NOT THE DURABLE TIER INSTEAD**, which also closes that hole: because
///   then a bit-rotted CACHE would refuse the restore of the LEDGER, and a hint's
///   integrity must never block the restore of a plane that matters.
///   Carried-and-cheap and carried-and-expensive are both wrong for
///   this class, which leaves the disposition the class already licenses:
///   *"Losing it costs work, never correctness"*. So it is not carried, and the
///   row's `from` field is the repair procedure.
/// * **ENFORCEMENT POINT** — [`discover_databases`], the ONE site that produces
///   the set. Every consumer ([`backup_copy_order`], [`validate_database_names`],
///   [`capture_database`], [`BackupManifest::databases`], the `stores/` layout)
///   reads that set, so the defect is unreachable rather than forbidden by a
///   rule each of them could forget.
/// * **PROOF** — `no_rebuildable_or_transient_asset_is_reachable_by_database_discovery`
///   in `crates/core/tests/backup_durability_tests.rs` runs a real
///   [`backup_data_dir`] over a data directory holding a real `stage_cache.db`
///   and reads the artifact back.
///
/// # This is not the SKIP the `Excluded` arm argues against
///
/// [`backup_data_dir_with_hooks`] refuses rather than skips a `Transient`
/// database, on the ground that *"a skip would drop the name out of `databases`
/// with nothing anywhere saying an asset was dropped"*. That argument is about a
/// name the capture WAS licensed to take vanishing between discovery and the
/// manifest. This is the opposite case: the map is the standing record both that
/// the asset is not carried and of what rebuilds it, and
/// [`crate::durable_assets::assess_backup_class`] — the function that decides
/// whether an artifact is complete — is derived from that same map and reports
/// no omission, because a rebuildable asset is not one.
///
/// # What it REFUSES against what the absence CLAIMS
///
/// It refuses exactly the names [`classify_data_dir_entry`] resolves to a
/// `Rebuildable` row (sidecar- and prefix-folding included). The artifact claims
/// nothing about them at all — no manifest entry, no `stores/` file, no
/// consistency entry — which is the honest claim and the only one a restore can
/// act on. The gap, stated because it is real: an artifact carries no positive
/// record of the DECISION, so an operator reading only the manifest cannot tell
/// "not captured because rebuildable" from "this node never had one". Nothing
/// today needs to: the map answers it for every name, and
/// [`manifest_completeness`] is derived from the map rather than from the
/// manifest alone.
pub(super) fn artifact_carries_database(name: &str) -> bool {
    !matches!(
        classify_data_dir_entry(name).map(|asset| asset.authority),
        Some(AssetAuthority::Rebuildable { .. })
    )
}

/// Remove from a restore TARGET every database an artifact deliberately does not
/// carry because the map calls it [`AssetAuthority::Rebuildable`].
///
/// See the call site in [`restore_data_dir_with_hooks`] for the ordering
/// argument and for why leaving one behind is worse than not carrying it. The
/// name set is [`rebuildable_data_dir_databases`], so this and the capture-side
/// refusal read the same map fact and cannot diverge — measured by
/// `the_capture_and_the_restore_refuse_the_same_rebuildable_set`.
///
/// Idempotent: a missing file is a success, so a restore into a fresh directory
/// and a re-run over an interrupted one both do the right thing.
///
/// `remove_file` is deliberate on both edges. On a SYMLINK it unlinks the link
/// and never the target, which is the direction this module wants everywhere —
/// a restore may not reach outside the data directory to delete something. On a
/// DIRECTORY it fails, and the restore fails with it: a `<data_dir>` entry
/// wearing a database's name as a directory is a state nothing here should
/// resolve by guessing.
pub(super) fn clear_rebuildable_databases(data_dir: &Path) -> KataResult<()> {
    for name in rebuildable_data_dir_databases() {
        for stale in [
            format!("{name}-journal"),
            format!("{name}-wal"),
            format!("{name}-shm"),
            name.to_string(),
        ] {
            let path = data_dir.join(&stale);
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(KataError::Storage(format!(
                        "restore: clear rebuildable database {} failed: {e}",
                        path.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Enumerate the top-level `*.db` files in `data_dir` the artifact carries,
/// ignoring `-journal` / `-wal` / `-shm` sidecars and every name
/// [`artifact_carries_database`] refuses.
///
/// # A DIRECTORY is unreachable here by TYPE, not by policy
///
/// Stated in the code rather than left to be rediscovered, because the module-level "The
/// CAS tree is captured with its metadata" section above describes the CONSEQUENCE and this
/// function is the CAUSE, and a reader who arrives here first sees only an extension
/// filter.
///
/// The `!file_type.is_file()` skip below runs BEFORE the `.db` extension test,
/// so no directory entry can ever reach it. `<data_dir>/cas` is unreachable
/// here, and would stay unreachable if it were renamed `cas.db/`. The same is
/// true of every other directory.
///
/// **That is not a gap.** Widening the extension filter would not capture the
/// CAS tree, and neither would any rule expressible in this loop: capturing a
/// directory needs a capture MECHANISM, which is a SEPARATE pass —
/// [`discover_captured_trees`] — driven by
/// [`crate::durable_assets::CaptureRule::Tree`] rows. This function's contract
/// is deliberately narrow: everything downstream of it
/// ([`backup_copy_order`], [`validate_database_names`], [`capture_database`],
/// the `stores/` layout) is written against a `*.db` FILE, and a `discover`
/// that sometimes returned a directory would make every one of them a place to
/// get it wrong.
///
/// `recovery-generations/` remains uncaptured, correctly:
/// [`crate::durable_assets::DURABLE_ASSETS`] rows it with `CaptureRule::Excluded`,
/// so the tree pass does not select it either, and a directory the map does not
/// row at all is selected by neither pass.
pub(super) fn discover_databases(data_dir: &Path) -> KataResult<Vec<String>> {
    let read_dir = std::fs::read_dir(data_dir).map_err(|e| {
        KataError::Storage(format!(
            "backup: read_dir({}) failed: {e}",
            data_dir.display()
        ))
    })?;
    let mut out = Vec::new();
    for entry in read_dir {
        let entry =
            entry.map_err(|e| KataError::Storage(format!("backup: read dir entry failed: {e}")))?;
        let file_type = entry
            .file_type()
            .map_err(|e| KataError::Storage(format!("backup: stat dir entry failed: {e}")))?;
        if !file_type.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let is_db = Path::new(name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("db"));
        // The map is ASKED, at the one site that produces this set. See
        // `artifact_carries_database` for why a rebuildable database is neither
        // carried cheaply nor carried expensively.
        if is_db && artifact_carries_database(name) {
            out.push(name.to_string());
        }
    }
    Ok(out)
}
