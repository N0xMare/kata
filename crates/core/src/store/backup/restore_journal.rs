//! The restore journal: the durable record of which activations a resumed restore
//! has already performed.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use kata_types::{KataError, KataResult};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use super::directories::create_real_directory;
use super::files::{digest_reader, durable_publish, fsync_dir, hex_digest};
use super::manifest::BackupManifest;
use super::proven_dir::ProvenDir;
use super::tier::{DurabilityTier, asset_record};
use super::{RESTORE_JOURNAL_NAME, RESTORE_JOURNAL_SUBDIR, restore_journal_path};

#[cfg(doc)]
use super::{
    databases::validate_database_names,
    files::read_regular_file_bounded,
    limits::{MAX_DATABASE_COUNT, MAX_DATABASE_NAME_BYTES},
    restore::restore_data_dir,
};
#[cfg(doc)]
use crate::durable_assets::DURABLE_ASSETS;

/// The durable record of how far a restore activation got.
///
/// Under-reporting is the safe asymmetry: the entry is written AFTER the target is
/// durably in place, so a crash in between makes a resume re-activate an asset
/// it cannot prove it finished — never SKIP one it never put back.
///
/// It lives under the TARGET data directory, not beside the artifact — see
/// [`restore_journal_path`] for why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreJournal {
    /// The artifact this journal tracks. A journal naming a different artifact
    /// is discarded rather than misread.
    pub artifact_id: Ulid,
    /// Asset names whose activation completed durably, in activation order.
    pub completed: Vec<String>,
}

/// The most bytes a restore journal may be.
///
/// [`MAX_DATABASE_COUNT`] database names plus one tree per row in
/// [`DURABLE_ASSETS`] plus the bundled config, each at
/// [`MAX_DATABASE_NAME_BYTES`] with JSON quoting and indentation, plus the
/// `artifact_id` and the object framing. Rounded generously UP, because the
/// number's job is to stop an unbounded read of a file this module did not
/// write, not to be tight.
const MAX_RESTORE_JOURNAL_BYTES: u64 = 64 * 1024;

/// Load this artifact's restore journal, or start a fresh one.
///
/// A journal naming a different artifact is DISCARDED, not merged: its
/// `completed` names would otherwise be read as progress against copies that
/// were never made.
///
/// # A bounded read through a proven descriptor
///
/// `std::fs::read(restore_journal_path(data_dir))` would resolve
/// `<data_dir>/`[`RESTORE_JOURNAL_SUBDIR`]`/`[`RESTORE_JOURNAL_NAME`] whole, so a
/// link at either component would read from anywhere, and it would read to EOF,
/// a memory bound this module never states. A journal only ever grants a SKIP
/// that [`journal_records_activation`] must then prove with a digest, so the
/// harm is smaller than the holes [`digest_reader`] names — but it is the same
/// shape.
///
/// The walk is [`ProvenDir`]'s: `<data_dir>` is operator-typed and resolved, the
/// journal subdirectory and the journal itself are `openat`ed with `O_NOFOLLOW`,
/// and an absent or non-plain entry at either is "no journal" rather than a
/// refusal — the same reading the `NotFound` arm always had.
pub(super) fn load_or_reset_restore_journal(
    data_dir: &Path,
    artifact_id: Ulid,
) -> KataResult<RestoreJournal> {
    let fresh = RestoreJournal {
        artifact_id,
        completed: Vec::new(),
    };
    let path = restore_journal_path(data_dir);
    let data_root = ProvenDir::open_operator_root(
        data_dir,
        "restore",
        "a restore's target data directory must be a directory",
    )?;
    let Some(journal_dir) = data_root.open_child_if_present(
        OsStr::new(RESTORE_JOURNAL_SUBDIR),
        "restore",
        "a restore may not read its own progress journal through a link out of the target data \
         directory",
    )?
    else {
        return Ok(fresh);
    };
    let Some(file) = journal_dir.open_regular(OsStr::new(RESTORE_JOURNAL_NAME), "restore")? else {
        return Ok(fresh);
    };
    // A file over the bound at this name is not a journal this module wrote, and
    // the honest reading is the one the unparseable case already had: NO
    // journal, so every asset is re-copied. Propagating the bound as an error
    // would turn a corrupt progress file into an unrestorable target, which is
    // the trade `read_manifest`'s widened version check already refused once.
    let Ok(bytes) = read_bounded_handle(file, &path, MAX_RESTORE_JOURNAL_BYTES, "restore journal")
    else {
        return Ok(fresh);
    };
    let existing: Option<RestoreJournal> = if bytes.is_empty() {
        None
    } else {
        serde_json::from_slice(&bytes).ok()
    };
    Ok(match existing {
        Some(journal) if journal.artifact_id == artifact_id => journal,
        _ => fresh,
    })
}

/// Read a proven handle to EOF, refusing at `maximum + 1` bytes rather than
/// growing to whatever is on the other end.
///
/// The handle form of [`read_regular_file_bounded`]'s bound. It exists because
/// [`ProvenDir::open_regular`] hands back a descriptor and no length, and a
/// caller that then reads it to EOF has a proven path and an unproven size.
///
/// # Errors
///
/// [`KataError::Storage`] on a read failure or a file over `maximum`.
pub(super) fn read_bounded_handle(
    file: File,
    display: &Path,
    maximum: u64,
    label: &str,
) -> KataResult<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut bounded = file.take(maximum + 1);
    bounded.read_to_end(&mut bytes).map_err(|e| {
        KataError::Storage(format!(
            "restore: read {label} {} failed: {e}",
            display.display()
        ))
    })?;
    if bytes.len() as u64 > maximum {
        return Err(KataError::Storage(format!(
            "restore: {label} {} exceeds bounded maximum {maximum} bytes",
            display.display()
        )));
    }
    Ok(bytes)
}

/// Whether `name` may be SKIPPED because a previous run of this restore already
/// put it in place.
///
/// Two independent conditions, both required: the journal must record the
/// name AND the target must already digest to the captured value. The journal
/// alone is not enough — it is written after the activation, so it can only ever
/// UNDER-report, and an over-reporting journal (a hand-edited one) would
/// otherwise skip an asset that was never put back.
///
/// # The FILE resume probe carries the TREE resume probe's proof
///
/// `target.exists()` — which RESOLVES — followed by a path digest would be
/// satisfied by `<data_dir>/<database>` being a symlink to a file OUTSIDE the
/// target whose bytes are the captured ones: [`restore_data_dir`] would return
/// `Ok` with a LINK where the database should be — a restore reporting success
/// having placed nothing.
///
/// So it is [`ProvenDir::open_regular`], as the tree probe is: [`validate_database_names`]
/// has already refused every name that is not one plain component, so `name` is
/// an `openat` argument with nothing to resolve, and absent / symlink /
/// reader-less FIFO are all "the target does not already hold this" — `Ok(false)`
/// — which is the honest answer for a resume rather than a refusal.
pub(super) fn journal_records_activation(
    journal: Option<&RestoreJournal>,
    name: &str,
    data_root: &ProvenDir,
    manifest: &BackupManifest,
) -> KataResult<bool> {
    let Some(journal) = journal else {
        return Ok(false);
    };
    if !journal.completed.iter().any(|done| done == name) {
        return Ok(false);
    }
    let Some(asset) = asset_record(manifest, name) else {
        return Ok(false);
    };
    let Some(expected) = &asset.digest else {
        return Ok(false);
    };
    let target_name = OsStr::new(name);
    let Some(present) = data_root.open_regular(target_name, "restore")? else {
        return Ok(false);
    };
    let display = data_root.child_path(target_name);
    Ok(&hex_digest(&digest_reader(present, &display)?) == expected)
}

/// Record one completed activation in the journal, durably.
///
/// A `BestEffort` asset earns no entry: the journal exists so a resume can skip
/// work it can PROVE was done, and the proof is the digest that tier did not
/// buy. Re-copying it on resume is the correct fallback and costs one copy.
pub(super) fn record_activation(
    data_dir: &Path,
    journal: Option<&mut RestoreJournal>,
    name: &str,
    tier: DurabilityTier,
) -> KataResult<()> {
    let Some(journal) = journal else {
        return Ok(());
    };
    if tier != DurabilityTier::Durable {
        return Ok(());
    }
    if !journal.completed.iter().any(|done| done == name) {
        journal.completed.push(name.to_string());
    }
    let bytes = serde_json::to_vec_pretty(journal)
        .map_err(|e| KataError::Serialization(format!("restore: encode restore journal: {e}")))?;
    // Created lazily, on the FIRST durable activation, so a restore that
    // journals nothing (a v1 artifact, or an all-best-effort one) leaves no
    // directory behind that it never used.
    let dir = data_dir.join(RESTORE_JOURNAL_SUBDIR);
    create_real_directory(
        &dir,
        "restore",
        "a restore may not write its own progress journal through a symlink out of the target \
         data directory",
    )?;
    durable_publish(&dir, RESTORE_JOURNAL_NAME, &bytes, "restore journal")
}

/// Remove a completed restore's journal, and `fsync` the directory so the
/// removal is durable.
///
/// The [`RESTORE_JOURNAL_SUBDIR`] directory itself is left in place: every
/// durable boot creates it anyway, and removing a root the adoption inventory
/// names would be this module reaching outside what it owns.
pub(super) fn clear_restore_journal(data_dir: &Path) -> KataResult<()> {
    let path = restore_journal_path(data_dir);
    match std::fs::remove_file(&path) {
        Ok(()) => fsync_dir(&data_dir.join(RESTORE_JOURNAL_SUBDIR)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(KataError::Storage(format!(
            "restore: remove restore journal {} failed: {e}",
            path.display()
        ))),
    }
}
