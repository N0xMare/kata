//! Bounded, revalidated reads of source files, staging and activation of copies,
//! and the durable-write primitives.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

use kata_types::{KataError, KataResult};

use super::RESTORE_TMP_SUFFIX;
use super::directories::create_owned_file;
use super::manifest::BackupManifest;
use super::tier::DurabilityTier;

#[cfg(doc)]
use super::{
    CONFIG_COPY_NAME,
    proven_dir::ProvenDir,
    restore::{preflight_restore_artifact, restore_data_dir},
    restore_journal::journal_records_activation,
};

pub(super) fn read_regular_file_bounded(
    path: &Path,
    maximum: u64,
    label: &str,
) -> KataResult<Vec<u8>> {
    let metadata = regular_source_metadata(path, maximum, label)?;
    let capacity = usize::try_from(metadata.len()).map_err(|_| {
        KataError::Storage(format!(
            "restore: {label} {} is too large for this host",
            path.display()
        ))
    })?;
    let file = File::open(path).map_err(|e| {
        KataError::Storage(format!(
            "restore: open {label} {} failed: {e}",
            path.display()
        ))
    })?;
    validate_opened_source(path, &metadata, &file, maximum, label)?;
    let mut bytes = Vec::with_capacity(capacity);
    let mut bounded = file.take(maximum + 1);
    bounded.read_to_end(&mut bytes).map_err(|e| {
        KataError::Storage(format!(
            "restore: read {label} {} failed: {e}",
            path.display()
        ))
    })?;
    if bytes.len() as u64 != metadata.len() {
        return Err(KataError::Storage(format!(
            "restore: {label} {} changed while being read",
            path.display()
        )));
    }
    revalidate_source_after_read(path, &metadata, bounded.get_ref(), label)?;
    Ok(bytes)
}

pub(super) fn stage_regular_file(
    src: &Path,
    dst: &Path,
    maximum: u64,
    label: &str,
) -> KataResult<u64> {
    let metadata = regular_source_metadata(src, maximum, label)?;
    let input = File::open(src).map_err(|e| {
        KataError::Storage(format!(
            "restore: open {label} {} failed: {e}",
            src.display()
        ))
    })?;
    validate_opened_source(src, &metadata, &input, maximum, label)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| {
            KataError::Storage(format!(
                "restore: create staged {label} {} failed: {e}",
                dst.display()
            ))
        })?;
    let mut bounded = input.take(maximum + 1);
    let copied = io::copy(&mut bounded, &mut output).map_err(|e| {
        KataError::Storage(format!(
            "restore: stage {label} {} failed: {e}",
            src.display()
        ))
    })?;
    output.flush().map_err(|e| {
        KataError::Storage(format!(
            "restore: flush staged {label} {} failed: {e}",
            dst.display()
        ))
    })?;
    if copied != metadata.len() {
        return Err(KataError::Storage(format!(
            "restore: {label} {} changed while being staged",
            src.display()
        )));
    }
    revalidate_source_after_read(src, &metadata, bounded.get_ref(), label)?;
    Ok(copied)
}

pub(super) fn regular_source_metadata(
    path: &Path,
    maximum: u64,
    label: &str,
) -> KataResult<std::fs::Metadata> {
    let metadata = std::fs::symlink_metadata(path).map_err(|e| {
        KataError::Storage(format!(
            "restore: inspect {label} source {} failed: {e}",
            path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(KataError::Storage(format!(
            "restore: {label} source {} is not a real regular file",
            path.display()
        )));
    }
    if metadata.len() > maximum {
        return Err(KataError::Storage(format!(
            "restore: {label} source {} size {} exceeds bounded maximum {maximum}",
            path.display(),
            metadata.len()
        )));
    }
    Ok(metadata)
}

pub(super) fn validate_opened_source(
    path: &Path,
    path_metadata: &std::fs::Metadata,
    file: &File,
    maximum: u64,
    label: &str,
) -> KataResult<()> {
    let opened = file.metadata().map_err(|e| {
        KataError::Storage(format!(
            "restore: inspect opened {label} source {} failed: {e}",
            path.display()
        ))
    })?;
    if !opened.is_file() || opened.len() > maximum || !same_file_snapshot(path_metadata, &opened) {
        return Err(KataError::Storage(format!(
            "restore: {label} source {} changed before it could be staged",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn same_file_snapshot(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.len() == right.len()
        && left.mode() == right.mode()
        && left.nlink() == right.nlink()
        && left.uid() == right.uid()
        && left.gid() == right.gid()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

#[cfg(not(unix))]
pub(super) fn same_file_snapshot(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    left.len() == right.len() && left.modified().ok() == right.modified().ok()
}

pub(super) fn revalidate_source_after_read(
    path: &Path,
    original: &std::fs::Metadata,
    opened_file: &File,
    label: &str,
) -> KataResult<()> {
    let opened_after = opened_file.metadata().map_err(|e| {
        KataError::Storage(format!(
            "restore: restat opened {label} source {} failed: {e}",
            path.display()
        ))
    })?;
    let path_after = std::fs::symlink_metadata(path).map_err(|e| {
        KataError::Storage(format!(
            "restore: restat {label} source {} after reading failed: {e}",
            path.display()
        ))
    })?;
    if path_after.file_type().is_symlink()
        || !path_after.is_file()
        || !same_file_snapshot(original, &opened_after)
        || !same_file_snapshot(original, &path_after)
    {
        return Err(KataError::Storage(format!(
            "restore: {label} source {} changed while being read",
            path.display()
        )));
    }
    Ok(())
}

pub(super) fn validated_config_snapshot<'a>(
    config: &'a crate::ConfigManager,
    data_dir: &Path,
) -> KataResult<&'a str> {
    if !config.path().is_absolute() {
        return Err(KataError::Config(format!(
            "backup requires an absolute validated config path, got {}",
            config.path().display()
        )));
    }
    let content = config.initial_content().ok_or_else(|| {
        KataError::Config(
            "backup requires the exact validated initial config bytes; ConfigManager::from_config has no byte snapshot"
                .to_string(),
        )
    })?;
    let source_data_dir = data_dir.canonicalize().map_err(|error| {
        KataError::Storage(format!(
            "backup: resolve data directory {} failed: {error}",
            data_dir.display()
        ))
    })?;
    let initial_config =
        crate::ConfigManager::load_initial_snapshot(config.path(), content.to_owned())?;
    let configured_path = initial_config.snapshot().node.data_dir.clone();
    let configured_data_dir = configured_path.canonicalize().map_err(|error| {
        KataError::Config(format!(
            "backup cannot resolve configured node.data_dir {}: {error}",
            configured_path.display()
        ))
    })?;
    if source_data_dir != configured_data_dir {
        return Err(KataError::Config(format!(
            "backup data directory {} does not match configured node.data_dir {}",
            source_data_dir.display(),
            configured_data_dir.display()
        )));
    }
    Ok(content)
}

pub(super) fn validate_config_restore_request(
    manifest: &BackupManifest,
    restore_config_to: Option<&Path>,
) -> KataResult<()> {
    if restore_config_to.is_some() && !manifest.config_included {
        return Err(KataError::Config(
            "config restoration was requested, but the artifact contains no bundled config"
                .to_string(),
        ));
    }
    Ok(())
}

pub(super) fn validate_bundled_config(
    path: &Path,
    expected_data_dir: &Path,
    restore_config_to: Option<&Path>,
) -> KataResult<()> {
    let bytes = read_regular_file_bounded(path, crate::MAX_CONFIG_FILE_BYTES, "bundled config")?;
    let text = String::from_utf8(bytes).map_err(|e| {
        KataError::Storage(format!(
            "restore: bundled config {} is not UTF-8: {e}",
            path.display()
        ))
    })?;
    if let Some(target) = restore_config_to {
        if !target.is_absolute() {
            return Err(KataError::Storage(format!(
                "restore: config target must be absolute for semantic preflight: {}",
                target.display()
            )));
        }
        if !expected_data_dir.is_absolute() {
            return Err(KataError::Storage(format!(
                "restore: data directory must be absolute when restoring config: {}",
                expected_data_dir.display()
            )));
        }
        let config = crate::ConfigManager::load_initial_snapshot(target, text)?;
        let configured_data_dir =
            resolve_existing_data_dir_identity(&config.snapshot().node.data_dir);
        let expected_data_dir = resolve_existing_data_dir_identity(expected_data_dir);
        if configured_data_dir != expected_data_dir {
            return Err(KataError::Config(format!(
                "bundled config node.data_dir {} does not match restore data directory {}",
                configured_data_dir.display(),
                expected_data_dir.display()
            )));
        }
    } else {
        toml::from_str::<toml::Value>(&text).map_err(|e| {
            KataError::Storage(format!(
                "restore: bundled config {} is not valid TOML: {e}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

fn resolve_existing_data_dir_identity(path: &Path) -> PathBuf {
    let normalized = lexical_normalize(path);
    normalized.canonicalize().unwrap_or(normalized)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Put ONE staged copy at its target, at `tier`.
///
/// # `Durable` — the target is never partially written
///
/// tmp → fsync → rename → directory fsync. A power loss at ANY point leaves the target either
/// wholly the old file or wholly the new one; the partial bytes exist only in
/// `<target>.restore-tmp`, which nothing reads and which the next run replaces.
///
/// # `BestEffort` — a plain overwrite, deliberately
///
/// A plain remove-then-stream. It CAN leave a partial target, and for a
/// `Rebuildable` asset that is the correct trade: the repair is to rebuild it, and
/// it is what stops a restore paying an fsync and a second full write for bytes a
/// rebuild replaces.
pub(super) fn activate_staged_file(
    src: &Path,
    dst: &Path,
    label: &str,
    tier: DurabilityTier,
    name: &str,
    before_activate: &mut impl FnMut(&str, &Path) -> KataResult<()>,
) -> KataResult<()> {
    if tier != DurabilityTier::Durable {
        return copy_staged_file(src, dst, label);
    }
    let parent = dst.parent().ok_or_else(|| {
        KataError::Storage(format!(
            "restore: {label} target {} has no parent directory",
            dst.display()
        ))
    })?;
    let tmp = suffixed_path(dst, RESTORE_TMP_SUFFIX);
    // TRUNCATING and not `create_new`: `<target>.restore-tmp` is residue of an
    // interrupted earlier restore to this same target, and refusing to proceed
    // because a crash left one is a restore that cannot resume from the exact
    // state the journal exists to resume from. `create_owned_file` keeps that
    // property — it constrains the staging path's TYPE, never its existence —
    // while refusing the link, hard link or pipe a bare `File::create` wrote
    // straight through. See its enumeration.
    let mut output = create_owned_file(
        &tmp,
        "restore",
        &format!(
            "a restore may not stage {label} {} through a link, a hard link or a pipe: the bytes \
             would land outside the target data directory while the rename moved the obstruction \
             in",
            dst.display()
        ),
    )?;
    let staged = (|| -> io::Result<()> {
        let mut input = File::open(src)?;
        io::copy(&mut input, &mut output)?;
        output.sync_all()
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_file(&tmp);
        return Err(KataError::Storage(format!(
            "restore: stage {label} target {} failed: {e}",
            dst.display()
        )));
    }
    before_activate(name, &tmp).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    // No `remove_file(dst)` first: `rename(2)` replaces atomically, and removing
    // the target would open exactly the window this function exists to close.
    std::fs::rename(&tmp, dst).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        KataError::Storage(format!(
            "restore: activate {label} target {} failed: {e}",
            dst.display()
        ))
    })?;
    fsync_dir(parent)
}

pub(super) fn copy_staged_file(src: &Path, dst: &Path, label: &str) -> KataResult<()> {
    match std::fs::remove_file(dst) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(KataError::Storage(format!(
                "restore: remove existing {label} target {} failed: {e}",
                dst.display()
            )));
        }
    }
    let mut input = File::open(src).map_err(|e| {
        KataError::Storage(format!(
            "restore: open staged {label} {} failed: {e}",
            src.display()
        ))
    })?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| {
            KataError::Storage(format!(
                "restore: create {label} target {} failed: {e}",
                dst.display()
            ))
        })?;
    io::copy(&mut input, &mut output).map_err(|e| {
        KataError::Storage(format!(
            "restore: copy staged {label} {} -> {} failed: {e}",
            src.display(),
            dst.display()
        ))
    })?;
    output.flush().map_err(|e| {
        KataError::Storage(format!(
            "restore: flush {label} target {} failed: {e}",
            dst.display()
        ))
    })?;
    Ok(())
}

// -- durability primitives ---------------------------------------------------
//
// The ORDERING is the load-bearing part: **write to tmp, fsync the FILE, rename,
// then fsync the DIRECTORY.** A rename is only atomic once the directory entry
// holding it is durable, so a version that stops after the file fsync is the
// classic almost-right one: the bytes survive and the name that reaches them may
// not.

/// Publish `bytes` at `dir/name` durably: stream into a `name + RESTORE_TMP`
/// beside it, `fsync` the file, `rename` it into place (atomic — a reader sees
/// the old bytes or the new bytes, never a splice of both), then `fsync` the
/// DIRECTORY so the rename itself survives a power loss.
pub(super) fn durable_publish(dir: &Path, name: &str, bytes: &[u8], label: &str) -> KataResult<()> {
    let path = dir.join(name);
    let tmp = suffixed_path(&path, RESTORE_TMP_SUFFIX);
    // `create_owned_file` and not `File::create`: this publishes the MANIFEST,
    // the bundled config and the restore journal, so a link at the staging name
    // would put an artifact's own claim outside the artifact. See its enumeration
    // for the full position list.
    let mut file = create_owned_file(
        &tmp,
        "backup",
        "an artifact may not publish its own metadata through a link, a hard link or a pipe",
    )?;
    let staged = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if let Err(e) = staged {
        let _ = std::fs::remove_file(&tmp);
        return Err(KataError::Storage(format!(
            "backup: stage {label} {} failed: {e}",
            path.display()
        )));
    }
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        KataError::Storage(format!(
            "backup: publish {label} {} failed: {e}",
            path.display()
        ))
    })?;
    fsync_dir(dir)
}

// There is no `fsync_file(&Path)`: `capture_database` holds the proven
// descriptor for the `.capture-tmp` it digested and calls `sync_all` on THAT,
// so the bytes measured, the bytes hashed and the bytes made durable are one
// inode reached once, instead of three separate resolutions of the same path.

/// `fsync` a directory so a rename inside it is durable.
pub(super) fn fsync_dir(dir: &Path) -> KataResult<()> {
    File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(|e| {
            KataError::Storage(format!(
                "backup: fsync directory {} failed: {e}",
                dir.display()
            ))
        })
}

/// `<path><suffix>`.
pub(super) fn suffixed_path(path: &Path, suffix: &str) -> PathBuf {
    let mut raw = path.to_path_buf().into_os_string();
    raw.push(suffix);
    PathBuf::from(raw)
}

/// blake3 a handle the caller has already PROVEN and opened. `path` is rendered
/// in errors and never resolved.
///
/// # There is no path form of this, deliberately
///
/// A path form — a bare `File::open` with no `lstat`, no size bound and no
/// `O_NONBLOCK` — would reopen two holes:
///
/// * [`preflight_restore_artifact`] digesting `<artifact>/`[`CONFIG_COPY_NAME`]
///   with NOTHING in front: a symlink there makes the artifact's own integrity
///   gate hash bytes from OUTSIDE the artifact and be SATISFIED by them, and a
///   reader-less FIFO there HANGS `kata restore` forever, in the first gate,
///   before any lease and with no output.
/// * [`journal_records_activation`] resuming a DATABASE after a
///   `target.exists()` — which RESOLVES. With a matching journal,
///   [`restore_data_dir`] would return `Ok` while `<data_dir>/<database>` stayed
///   a symlink to a file outside the target: a restore reporting success having
///   placed nothing.
///
/// Both are reached through a [`ProvenDir`] descriptor
/// ([`ProvenDir::open_source_file`] / [`ProvenDir::open_regular`]). A hardened
/// path form would be one a new call site could reintroduce the window
/// through.
///
/// # Errors
///
/// [`KataError::Storage`] on a read failure.
pub(super) fn digest_reader(mut source: impl Read, path: &Path) -> KataResult<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    io::copy(&mut source, &mut hasher).map_err(|e| {
        KataError::Storage(format!(
            "backup: read {} for digest failed: {e}",
            path.display()
        ))
    })?;
    Ok(*hasher.finalize().as_bytes())
}

pub(super) fn hex_digest(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
