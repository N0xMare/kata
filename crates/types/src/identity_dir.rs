//! Separate owner-only service identity directories (`IDENTITY_FORMAT = 1`, ADR 0003 §2).
//!
//! Every kata daemon (`kata-control`, `kata-gateway`, `kata-worker`) stores its
//! long-lived identity material (Ed25519 keys, `admission.db`, `admission_mirror.db`,
//! pinned peer public keys) inside an owner-only (`0700`) identity directory
//! SEPARATE from its `<data_dir>` / `<state_dir>` so replacing the data directory
//! on a durable schema upgrade NEVER destroys keys or forces fleet re-enrollment.
//!
//! Every identity directory is stamped with `<identity_dir>/IDENTITY_FORMAT`
//! carrying [`IDENTITY_FORMAT_VERSION`]. A non-empty directory missing the stamp
//! or carrying a different version is refused by name (`identity_format_mismatch`).

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use thiserror::Error;

/// Current on-disk identity directory format version.
pub const IDENTITY_FORMAT_VERSION: u32 = 1;

/// Filename of the format stamp stored inside every identity directory.
pub const IDENTITY_FORMAT_FILE: &str = "IDENTITY_FORMAT";

/// Maximum bounded size of `IDENTITY_FORMAT` (protects against corrupt files).
const MAX_IDENTITY_FORMAT_BYTES: u64 = 64;

/// Typed errors from validating or initializing an identity directory.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum IdentityDirError {
    /// Existing identity directory lacks `IDENTITY_FORMAT` or carries an incompatible version.
    #[error(
        "identity_format_mismatch: refusing identity directory {path} (found {found_display}, \
         expected {expected}); recourse: create a fresh identity directory, re-enroll nodes, \
         and log in again",
        found_display = found.as_deref().unwrap_or("<missing>")
    )]
    FormatMismatch {
        /// Identity directory path.
        path: String,
        /// Observed raw `IDENTITY_FORMAT` content (`None` when absent on a non-empty dir).
        found: Option<String>,
        /// Required [`IDENTITY_FORMAT_VERSION`].
        expected: u32,
    },
    /// Identity directory or `IDENTITY_FORMAT` is a symlink or invalid path.
    #[error("identity_dir_invalid: {0}")]
    InvalidPath(String),
    /// Filesystem I/O error creating, reading, or stamping the identity directory.
    #[error("identity_dir_io: {0}")]
    Io(String),
}

/// Derive the default sibling identity directory for a daemon's `<data_dir>` / `<state_dir>`.
///
/// * `.../data` -> `.../identity` (canonical NixOS / `install-linux.sh` sibling layout).
/// * `.../<name>` -> `.../<name>.identity` (sibling directory, never nested inside `<data_dir>`).
#[must_use]
pub fn default_sibling_identity_dir(data_or_state_dir: &Path) -> PathBuf {
    let trimmed = if data_or_state_dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        data_or_state_dir
    };
    if let Some(name) = trimmed.file_name().and_then(|n| n.to_str()) {
        if name == "data" {
            return trimmed.with_file_name("identity");
        }
        return trimmed.with_file_name(format!("{name}.identity"));
    }
    trimmed.join("identity")
}

/// Initialize a fresh owner-only (`0700`) identity directory stamped with
/// `IDENTITY_FORMAT = 1`, OR verify an existing directory matches
/// [`IDENTITY_FORMAT_VERSION`].
///
/// Refuses:
/// * A final-component symlink for `dir` or `IDENTITY_FORMAT`.
/// * A non-empty existing directory that has no `IDENTITY_FORMAT` file.
/// * Any existing `IDENTITY_FORMAT` file whose contents do not parse to
///   [`IDENTITY_FORMAT_VERSION`].
pub fn ensure_or_verify_identity_dir(dir: &Path) -> Result<(), IdentityDirError> {
    if dir.as_os_str().is_empty() {
        return Err(IdentityDirError::InvalidPath(
            "identity directory path must be non-empty".to_owned(),
        ));
    }
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(IdentityDirError::InvalidPath(format!(
                "identity directory {} must not be a symlink",
                dir.display()
            )));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(IdentityDirError::InvalidPath(format!(
                "identity directory {} exists and is not a directory",
                dir.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir).map_err(|create_err| {
                IdentityDirError::Io(format!(
                    "create identity directory {}: {create_err}",
                    dir.display()
                ))
            })?;
            set_dir_owner_only(dir)?;
        }
        Err(err) => {
            return Err(IdentityDirError::Io(format!(
                "inspect identity directory {}: {err}",
                dir.display()
            )));
        }
    }

    let stamp_path = dir.join(IDENTITY_FORMAT_FILE);
    match std::fs::symlink_metadata(&stamp_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(IdentityDirError::InvalidPath(format!(
                    "{} must be a regular file",
                    stamp_path.display()
                )));
            }
            if meta.len() > MAX_IDENTITY_FORMAT_BYTES {
                return Err(IdentityDirError::FormatMismatch {
                    path: dir.display().to_string(),
                    found: Some(format!("<oversized {} bytes>", meta.len())),
                    expected: IDENTITY_FORMAT_VERSION,
                });
            }
            let raw = std::fs::read_to_string(&stamp_path).map_err(|err| {
                IdentityDirError::Io(format!("read {}: {err}", stamp_path.display()))
            })?;
            let trimmed = raw.trim();
            match trimmed.parse::<u32>() {
                Ok(v) if v == IDENTITY_FORMAT_VERSION => Ok(()),
                _ => Err(IdentityDirError::FormatMismatch {
                    path: dir.display().to_string(),
                    found: Some(trimmed.to_owned()),
                    expected: IDENTITY_FORMAT_VERSION,
                }),
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // Only an empty directory may be newly stamped with IDENTITY_FORMAT.
            let mut entries = std::fs::read_dir(dir).map_err(|read_err| {
                IdentityDirError::Io(format!(
                    "read identity directory {}: {read_err}",
                    dir.display()
                ))
            })?;
            if let Some(first) = entries.next() {
                let first_name = first.map_or_else(
                    |_| "<unreadable>".to_owned(),
                    |e| e.file_name().to_string_lossy().into_owned(),
                );
                return Err(IdentityDirError::FormatMismatch {
                    path: dir.display().to_string(),
                    found: Some(format!("<missing; directory contains {first_name:?}>")),
                    expected: IDENTITY_FORMAT_VERSION,
                });
            }
            write_stamp_atomic(dir, &stamp_path)?;
            set_dir_owner_only(dir)?;
            Ok(())
        }
        Err(err) => Err(IdentityDirError::Io(format!(
            "inspect {}: {err}",
            stamp_path.display()
        ))),
    }
}

fn write_stamp_atomic(dir: &Path, stamp_path: &Path) -> Result<(), IdentityDirError> {
    let tmp = dir.join(format!(
        ".{IDENTITY_FORMAT_FILE}.{}.tmp",
        std::process::id()
    ));
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|err| IdentityDirError::Io(format!("create {}: {err}", tmp.display())))?;
    set_file_owner_only(&file, &tmp)?;
    writeln!(file, "{IDENTITY_FORMAT_VERSION}")
        .map_err(|err| IdentityDirError::Io(format!("write {}: {err}", tmp.display())))?;
    file.sync_all()
        .map_err(|err| IdentityDirError::Io(format!("sync {}: {err}", tmp.display())))?;
    drop(file);
    std::fs::rename(&tmp, stamp_path).map_err(|err| {
        let _ = std::fs::remove_file(&tmp);
        IdentityDirError::Io(format!(
            "commit {} -> {}: {err}",
            tmp.display(),
            stamp_path.display()
        ))
    })?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(unix)]
fn set_dir_owner_only(dir: &Path) -> Result<(), IdentityDirError> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|err| IdentityDirError::Io(format!("chmod 0700 {}: {err}", dir.display())))
}

#[cfg(not(unix))]
fn set_dir_owner_only(_dir: &Path) -> Result<(), IdentityDirError> {
    Ok(())
}

#[cfg(unix)]
fn set_file_owner_only(file: &File, path: &Path) -> Result<(), IdentityDirError> {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|err| IdentityDirError::Io(format!("chmod 0600 {}: {err}", path.display())))
}

#[cfg(not(unix))]
fn set_file_owner_only(_file: &File, _path: &Path) -> Result<(), IdentityDirError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_sibling_identity_dir_maps_data_and_named_dirs() {
        assert_eq!(
            default_sibling_identity_dir(Path::new("/var/lib/kata-control/data")),
            PathBuf::from("/var/lib/kata-control/identity")
        );
        assert_eq!(
            default_sibling_identity_dir(Path::new("/tmp/kata-ctrl-data")),
            PathBuf::from("/tmp/kata-ctrl-data.identity")
        );
    }

    #[test]
    fn ensure_or_verify_stamps_fresh_dir_and_refuses_missing_or_mismatched_stamp() {
        let root = tempfile::tempdir().unwrap();
        let fresh = root.path().join("identity");
        ensure_or_verify_identity_dir(&fresh).expect("fresh dir initializes cleanly");
        assert_eq!(
            std::fs::read_to_string(fresh.join(IDENTITY_FORMAT_FILE))
                .unwrap()
                .trim(),
            IDENTITY_FORMAT_VERSION.to_string()
        );
        ensure_or_verify_identity_dir(&fresh).expect("idempotent re-verify succeeds");

        // Tampering IDENTITY_FORMAT to a different version must be refused by name.
        std::fs::write(fresh.join(IDENTITY_FORMAT_FILE), "99\n").unwrap();
        let err = ensure_or_verify_identity_dir(&fresh).unwrap_err();
        assert!(
            matches!(err, IdentityDirError::FormatMismatch { expected: 1, .. }),
            "expected FormatMismatch, got {err:?}"
        );
        assert!(err.to_string().contains("identity_format_mismatch"));

        // Non-empty directory lacking IDENTITY_FORMAT must be refused.
        let legacy = root.path().join("legacy-identity");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("control.ed25519.key"), "secret").unwrap();
        let legacy_err = ensure_or_verify_identity_dir(&legacy).unwrap_err();
        assert!(matches!(
            legacy_err,
            IdentityDirError::FormatMismatch { expected: 1, .. }
        ));
    }
}
