//! ADR 0005 Layer 6 — Rootless in-kernel `overlayfs` CoW `/work` lowerdir cache.
//!
//! Materializes each content-addressed base `TreeManifest` ONCE into an
//! immutable, read-only directory under `<worker_state>/work-lowers/<artifact_hex>`,
//! then mounts per-attempt `/work` as a Linux rootless `overlayfs` (`userxattr`)
//! with:
//! - `lowerdir = <worker_state>/work-lowers/<artifact_hex>` (shared, never mutated)
//! - `upperdir = <attempt_root>/work` (per-attempt writes, whiteouts, opaque dirs)
//! - `workdir  = <attempt_root>/work-ovl-work` (per-attempt kernel scratch)
//!
//! Because `lowerdir` is content-addressed and populated via atomic directory
//! rename from a staging directory, concurrent attempts sharing the same base
//! tree reuse it in O(1) with zero file copying.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use kata_types::execution_contract::ArtifactId;
use kata_types::tree_artifact::TreeManifest;
use kata_types::{KataError, KataResult};

use crate::materialize::{BlobSource, Dir, materialize_manifest_into_dir};

/// Subdirectory under `<worker_state>` holding immutable, content-addressed
/// read-only `overlayfs` lowerdirs keyed by `ArtifactId` hex.
pub const OVERLAY_LOWER_CACHE_DIR: &str = "work-lowers";

/// Per-attempt `overlayfs` kernel `workdir` sibling of `<attempt_root>/work`.
pub(crate) const ATTEMPT_WORK_OVERLAY_WORKDIR: &str = "work-ovl-work";

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

/// Host directories backing an in-kernel rootless `overlayfs` `/work` mount.
///
/// The `upperdir` is always `<attempt_root>/work` (already tracked by
/// `BundleMounts::work`), so `WorkOverlayDirs` carries only the two additional
/// host directories: the shared read-only `lowerdir` and the per-attempt
/// `workdir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkOverlayDirs {
    /// Immutable content-addressed base tree directory (`lowerdir=`).
    pub lowerdir: PathBuf,
    /// Per-attempt kernel workdir on the same filesystem as `upperdir` (`workdir=`).
    pub workdir: PathBuf,
}

/// Returns `true` if all three overlayfs paths are valid UTF-8 and contain no
/// `,` or `:` characters (which are overlayfs mount option delimiters).
#[must_use]
pub fn overlay_paths_valid(lowerdir: &Path, upperdir: &Path, workdir: &Path) -> bool {
    [lowerdir, upperdir, workdir].into_iter().all(|path| {
        path.to_str()
            .is_some_and(|s| !s.is_empty() && !s.contains(',') && !s.contains(':'))
    })
}

/// Ensure the immutable base tree for `artifact` is materialized under
/// `<cache_root>/<artifact_hex>` and return its path.
///
/// Cache hits return immediately in O(1) without reading or copying any blobs.
/// Cache misses stage into a unique sibling directory and atomically `rename`
/// into `<cache_root>/<artifact_hex>`, so concurrent attempts never observe a
/// partially materialized lowerdir.
///
/// # Errors
///
/// Storage or validation errors from creating the cache directory or
/// materializing verified manifest members.
pub fn ensure_cached_lowerdir(
    cache_root: &Path,
    artifact: ArtifactId,
    manifest: &TreeManifest,
    source: &dyn BlobSource,
) -> KataResult<PathBuf> {
    std::fs::create_dir_all(cache_root).map_err(|error| {
        KataError::Storage(format!(
            "overlay lowerdir cache refused: create {}: {error}",
            cache_root.display()
        ))
    })?;

    let final_dir = cache_root.join(artifact.0.to_string());
    if final_dir.is_dir() {
        return Ok(final_dir);
    }

    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging = cache_root.join(format!(
        ".staging-{}-{}-{seq}",
        artifact.0,
        std::process::id()
    ));
    std::fs::create_dir(&staging).map_err(|error| {
        KataError::Storage(format!(
            "overlay lowerdir cache refused: create staging dir {}: {error}",
            staging.display()
        ))
    })?;
    // The lowerdir's root is the guest's `/work` root until the upper layer
    // shadows it: its mode is stated, not inherited from this process's umask.
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(error) =
            std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))
        {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(KataError::Storage(format!(
                "overlay lowerdir cache refused: set staging dir mode {}: {error}",
                staging.display()
            )));
        }
    }

    let populate_res = (|| -> KataResult<()> {
        let dir = Dir::open(&staging).map_err(|error| {
            KataError::Storage(format!(
                "overlay lowerdir cache refused: open staging dir {}: {error}",
                staging.display()
            ))
        })?;
        materialize_manifest_into_dir(&dir, manifest, source, None)
    })();

    if let Err(err) = populate_res {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(err);
    }

    match std::fs::rename(&staging, &final_dir) {
        Ok(()) => Ok(final_dir),
        Err(rename_err) => {
            // Another concurrent attempt may have won the atomic rename race.
            let _ = std::fs::remove_dir_all(&staging);
            if final_dir.is_dir() {
                Ok(final_dir)
            } else {
                Err(KataError::Storage(format!(
                    "overlay lowerdir cache refused: publish {} -> {}: {rename_err}",
                    staging.display(),
                    final_dir.display()
                )))
            }
        }
    }
}
