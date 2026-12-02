//! Bounded descriptor snapshots for control-plane authority inputs
//! (`main-identity.json` and `main.lock` diagnostics).
//!
//! Opening a path with convenience `std::fs::read` can block forever on a
//! FIFO, follow an unexpected symlink replacement, or allocate from an
//! unbounded regular file.

use std::fs::{File, Metadata, OpenOptions};
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail};

pub(crate) const MAX_DATA_DIRECTORY_IDENTITY_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct AuthorityFilePolicy {
    pub(crate) label: &'static str,
    pub(crate) max_bytes: u64,
    pub(crate) exact_mode: Option<u32>,
    pub(crate) forbidden_mode_bits: u32,
    pub(crate) require_effective_owner: bool,
    pub(crate) require_single_link: bool,
}

impl AuthorityFilePolicy {
    pub(crate) const fn owner_only(label: &'static str, max_bytes: u64) -> Self {
        Self {
            label,
            max_bytes,
            exact_mode: Some(0o600),
            forbidden_mode_bits: 0,
            require_effective_owner: true,
            require_single_link: true,
        }
    }
}

pub(crate) fn read_bounded_file(path: &Path, policy: AuthorityFilePolicy) -> Result<Vec<u8>> {
    let (mut file, before) = open_checked(path, policy)?;
    let bytes = read_bounded_from_open_file(&mut file, path, policy)?;
    validate_unchanged_and_bound(&file, path, &before, policy)?;
    Ok(bytes)
}

pub(crate) fn normalize_new_owner_only_file(
    file: &File,
    path: &Path,
    label: &'static str,
) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting owner-only mode on {label} {}", path.display()))?;
    }
    let metadata = file
        .metadata()
        .with_context(|| format!("inspecting new {label} {}", path.display()))?;
    validate_metadata(
        &metadata,
        path,
        AuthorityFilePolicy::owner_only(label, u64::MAX),
    )
}

fn open_checked(path: &Path, policy: AuthorityFilePolicy) -> Result<(File, Metadata)> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = options
        .open(path)
        .with_context(|| format!("opening {} {}", policy.label, path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspecting {} {}", policy.label, path.display()))?;
    validate_metadata(&metadata, path, policy)?;
    Ok((file, metadata))
}

fn validate_metadata(metadata: &Metadata, path: &Path, policy: AuthorityFilePolicy) -> Result<()> {
    if !metadata.is_file() {
        bail!("{} {} must be a regular file", policy.label, path.display());
    }
    if metadata.len() > policy.max_bytes {
        bail!(
            "{} {} exceeds the {}-byte safety bound",
            policy.label,
            path.display(),
            policy.max_bytes
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let mode = metadata.mode() & 0o7777;
        if let Some(expected) = policy.exact_mode
            && mode != expected
        {
            bail!(
                "{} {} has mode {mode:o}, expected {expected:o}",
                policy.label,
                path.display()
            );
        }
        if mode & policy.forbidden_mode_bits != 0 {
            bail!(
                "{} {} has unsafe mode {mode:o}",
                policy.label,
                path.display()
            );
        }
        if policy.require_effective_owner {
            let expected = nix::unistd::geteuid().as_raw();
            if metadata.uid() != expected {
                bail!(
                    "{} {} is owned by uid {}, expected {}",
                    policy.label,
                    path.display(),
                    metadata.uid(),
                    expected
                );
            }
        }
        if policy.require_single_link && metadata.nlink() != 1 {
            bail!(
                "{} {} must have exactly one link, found {}",
                policy.label,
                path.display(),
                metadata.nlink()
            );
        }
    }
    Ok(())
}

fn read_bounded_from_open_file(
    file: &mut File,
    path: &Path,
    policy: AuthorityFilePolicy,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(policy.max_bytes + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {} {}", policy.label, path.display()))?;
    if bytes.len() as u64 > policy.max_bytes {
        bail!(
            "{} {} grew beyond the {}-byte safety bound while being read",
            policy.label,
            path.display(),
            policy.max_bytes
        );
    }
    Ok(bytes)
}

fn validate_unchanged_and_bound(
    file: &File,
    path: &Path,
    before: &Metadata,
    policy: AuthorityFilePolicy,
) -> Result<()> {
    let after = file
        .metadata()
        .with_context(|| format!("rechecking {} {}", policy.label, path.display()))?;
    validate_metadata(&after, path, policy)?;
    if !same_snapshot(before, &after) {
        bail!(
            "{} {} changed while its snapshot was being read",
            policy.label,
            path.display()
        );
    }

    let current = std::fs::symlink_metadata(path)
        .with_context(|| format!("rebinding {} {} to its path", policy.label, path.display()))?;
    validate_metadata(&current, path, policy)?;
    if !same_file(&after, &current) {
        bail!(
            "{} {} was replaced while its snapshot was being read",
            policy.label,
            path.display()
        );
    }
    Ok(())
}

#[cfg(unix)]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    (left.dev(), left.ino()) == (right.dev(), right.ino())
}

#[cfg(not(unix))]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    left.len() == right.len()
}

#[cfg(unix)]
fn same_snapshot(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    (
        left.dev(),
        left.ino(),
        left.len(),
        left.mtime(),
        left.mtime_nsec(),
        left.ctime(),
        left.ctime_nsec(),
    ) == (
        right.dev(),
        right.ino(),
        right.len(),
        right.mtime(),
        right.mtime_nsec(),
        right.ctime(),
        right.ctime_nsec(),
    )
}

#[cfg(not(unix))]
fn same_snapshot(left: &Metadata, right: &Metadata) -> bool {
    left.len() == right.len() && left.modified().ok() == right.modified().ok()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use nix::sys::stat::Mode;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn bounded_reader_rejects_fifo_without_blocking() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("authority.fifo");
        nix::unistd::mkfifo(&path, Mode::from_bits_truncate(0o600)).unwrap();
        let error = read_bounded_file(&path, AuthorityFilePolicy::owner_only("test", 32))
            .expect_err("a FIFO must fail closed");
        assert!(format!("{error:#}").contains("regular file"));
    }

    #[test]
    fn owner_only_reader_rejects_links_modes_and_oversize() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("authority");
        std::fs::write(&path, b"ok").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        read_bounded_file(&path, AuthorityFilePolicy::owner_only("test", 32))
            .expect_err("group-readable authority must fail closed");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let alias = temp.path().join("alias");
        std::fs::hard_link(&path, alias).unwrap();
        read_bounded_file(&path, AuthorityFilePolicy::owner_only("test", 32))
            .expect_err("multiply-linked authority must fail closed");

        std::fs::remove_file(temp.path().join("alias")).unwrap();
        std::fs::write(&path, [0_u8; 33]).unwrap();
        read_bounded_file(&path, AuthorityFilePolicy::owner_only("test", 32))
            .expect_err("oversized authority must fail closed");
    }
}
