//! Build-time provenance constants baked in by `build.rs`.
//!
//! Surfaced over `GET /api/v1/version` and consumed by `kata version` so
//! operators can verify which commit the running `kata-control` daemon was
//! built from.

/// Git commit SHA the binary was built from: the workspace root's `HEAD`.
pub const GIT_SHA: &str = env!("KATA_GIT_SHA");

/// `"true"` when `git status --porcelain` at the workspace root reported
/// uncommitted changes when the build script last ran.
pub const GIT_DIRTY_STR: &str = env!("KATA_GIT_DIRTY");

/// Parse [`GIT_DIRTY_STR`] into a bool.
#[must_use]
pub fn git_dirty() -> bool {
    GIT_DIRTY_STR == "true"
}

/// RFC-3339 UTC build timestamp.
pub const BUILD_TIME: &str = env!("KATA_BUILD_TIME");

/// `Cargo.toml`'s `version` field for the `kata-control` package.
pub const PKG_VERSION: &str = env!("KATA_PKG_VERSION");

/// Build a [`kata_api::version::VersionInfo`] from the baked build constants.
#[must_use]
pub fn version_info() -> kata_api::version::VersionInfo {
    kata_api::version::VersionInfo {
        git_sha: GIT_SHA.to_string(),
        git_dirty: git_dirty(),
        build_time: BUILD_TIME.to_string(),
        pkg_version: PKG_VERSION.to_string(),
        release_digest: kata_release_digest::RELEASE_DIGEST.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::process::Command;

    fn git_at(root: &Path, args: &[&str]) -> Option<String> {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    #[test]
    fn embedded_sha_is_the_workspace_roots_head() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("workspace root");
        let root_is_toplevel = git_at(&root, &["rev-parse", "--show-toplevel"])
            .and_then(|toplevel| Path::new(&toplevel).canonicalize().ok())
            .is_some_and(|toplevel| toplevel == root);
        let expected = if root_is_toplevel {
            git_at(&root, &["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".to_string())
        } else {
            "unknown".to_string()
        };
        assert_eq!(super::GIT_SHA, expected);
    }
}
