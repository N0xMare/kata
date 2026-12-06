//! Embedded build-time release digest shared by all kata binaries (ADR 0003 §9).
//!
//! `RELEASE_DIGEST` is a deterministic BLAKE3 digest over the workspace `Cargo.toml`,
//! `Cargo.lock`, `config/youki-pin.toml`, and every workspace member's manifest,
//! optional `build.rs`, and `src/` tree (plus the vendored nanocode Code Mode engine).
//! It does not invoke `git`, so local builds, Nix sandbox builds, and musl builds
//! from the same source tree all compute the exact same [`RELEASE_ID`].

/// 64-character lowercase hex BLAKE3 digest of workspace sources, `Cargo.lock`,
/// and `config/youki-pin.toml`.
pub const RELEASE_DIGEST: &str = env!("KATA_RELEASE_DIGEST");

/// Workspace Cargo package version (`[workspace.package].version`).
pub const RELEASE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Canonical release identity exchanged in Remote Node Session `NodeHello`
/// handshakes: `<RELEASE_VERSION>+<RELEASE_DIGEST>`.
pub const RELEASE_ID: &str = env!("KATA_RELEASE_ID");

#[cfg(test)]
mod digest_core;

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{RELEASE_DIGEST, RELEASE_ID, RELEASE_VERSION, digest_core};

    #[test]
    fn release_digest_is_64_lowercase_hex_and_matches_live_workspace_tree() {
        assert_eq!(RELEASE_DIGEST.len(), 64);
        assert!(
            RELEASE_DIGEST
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "expected lowercase hex digest, got {RELEASE_DIGEST:?}"
        );
        assert_eq!(RELEASE_ID, format!("{RELEASE_VERSION}+{RELEASE_DIGEST}"));

        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let recomputed = digest_core::compute_workspace_release_digest(workspace_root, false)
            .expect("recompute workspace release digest");
        assert_eq!(recomputed, RELEASE_DIGEST);
    }

    #[test]
    fn mutating_youki_pin_cargo_lock_or_sources_changes_release_digest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("config")).unwrap();
        std::fs::create_dir_all(root.join("crates/alpha/src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/alpha\"]\n",
        )
        .unwrap();
        std::fs::write(root.join("Cargo.lock"), "version = 4\n").unwrap();
        std::fs::write(root.join("config/youki-pin.toml"), "sha256 = \"aaa\"\n").unwrap();
        std::fs::write(
            root.join("crates/alpha/Cargo.toml"),
            "[package]\nname = \"alpha\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("crates/alpha/src/lib.rs"),
            "pub fn v() -> u8 { 1 }\n",
        )
        .unwrap();

        let base = digest_core::compute_workspace_release_digest(root, false).unwrap();
        assert_eq!(base.len(), 64);

        // Mutating config/youki-pin.toml changes the digest.
        std::fs::write(root.join("config/youki-pin.toml"), "sha256 = \"bbb\"\n").unwrap();
        let after_pin = digest_core::compute_workspace_release_digest(root, false).unwrap();
        assert_ne!(after_pin, base);

        // Mutating Cargo.lock changes the digest.
        std::fs::write(root.join("Cargo.lock"), "version = 4\n# bump\n").unwrap();
        let after_lock = digest_core::compute_workspace_release_digest(root, false).unwrap();
        assert_ne!(after_lock, after_pin);

        // Mutating a member source file changes the digest.
        std::fs::write(
            root.join("crates/alpha/src/lib.rs"),
            "pub fn v() -> u8 { 2 }\n",
        )
        .unwrap();
        let after_src = digest_core::compute_workspace_release_digest(root, false).unwrap();
        assert_ne!(after_src, after_lock);

        // Adding/mutating config/firecracker-pin.toml changes the digest.
        std::fs::write(
            root.join("config/firecracker-pin.toml"),
            "sha256 = \"111\"\n",
        )
        .unwrap();
        let after_fc = digest_core::compute_workspace_release_digest(root, false).unwrap();
        assert_ne!(after_fc, after_src);

        // Adding/mutating bundled Starlark workflow stdlib changes the digest,
        // while non-.star README files under workflows/examples do not.
        std::fs::create_dir_all(root.join("workflows/std")).unwrap();
        std::fs::create_dir_all(root.join("workflows/examples")).unwrap();
        std::fs::write(root.join("workflows/std/demo.star"), "# v1\n").unwrap();
        let after_star = digest_core::compute_workspace_release_digest(root, false).unwrap();
        assert_ne!(after_star, after_fc);
        std::fs::write(root.join("workflows/examples/README.md"), "# docs\n").unwrap();
        let after_readme = digest_core::compute_workspace_release_digest(root, false).unwrap();
        assert_eq!(after_readme, after_star);
    }
}
