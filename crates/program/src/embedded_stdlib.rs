//! Compile-time embedded Starlark workflow library (`workflows/std`,
//! `workflows/kata-factory`, `workflows/examples`).
//!
//! Ensures standalone binaries — copied outside a checkout, installed via
//! `cargo install`, or packaged hermetically in `/nix/store` — resolve the full
//! bundled workflow library without relying on `current_exe()` checkout paths.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use kata_types::{KataError, KataResult};

include!(concat!(env!("OUT_DIR"), "/embedded_stdlib.rs"));

const COMPLETE_MARKER: &str = ".complete";
static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Canonical SHA-256 hex digest over all embedded `.star` files across
/// `std`, `kata-factory`, and `examples`.
#[must_use]
pub const fn embedded_stdlib_sha256() -> &'static str {
    EMBEDDED_STDLIB_SHA256
}

/// Embedded `workflows/std` `.star` files as `(relative_path, source)`.
#[must_use]
pub const fn embedded_std_files() -> &'static [(&'static str, &'static str)] {
    EMBEDDED_STD_FILES
}

/// Embedded `workflows/kata-factory` `.star` files as `(relative_path, source)`.
#[must_use]
pub const fn embedded_factory_files() -> &'static [(&'static str, &'static str)] {
    EMBEDDED_FACTORY_FILES
}

/// Embedded `workflows/examples` `.star` files as `(relative_path, source)`.
#[must_use]
pub const fn embedded_example_files() -> &'static [(&'static str, &'static str)] {
    EMBEDDED_EXAMPLE_FILES
}

/// Default cache parent for the content-addressed embedded stdlib roots:
/// `$XDG_CACHE_HOME/kata/embedded-stdlib`, else `$HOME/.cache/kata/embedded-stdlib`,
/// else `<temp_dir>/kata-embedded-stdlib`.
fn default_embedded_cache_base() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("kata").join("embedded-stdlib");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home)
            .join(".cache")
            .join("kata")
            .join("embedded-stdlib");
    }
    std::env::temp_dir().join("kata-embedded-stdlib")
}

/// Materialize the compile-time embedded `{std, kata-factory, examples}` trees
/// into a content-addressed directory under the user's cache directory (or
/// temp dir fallback). Idempotent and atomic via sibling staging + `rename`:
/// repeated calls hit the `.complete` marker in O(1) without writing.
///
/// # Errors
///
/// Returns `KataError::Io` if the cache directory cannot be created or written.
pub fn materialize_embedded_stdlib_roots() -> KataResult<[PathBuf; 3]> {
    materialize_embedded_stdlib_into(&default_embedded_cache_base())
}

/// Deterministic variant of [`materialize_embedded_stdlib_roots`] anchored at
/// `cache_base`, used by tests and explicit callers.
///
/// # Errors
///
/// Returns `KataError::Io` if `cache_base` cannot be created or populated.
pub fn materialize_embedded_stdlib_into(cache_base: &Path) -> KataResult<[PathBuf; 3]> {
    let target = cache_base.join(&EMBEDDED_STDLIB_SHA256[..24]);
    let marker = target.join(COMPLETE_MARKER);
    if marker.is_file() {
        return Ok([
            target.join("std"),
            target.join("kata-factory"),
            target.join("examples"),
        ]);
    }

    std::fs::create_dir_all(cache_base).map_err(|err| {
        KataError::Storage(format!(
            "failed to create embedded stdlib cache base {}: {err}",
            cache_base.display()
        ))
    })?;

    let seq = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
    let staging = cache_base.join(format!(
        ".staging-{}-{}-{seq}",
        &EMBEDDED_STDLIB_SHA256[..12],
        std::process::id(),
    ));
    let _ = std::fs::remove_dir_all(&staging);

    let tiers: &[(&str, &[(&str, &str)])] = &[
        ("std", EMBEDDED_STD_FILES),
        ("kata-factory", EMBEDDED_FACTORY_FILES),
        ("examples", EMBEDDED_EXAMPLE_FILES),
    ];
    for &(tier_name, files) in tiers {
        let tier_dir = staging.join(tier_name);
        std::fs::create_dir_all(&tier_dir).map_err(|err| {
            KataError::Storage(format!(
                "failed to create embedded stdlib staging dir {}: {err}",
                tier_dir.display()
            ))
        })?;
        for &(rel, source) in files {
            let dest = tier_dir.join(rel);
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    KataError::Storage(format!(
                        "failed to create embedded stdlib parent dir {}: {err}",
                        parent.display()
                    ))
                })?;
            }
            std::fs::write(&dest, source).map_err(|err| {
                KataError::Storage(format!(
                    "failed to write embedded stdlib file {}: {err}",
                    dest.display()
                ))
            })?;
        }
    }
    std::fs::write(staging.join(COMPLETE_MARKER), EMBEDDED_STDLIB_SHA256).map_err(|err| {
        KataError::Storage(format!(
            "failed to write embedded stdlib completion marker: {err}"
        ))
    })?;

    match std::fs::rename(&staging, &target) {
        Ok(()) => {}
        Err(err) => {
            // Another process may have raced and populated the same content-addressed dir.
            let _ = std::fs::remove_dir_all(&staging);
            if !marker.is_file() {
                return Err(KataError::Storage(format!(
                    "failed to publish embedded stdlib cache {}: {err}",
                    target.display()
                )));
            }
        }
    }

    Ok([
        target.join("std"),
        target.join("kata-factory"),
        target.join("examples"),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_program::compile_execution_program_from_file;
    use crate::library::WorkflowLibrary;

    #[test]
    fn embedded_stdlib_contains_std_factory_and_examples_and_compiles_standalone() {
        assert_eq!(embedded_stdlib_sha256().len(), 64);
        assert!(
            embedded_std_files()
                .iter()
                .any(|(path, _)| *path == "kata/std.star"),
            "std tier must embed kata/std.star"
        );
        assert!(
            embedded_factory_files()
                .iter()
                .any(|(path, _)| *path == "kata/factory.star"),
            "kata-factory tier must embed kata/factory.star"
        );
        assert!(
            embedded_example_files()
                .iter()
                .any(|(path, _)| *path == "hello-workflow.star"),
            "examples tier must embed hello-workflow.star"
        );

        let cache = tempfile::tempdir().expect("tempdir");
        let roots = materialize_embedded_stdlib_into(cache.path()).expect("materialize");
        // Second call is an idempotent cache hit returning identical paths.
        let roots_again =
            materialize_embedded_stdlib_into(cache.path()).expect("idempotent materialize");
        assert_eq!(roots, roots_again);

        let library = WorkflowLibrary::new(roots.to_vec());
        for name in [
            "hello-workflow",
            "ci-gate",
            "implement",
            "review-fix",
            "debug-fix",
            "sweep",
            "std.software_factory.kata_self_improve",
        ] {
            let path = library
                .resolve(name)
                .unwrap_or_else(|e| panic!("embedded library should resolve {name}: {e}"));
            let program = compile_execution_program_from_file(&path, library.roots())
                .unwrap_or_else(|e| panic!("embedded {name} should compile: {e}"));
            assert!(
                !program.stages.is_empty(),
                "{name} compiled to empty stages"
            );
        }
    }
}
