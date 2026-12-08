//! Compute `HARNESS_SOURCE_DIGEST`: a blake3 over the in-tree source and pinned
//! nanocode revision that `kata-harness` compiles in, so `kata-worker` and
//! `kata-harness` compile the same constant and `HarnessHello::check` refuses
//! any stale or foreign harness binary.
//!
//! The digest input is:
//! 1. Every regular file under [`ROOTS`], sorted by its path relative to the
//!    workspace root, each written as `[u64 LE path length][path][u64 LE content
//!    length][content]`.
//! 2. Every `nanocode-*` git dependency pin from the workspace root `Cargo.toml`
//!    (`workspace.dependencies`), sorted by dependency name, each written as
//!    length-prefixed `("nanocode-pin", name, git, rev)`.
//!
//! Every root and the workspace root `Cargo.toml` are watched with
//! `rerun-if-changed`, and a missing root or non-regular/symlink entry inside a
//! root fails the build.

use std::path::{Path, PathBuf};

/// In-tree source roots hashed into `HARNESS_SOURCE_DIGEST`, relative to the
/// workspace root.
///
/// Wave S4-B appends `bin/kata-harness/Cargo.toml` and `bin/kata-harness/src`
/// when `bin/kata-harness` lands.
const ROOTS: [&str; 8] = [
    "crates/agent-nanocode/Cargo.toml",
    "crates/agent-nanocode/src",
    "crates/code-mode-host/Cargo.toml",
    "crates/code-mode-host/src",
    "crates/harness-protocol/Cargo.toml",
    "crates/harness-protocol/src",
    "vendor/nanocode-code-mode-engine",
    "vendor/nanocode-code-mode-engine.patch",
];

/// Domain separator placed between hashed source files and pinned nanocode revs.
const NANOCODE_PINS_TAG: &[u8] = b"kata.harness.nanocode_pins.v1";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let manifest_dir = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"),
    );
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("crates/harness-protocol sits two levels below the workspace root");

    let mut files = Vec::new();
    for root in ROOTS {
        let path = workspace_root.join(root);
        println!("cargo:rerun-if-changed={}", path.display());
        collect(&path, root.to_owned(), &mut files);
    }
    files.sort();

    let root_manifest_path = workspace_root.join("Cargo.toml");
    println!("cargo:rerun-if-changed={}", root_manifest_path.display());
    let nanocode_pins = read_nanocode_pins(&root_manifest_path);
    assert!(
        !nanocode_pins.is_empty(),
        "harness source digest: root Cargo.toml carries no pinned nanocode-* git dependencies"
    );

    let mut hasher = blake3::Hasher::new();
    for (relative, path) in &files {
        let contents = std::fs::read(path)
            .unwrap_or_else(|error| panic!("harness source digest: reading {relative}: {error}"));
        hash_bytes(&mut hasher, relative.as_bytes());
        hash_bytes(&mut hasher, &contents);
    }
    hash_bytes(&mut hasher, NANOCODE_PINS_TAG);
    hasher.update(&(nanocode_pins.len() as u64).to_le_bytes());
    for (name, git, rev) in &nanocode_pins {
        hash_bytes(&mut hasher, name.as_bytes());
        hash_bytes(&mut hasher, git.as_bytes());
        hash_bytes(&mut hasher, rev.as_bytes());
    }

    println!(
        "cargo:rustc-env=KATA_HARNESS_SOURCE_DIGEST={}",
        hasher.finalize().to_hex()
    );
    println!(
        "cargo:rustc-env=KATA_HARNESS_SOURCE_ROOTS={}",
        ROOTS.join(",")
    );
}

fn hash_bytes(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Extract every `(name, git, rev)` pin for `nanocode-*` git dependencies from
/// `[workspace.dependencies]` in the root `Cargo.toml`, sorted by `name`.
fn read_nanocode_pins(root_manifest: &Path) -> Vec<(String, String, String)> {
    let text = std::fs::read_to_string(root_manifest).unwrap_or_else(|error| {
        panic!(
            "harness source digest: reading {}: {error}",
            root_manifest.display()
        )
    });
    let table: toml::Table = text.parse().unwrap_or_else(|error| {
        panic!(
            "harness source digest: parsing {}: {error}",
            root_manifest.display()
        )
    });
    let deps = table
        .get("workspace")
        .and_then(toml::Value::as_table)
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
        .expect("root Cargo.toml defines [workspace.dependencies]");

    let mut pins = Vec::new();
    for (name, spec) in deps {
        if !name.starts_with("nanocode-") {
            continue;
        }
        let Some(spec_table) = spec.as_table() else {
            continue;
        };
        let Some(git) = spec_table.get("git").and_then(toml::Value::as_str) else {
            continue;
        };
        let rev = spec_table
            .get("rev")
            .and_then(toml::Value::as_str)
            .unwrap_or_else(|| {
                panic!("harness source digest: {name} git dependency must pin an explicit `rev`")
            });
        pins.push((name.clone(), git.to_owned(), rev.to_owned()));
    }
    pins.sort();
    pins
}

/// Every regular file at or under `path`. A symlink, or any other non-regular
/// entry, fails the build: the digest names bytes, not where a link points.
fn collect(path: &Path, relative: String, out: &mut Vec<(String, PathBuf)>) {
    let metadata = std::fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("harness source digest: {relative}: {error}"));
    if metadata.is_file() {
        out.push((relative, path.to_path_buf()));
        return;
    }
    assert!(
        metadata.is_dir(),
        "harness source digest: {relative} is neither a regular file nor a directory"
    );
    let entries = std::fs::read_dir(path)
        .unwrap_or_else(|error| panic!("harness source digest: listing {relative}: {error}"));
    for entry in entries {
        let entry = entry
            .unwrap_or_else(|error| panic!("harness source digest: listing {relative}: {error}"));
        let name = entry.file_name().into_string().unwrap_or_else(|name| {
            panic!(
                "harness source digest: {relative}/{} is not a UTF-8 name",
                name.display()
            )
        });
        collect(&entry.path(), format!("{relative}/{name}"), out);
    }
}
