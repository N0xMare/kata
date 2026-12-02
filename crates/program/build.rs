//! Embeds the bundled Starlark workflow library (`workflows/std`,
//! `workflows/kata-factory`, `workflows/examples`) directly into `kata-program`
//! so standalone/Nix binaries never depend on walking `current_exe()` back to a
//! source checkout.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

const TIERS: &[(&str, &str)] = &[
    ("std", "EMBEDDED_STD_FILES"),
    ("kata-factory", "EMBEDDED_FACTORY_FILES"),
    ("examples", "EMBEDDED_EXAMPLE_FILES"),
];

fn collect_star_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .map(|entry| entry.expect("read dir entry"))
        .collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_star_files(root, &path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("star") {
            println!("cargo:rerun-if-changed={}", path.display());
            let rel = path
                .strip_prefix(root)
                .expect("strip tier prefix")
                .components()
                .map(|c| c.as_os_str().to_str().expect("UTF-8 workflow filename"))
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel, path));
        }
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let workflows_dir = manifest_dir.join("../../workflows");
    println!("cargo:rerun-if-changed={}", workflows_dir.display());

    let mut hasher = Sha256::new();
    let mut generated = String::new();

    for &(tier_dir_name, const_name) in TIERS {
        let tier_root = workflows_dir.join(tier_dir_name);
        let mut files = Vec::new();
        if tier_root.is_dir() {
            collect_star_files(&tier_root, &tier_root, &mut files);
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));

        hasher.update(tier_dir_name.as_bytes());
        hasher.update(b"\0");
        let _ = writeln!(generated, "pub const {const_name}: &[(&str, &str)] = &[");
        for (rel, abs_path) in &files {
            let bytes = fs::read(abs_path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", abs_path.display()));
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
            let canonical = fs::canonicalize(abs_path).unwrap_or_else(|_| abs_path.clone());
            let _ = writeln!(
                generated,
                "    ({rel:?}, include_str!({:?})),",
                canonical.to_str().expect("UTF-8 path")
            );
        }
        generated.push_str("];\n");
    }

    let digest = hasher.finalize();
    let mut hex_digest = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex_digest, "{byte:02x}");
    }
    let _ = writeln!(
        generated,
        "pub const EMBEDDED_STDLIB_SHA256: &str = {hex_digest:?};"
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    fs::write(out_dir.join("embedded_stdlib.rs"), generated)
        .expect("write generated embedded_stdlib.rs");
}
