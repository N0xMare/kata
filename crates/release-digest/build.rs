//! Build script computing `KATA_RELEASE_DIGEST` and `KATA_RELEASE_ID` (ADR 0003 §9).

use std::path::{Path, PathBuf};

#[path = "src/digest_core.rs"]
mod digest_core;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/digest_core.rs");

    let manifest_dir = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"),
    );
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("crates/release-digest sits two levels below the workspace root");

    let digest = digest_core::compute_workspace_release_digest(workspace_root, true)
        .unwrap_or_else(|err| panic!("compute workspace release digest: {err}"));
    let version = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");

    println!("cargo:rustc-env=KATA_RELEASE_DIGEST={digest}");
    println!("cargo:rustc-env=KATA_RELEASE_ID={version}+{digest}");
}
