//! Manifest & dependency-closure guard for `kata-program-ir`.
//!
//! Proves directly from `cargo metadata --locked --offline` that
//! `kata-program-ir` links no workspace crate other than `kata-types`, has no
//! build script or build-dependencies, stays free of authoring/runtime crates
//! (`starlark`, `allocative`, `dashmap`, `anyhow`, `tracing`, direct `regex`
//! or `sha2`), and enables only `minijinja`'s `fuel` feature (never
//! `unstable_machinery`).

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

#[test]
fn kata_program_ir_stays_wasm_clean_and_authoring_free() {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--locked", "--offline"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata is JSON");
    let packages = metadata["packages"].as_array().unwrap();
    let names: BTreeMap<&str, &str> = packages
        .iter()
        .map(|pkg| (pkg["id"].as_str().unwrap(), pkg["name"].as_str().unwrap()))
        .collect();
    let members: BTreeSet<&str> = metadata["workspace_members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect();

    let pkg = packages
        .iter()
        .find(|p| p["name"].as_str() == Some("kata-program-ir"))
        .expect("kata-program-ir is a workspace member");
    let root = pkg["id"].as_str().unwrap();

    // No build script / build-dependencies.
    let build_targets: Vec<&str> = pkg["targets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| {
            t["kind"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k.as_str() == Some("custom-build"))
        })
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(
        build_targets.is_empty(),
        "kata-program-ir must not have a build.rs: {build_targets:?}"
    );

    // Direct dependency assertions from the package manifest.
    let direct_deps = pkg["dependencies"].as_array().unwrap();
    let direct_names: BTreeSet<&str> = direct_deps
        .iter()
        .filter(|d| d["kind"].is_null())
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    for forbidden in [
        "starlark",
        "allocative",
        "dashmap",
        "regex",
        "anyhow",
        "tracing",
        "sha2",
    ] {
        assert!(
            !direct_names.contains(forbidden),
            "kata-program-ir must not directly depend on {forbidden}: {direct_names:?}"
        );
    }
    let minijinja_dep = direct_deps
        .iter()
        .find(|d| d["name"].as_str() == Some("minijinja"))
        .expect("kata-program-ir depends on minijinja");
    let mj_features: BTreeSet<&str> = minijinja_dep["features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    assert_eq!(
        mj_features,
        BTreeSet::from(["fuel"]),
        "kata-program-ir must enable only minijinja `fuel`, never `unstable_machinery`"
    );

    // Full normal dependency closure check.
    let mut linked: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for node in metadata["resolve"]["nodes"].as_array().unwrap() {
        let id = node["id"].as_str().unwrap();
        for dep in node["deps"].as_array().unwrap() {
            let target = dep["pkg"].as_str().unwrap();
            if dep["dep_kinds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|kind| kind["kind"].is_null())
            {
                linked.entry(id).or_default().push(target);
            }
        }
    }
    let mut closure = BTreeSet::new();
    let mut frontier = vec![root];
    while let Some(id) = frontier.pop() {
        if closure.insert(id) {
            frontier.extend(linked.get(id).into_iter().flatten().copied());
        }
    }
    let closure_names: BTreeSet<&str> = closure.iter().map(|id| names[id]).collect();
    for expected in ["kata-types", "blake3", "minijinja", "indexmap", "glob"] {
        assert!(
            closure_names.contains(expected),
            "closure missing expected {expected}: {closure_names:?}"
        );
    }
    for forbidden in ["starlark", "allocative", "dashmap", "anyhow", "tracing"] {
        assert!(
            !closure_names.contains(forbidden),
            "kata-program-ir normal closure must not pull {forbidden}: {closure_names:?}"
        );
    }
    let internal: BTreeSet<&str> = closure
        .iter()
        .filter(|id| members.contains(*id) && **id != root)
        .map(|id| names[id])
        .filter(|name| *name != "kata-types")
        .collect();
    assert_eq!(
        internal,
        BTreeSet::new(),
        "kata-program-ir may link no workspace crate other than kata-types"
    );
}
