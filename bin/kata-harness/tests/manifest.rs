//! Dependency-closure guards for `kata-harness` on `x86_64-unknown-linux-musl`.
//!
//! `kata-harness` runs inside the attempt's rootless capsule as a static musl
//! binary with zero credentials and zero control-plane/worker/gateway/storage
//! linkage. Two claims are enforced here directly from `cargo metadata --locked
//! --offline --filter-platform x86_64-unknown-linux-musl`:
//!
//! 1. The set of linked crates whose build compiles C (or probes a C toolchain)
//!    is **exactly `["blake3", "ring"]`** — catching accidental `libsqlite3-sys`,
//!    `aws-lc-sys`, or `rquickjs-sys` creep into the static musl build.
//! 2. `kata-harness` links **zero** forbidden workspace/storage crates
//!    (`kata-core`, `kata-api`, `kata-vcs`, `kata-workflow`, `kata-gateway`,
//!    `kata-worker`, `kata-login-store`, `rusqlite`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

/// Crates whose presence in a build means C is compiled (or a C toolchain is
/// probed) for the crate that uses them.
const C_BUILDERS: [&str; 4] = ["bindgen", "cc", "cmake", "pkg-config"];

/// Exact set of crates in `kata-harness`'s `x86_64-unknown-linux-musl` linked
/// closure permitted to compile C.
const ALLOWED_C_CRATES: [&str; 2] = ["blake3", "ring"];

/// Crates that must never enter `kata-harness`'s linked closure.
const FORBIDDEN_CRATES: [&str; 8] = [
    "kata-core",
    "kata-api",
    "kata-vcs",
    "kata-workflow",
    "kata-gateway",
    "kata-worker",
    "kata-login-store",
    "rusqlite",
];

struct MuslClosure {
    names: BTreeMap<String, String>,
    built_with: BTreeMap<String, Vec<String>>,
    closure: BTreeSet<String>,
}

fn resolve_musl_closure() -> MuslClosure {
    let output = Command::new(env!("CARGO"))
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--offline",
            "--filter-platform",
            "x86_64-unknown-linux-musl",
        ])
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
    let names: BTreeMap<String, String> = metadata["packages"]
        .as_array()
        .expect("packages array")
        .iter()
        .map(|package| {
            (
                package["id"].as_str().expect("package id").to_owned(),
                package["name"].as_str().expect("package name").to_owned(),
            )
        })
        .collect();

    let mut linked: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut built_with: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in metadata["resolve"]["nodes"]
        .as_array()
        .expect("resolve nodes")
    {
        let id = node["id"].as_str().expect("node id").to_owned();
        for dependency in node["deps"].as_array().expect("node deps") {
            let target = dependency["pkg"].as_str().expect("dep pkg").to_owned();
            for kind in dependency["dep_kinds"].as_array().expect("dep kinds") {
                match kind["kind"].as_str() {
                    None => linked.entry(id.clone()).or_default().push(target.clone()),
                    Some("build") => built_with
                        .entry(id.clone())
                        .or_default()
                        .push(target.clone()),
                    Some(_) => {}
                }
            }
        }
    }

    let root = names
        .iter()
        .find_map(|(id, name)| (name == "kata-harness").then(|| id.clone()))
        .expect("kata-harness is a workspace package");

    let mut closure = BTreeSet::new();
    let mut frontier = vec![root];
    while let Some(id) = frontier.pop() {
        if closure.insert(id.clone()) {
            frontier.extend(linked.get(&id).into_iter().flatten().cloned());
        }
    }

    let closure_names: BTreeSet<&str> = closure.iter().map(|id| names[id].as_str()).collect();
    for expected in [
        "kata-agent-nanocode",
        "kata-code-mode-host",
        "kata-harness-protocol",
        "kata-toolhost-protocol",
        "rustix",
        "tokio",
    ] {
        assert!(
            closure_names.contains(expected),
            "the walk reached no {expected}: {closure_names:?}"
        );
    }

    MuslClosure {
        names,
        built_with,
        closure,
    }
}

/// The refused set: any linked crate in `kata-harness`'s musl closure outside
/// `["blake3", "ring"]` that compiles C (or probes a C toolchain), or either of
/// those two missing from the audited set.
#[test]
fn musl_c_building_closure_is_exactly_blake3_and_ring() {
    let resolved = resolve_musl_closure();
    let mut compiles_c = BTreeSet::new();
    for id in &resolved.closure {
        let name = resolved.names[id].as_str();
        if C_BUILDERS.contains(&name) {
            compiles_c.insert(name.to_owned());
            continue;
        }
        let uses_c_builder = resolved
            .built_with
            .get(id)
            .into_iter()
            .flatten()
            .map(|builder| resolved.names[builder].as_str())
            .any(|builder| C_BUILDERS.contains(&builder));
        if uses_c_builder {
            compiles_c.insert(name.to_owned());
        }
    }
    let expected: BTreeSet<String> = ALLOWED_C_CRATES.into_iter().map(str::to_owned).collect();
    assert_eq!(
        compiles_c, expected,
        "kata-harness musl C-building closure drifted from {expected:?}"
    );
}

/// The refused set: any control-plane, worker, gateway, login-store, or SQLite
/// crate in `kata-harness`'s `x86_64-unknown-linux-musl` linked closure.
#[test]
fn musl_closure_links_zero_forbidden_crates() {
    let resolved = resolve_musl_closure();
    let closure_names: BTreeSet<&str> = resolved
        .closure
        .iter()
        .map(|id| resolved.names[id].as_str())
        .collect();
    let forbidden: Vec<&str> = FORBIDDEN_CRATES
        .into_iter()
        .filter(|name| closure_names.contains(name))
        .collect();
    assert_eq!(
        forbidden,
        Vec::<&str>::new(),
        "kata-harness must link zero forbidden crates; found {forbidden:?}"
    );
}
