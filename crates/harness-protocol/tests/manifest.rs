//! Manifest and resolved dependency-closure guard for `kata-harness-protocol`.
//!
//! `kata-harness-protocol` is a pure-Rust leaf wire crate shared by both
//! `kata-worker` and in-capsule `kata-harness`. It must NEVER pull in any
//! agent/nanocode/Code-Mode/worker/control/gateway/HTTP/async-runtime crate.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

const ALLOWED_INTERNAL: [&str; 2] = ["kata-types", "kata-toolhost-protocol"];

const FORBIDDEN_EXACT: [&str; 10] = [
    "kata-agent-nanocode",
    "kata-code-mode-host",
    "kata-worker",
    "kata-api",
    "kata-core",
    "kata-gateway",
    "reqwest",
    "tokio",
    "tokio-tungstenite",
    "rquickjs-sys",
];

const FORBIDDEN_PREFIXES: [&str; 2] = ["nanocode-", "djs-"];

fn is_forbidden(name: &str) -> bool {
    FORBIDDEN_EXACT.contains(&name)
        || FORBIDDEN_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

#[test]
fn the_manifest_names_only_allowed_internal_crates() {
    let manifest: toml::Table =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
            .unwrap()
            .parse()
            .unwrap();
    let tables = ["dependencies", "build-dependencies", "dev-dependencies"];
    let mut sections: Vec<&toml::Table> = tables
        .iter()
        .filter_map(|name| manifest.get(*name).and_then(toml::Value::as_table))
        .collect();
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for target in targets.values().filter_map(toml::Value::as_table) {
            sections.extend(
                tables
                    .iter()
                    .filter_map(|name| target.get(*name).and_then(toml::Value::as_table)),
            );
        }
    }
    let mut disallowed = BTreeSet::new();
    for (name, spec) in sections.into_iter().flatten() {
        let package = spec
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(name);
        for named in [name.as_str(), package] {
            if (named.starts_with("kata-") && !ALLOWED_INTERNAL.contains(&named))
                || is_forbidden(named)
            {
                disallowed.insert(named.to_owned());
            }
        }
    }
    assert_eq!(disallowed, BTreeSet::new());
}

#[test]
fn resolved_normal_closure_links_zero_forbidden_crates() {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--offline"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata outputs JSON");
    let names: BTreeMap<&str, &str> = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|package| {
            (
                package["id"].as_str().unwrap(),
                package["name"].as_str().unwrap(),
            )
        })
        .collect();

    let mut linked: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for node in metadata["resolve"]["nodes"].as_array().unwrap() {
        let id = node["id"].as_str().unwrap();
        for dependency in node["deps"].as_array().unwrap() {
            let target = dependency["pkg"].as_str().unwrap();
            let is_normal = dependency["dep_kinds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|kind| kind["kind"].is_null());
            if is_normal {
                linked.entry(id).or_default().push(target);
            }
        }
    }

    let root = names
        .iter()
        .find_map(|(id, name)| (*name == "kata-harness-protocol").then_some(*id))
        .expect("kata-harness-protocol is a workspace package");

    let mut closure = BTreeSet::new();
    let mut frontier = vec![root];
    while let Some(id) = frontier.pop() {
        if closure.insert(id) {
            frontier.extend(linked.get(id).into_iter().flatten().copied());
        }
    }

    let closure_names: BTreeSet<&str> = closure.iter().map(|id| names[id]).collect();
    for expected in [
        "kata-types",
        "kata-toolhost-protocol",
        "kata-provider-protocol",
    ] {
        assert!(
            closure_names.contains(expected),
            "expected {expected} in closure: {closure_names:?}"
        );
    }

    let forbidden: Vec<&str> = closure_names
        .iter()
        .copied()
        .filter(|name| is_forbidden(name))
        .collect();
    assert_eq!(
        forbidden,
        Vec::<&str>::new(),
        "kata-harness-protocol must link zero forbidden crates; found {forbidden:?}"
    );
}
