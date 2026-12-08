//! Manifest/dependency-closure guard for `kata-worker` (`kata-worker-bin`,
//! ADR 0003 §1 Stage S4).
//!
//! Asserts directly from BOTH `cargo tree --offline -p kata-worker-bin --edges
//! normal` AND `cargo metadata --offline` (outside the runtime it judges) that
//! `kata-worker` links ZERO nanocode, Code Mode, djs, or QuickJS crates.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::process::Command;

/// Crates that MUST NEVER appear in `kata-worker-bin`'s normal dependency closure.
const FORBIDDEN_WORKER_CRATES: &[&str] = &[
    "kata-agent-nanocode",
    "kata-code-mode-host",
    "nanocode-code-mode-engine",
    "nanocode-backend-codex",
    "nanocode-backend-claude",
    "nanocode-backend-antigravity",
    "djs-embed",
    "djs-core",
    "rquickjs",
    "rquickjs-sys",
];

#[test]
fn kata_worker_dependency_closure_contains_no_nanocode_code_mode_djs_or_quickjs_crates() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());

    // 1. Verify via `cargo tree --offline -p kata-worker-bin --edges normal`.
    let tree_out = Command::new(&cargo)
        .args([
            "tree",
            "--offline",
            "-p",
            "kata-worker-bin",
            "--edges",
            "normal",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .output()
        .expect("run cargo tree -p kata-worker-bin");
    assert!(
        tree_out.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&tree_out.stderr)
    );

    let stdout = String::from_utf8_lossy(&tree_out.stdout);
    let tree_present: BTreeSet<&str> = stdout
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(
        tree_present.contains("kata-worker-bin")
            && tree_present.contains("kata-worker")
            && tree_present.contains("kata-login-store")
            && tree_present.contains("kata-harness-protocol"),
        "cargo tree output did not include expected worker crates: {stdout}"
    );

    let tree_violations: Vec<&str> = FORBIDDEN_WORKER_CRATES
        .iter()
        .copied()
        .filter(|crate_name| tree_present.contains(crate_name))
        .collect();
    assert!(
        tree_violations.is_empty(),
        "kata-worker-bin pulled forbidden nanocode/code-mode/djs/quickjs crate(s) into its \
         normal `cargo tree` closure: {tree_violations:?}"
    );

    // 2. Cross-check independently via `cargo metadata --offline --format-version 1`
    //    walking ONLY normal dependency edges from `kata-worker-bin`.
    let meta_out = Command::new(&cargo)
        .args(["metadata", "--offline", "--format-version", "1"])
        .output()
        .expect("run cargo metadata --offline");
    assert!(
        meta_out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&meta_out.stderr)
    );
    let meta: serde_json::Value =
        serde_json::from_slice(&meta_out.stdout).expect("parse cargo metadata JSON");

    let mut id_to_name: BTreeMap<String, String> = BTreeMap::new();
    let mut root_id: Option<String> = None;
    for pkg in meta["packages"]
        .as_array()
        .expect("metadata packages array")
    {
        let id = pkg["id"].as_str().expect("package id").to_owned();
        let name = pkg["name"].as_str().expect("package name").to_owned();
        if name == "kata-worker-bin" {
            root_id = Some(id.clone());
        }
        id_to_name.insert(id, name);
    }
    let root_id = root_id.expect("kata-worker-bin package in cargo metadata");

    let mut normal_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in meta["resolve"]["nodes"]
        .as_array()
        .expect("resolve nodes array")
    {
        let id = node["id"].as_str().expect("node id").to_owned();
        let mut deps = Vec::new();
        for dep in node["deps"].as_array().expect("node deps array") {
            let has_normal = dep["dep_kinds"]
                .as_array()
                .expect("dep_kinds array")
                .iter()
                .any(|kind| kind["kind"].is_null());
            if has_normal && let Some(pkg_id) = dep["pkg"].as_str() {
                deps.push(pkg_id.to_owned());
            }
        }
        normal_edges.insert(id, deps);
    }

    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(root_id.clone());
    queue.push_back(root_id);
    while let Some(cur) = queue.pop_front() {
        if let Some(nexts) = normal_edges.get(&cur) {
            for next in nexts {
                if visited.insert(next.clone()) {
                    queue.push_back(next.clone());
                }
            }
        }
    }

    let meta_present: BTreeSet<&str> = visited
        .iter()
        .filter_map(|id| id_to_name.get(id).map(String::as_str))
        .collect();
    assert!(
        meta_present.contains("kata-worker-bin") && meta_present.contains("kata-worker"),
        "cargo metadata walk missed expected worker crates"
    );
    let meta_violations: Vec<&str> = FORBIDDEN_WORKER_CRATES
        .iter()
        .copied()
        .filter(|crate_name| meta_present.contains(crate_name))
        .collect();
    assert!(
        meta_violations.is_empty(),
        "kata-worker-bin pulled forbidden crate(s) into its normal `cargo metadata` closure: \
         {meta_violations:?}"
    );
}
