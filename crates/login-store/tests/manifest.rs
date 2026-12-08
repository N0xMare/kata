//! Dependency-closure guard for `kata-login-store` (ADR 0003 Stage S4).
//!
//! Proves via BOTH `cargo metadata` (normal dependency graph traversal) and
//! `cargo tree` that `kata-login-store` links ZERO `nanocode-*`, `djs-*`,
//! `kata-agent-nanocode`, `kata-code-mode-host`, or `rquickjs-sys` crates.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::process::Command;

const FORBIDDEN_EXACT: &[&str] = &[
    "djs",
    "kata-agent-nanocode",
    "kata-code-mode-host",
    "rquickjs",
    "rquickjs-sys",
];

const FORBIDDEN_PREFIXES: &[&str] = &["nanocode-", "djs-"];

fn is_forbidden(pkg_name: &str) -> bool {
    FORBIDDEN_EXACT.contains(&pkg_name)
        || FORBIDDEN_PREFIXES
            .iter()
            .any(|prefix| pkg_name.starts_with(prefix))
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("crates/login-store sits two levels beneath workspace root")
        .to_path_buf()
}

#[test]
fn kata_login_store_normal_closure_contains_zero_nanocode_or_djs_crates_via_metadata() {
    let output = Command::new("cargo")
        .current_dir(workspace_root())
        .args(["metadata", "--offline", "--format-version", "1"])
        .output()
        .expect("invoke cargo metadata");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse cargo metadata JSON");

    let mut id_to_name: HashMap<String, String> = HashMap::new();
    let mut root_id = None;
    for pkg in metadata["packages"]
        .as_array()
        .expect("packages array in cargo metadata")
    {
        let id = pkg["id"].as_str().expect("package id").to_owned();
        let name = pkg["name"].as_str().expect("package name").to_owned();
        if name == "kata-login-store" {
            root_id = Some(id.clone());
        }
        id_to_name.insert(id, name);
    }
    let root_id = root_id.expect("kata-login-store must exist in workspace metadata");

    let mut normal_edges: HashMap<String, Vec<String>> = HashMap::new();
    for node in metadata["resolve"]["nodes"]
        .as_array()
        .expect("resolve.nodes array in cargo metadata")
    {
        let id = node["id"].as_str().expect("node id").to_owned();
        let mut deps = Vec::new();
        for dep in node["deps"].as_array().expect("node deps array") {
            let is_normal = dep["dep_kinds"]
                .as_array()
                .expect("dep_kinds array")
                .iter()
                .any(|kind| kind["kind"].is_null());
            if is_normal {
                deps.push(dep["pkg"].as_str().expect("dep pkg id").to_owned());
            }
        }
        normal_edges.insert(id, deps);
    }

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(root_id.clone());
    queue.push_back(root_id);

    let mut violations = Vec::new();
    while let Some(current) = queue.pop_front() {
        let name = id_to_name
            .get(&current)
            .map(String::as_str)
            .unwrap_or_default();
        if is_forbidden(name) {
            violations.push(name.to_owned());
        }
        if let Some(next_deps) = normal_edges.get(&current) {
            for next in next_deps {
                if visited.insert(next.clone()) {
                    queue.push_back(next.clone());
                }
            }
        }
    }

    assert!(
        visited.len() > 1,
        "dependency traversal must visit kata-login-store's dependencies"
    );
    assert!(
        violations.is_empty(),
        "kata-login-store normal dependency closure pulled forbidden crate(s): {violations:?}"
    );
}

#[test]
fn kata_login_store_normal_closure_contains_zero_nanocode_or_djs_crates_via_cargo_tree() {
    let output = Command::new("cargo")
        .current_dir(workspace_root())
        .args([
            "tree",
            "--offline",
            "--package",
            "kata-login-store",
            "--all-features",
            "--edges",
            "normal",
            "--prefix",
            "none",
        ])
        .output()
        .expect("invoke cargo tree for kata-login-store");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("kata-login-store ") && stdout.contains("ring "),
        "cargo tree output missing expected crates: {stdout}"
    );

    let mut violations = Vec::new();
    for line in stdout.lines() {
        let pkg_name = line.split_whitespace().next().unwrap_or_default();
        if is_forbidden(pkg_name) {
            violations.push(pkg_name.to_owned());
        }
    }
    assert!(
        violations.is_empty(),
        "cargo tree reported forbidden crate(s) in kata-login-store: {violations:?}"
    );
}
