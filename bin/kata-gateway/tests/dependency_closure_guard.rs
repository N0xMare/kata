//! Dependency-closure guard for `bin/kata-gateway` (ADR 0003 §5 & S3, ADR 0005 Layer 4).
//!
//! Ensures the standalone Linux Model Gateway links ZERO worker, agent,
//! nanocode, Code Mode, VCS, or control-plane workflow crates.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;

const FORBIDDEN_CRATES: &[&str] = &[
    "kata-worker",
    "kata-agent",
    "kata-agent-nanocode",
    "kata-code-mode-host",
    "kata-workflow",
    "kata-vcs",
    "kata-api",
    "jj-lib",
    "gix",
    "starlark",
];

#[test]
fn kata_gateway_dependency_closure_contains_no_worker_agent_or_vcs_crates() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("bin/kata-gateway sits two levels beneath workspace root");

    let output = Command::new("cargo")
        .current_dir(workspace_root)
        .args([
            "tree",
            "--package",
            "kata-gateway-bin",
            "--edges",
            "normal",
            "--prefix",
            "none",
        ])
        .output()
        .expect("invoke cargo tree for kata-gateway-bin");

    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("kata-gateway-contract ") && stdout.contains("kata-gateway "),
        "cargo tree output missing expected gateway crates: {stdout}"
    );

    let mut violations = Vec::new();
    for forbidden in FORBIDDEN_CRATES {
        let prefix = format!("{forbidden} ");
        if stdout
            .lines()
            .any(|line| line.trim_start().starts_with(&prefix))
        {
            violations.push(*forbidden);
        }
    }
    assert!(
        violations.is_empty(),
        "kata-gateway pulled forbidden crate(s) into its normal dependency closure: {violations:?}"
    );
}
