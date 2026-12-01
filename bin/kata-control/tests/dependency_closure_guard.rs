//! Manifest/dependency-closure guard for `kata-control` (ADR 0003 §1 & S1,
//! ADR 0005 Layer 1C).
//!
//! Asserts directly from `cargo tree` (outside the runtime it judges) that
//! `kata-control` links ZERO worker, agent, nanocode, Code Mode, or QuickJS
//! crates.

use std::collections::BTreeSet;
use std::process::Command;

/// Crates that MUST NEVER appear in `kata-control`'s normal dependency closure.
const FORBIDDEN_WORKER_AND_AGENT_CRATES: &[&str] = &[
    "kata-worker",
    "kata-agent",
    "kata-agent-nanocode",
    "kata-code-mode-host",
    "nanocode-code-mode-engine",
    "nanocode-backend-codex",
    "nanocode-backend-claude",
    "nanocode-tool-host",
    "rquickjs-sys",
];

#[test]
fn kata_control_dependency_closure_contains_no_worker_agent_or_code_mode_crates() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .args([
            "tree",
            "--offline",
            "-p",
            "kata-control",
            "--edges",
            "normal",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .output()
        .expect("run cargo tree -p kata-control");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let present: BTreeSet<&str> = stdout
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(
        present.contains("kata-control")
            && present.contains("kata-api")
            && present.contains("kata-core")
            && present.contains("kata-eval-child"),
        "cargo tree output did not include expected control-plane crates: {stdout}"
    );

    let violations: Vec<&str> = FORBIDDEN_WORKER_AND_AGENT_CRATES
        .iter()
        .copied()
        .filter(|crate_name| present.contains(crate_name))
        .collect();
    assert!(
        violations.is_empty(),
        "kata-control pulled forbidden worker/agent/code-mode crate(s) into its normal dependency closure: {violations:?}"
    );
}
