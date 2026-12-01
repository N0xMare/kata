//! Manifest/dependency-closure guard for `kata-effects` (ADR 0003 §1 & X1,
//! ADR 0005 Layer 5).
//!
//! Asserts directly from `cargo tree` (outside the runtime it judges) that
//! `kata-effects` links ZERO control-plane authority, database, worker, agent,
//! nanocode, Code Mode, or Model Gateway crates.

use std::collections::BTreeSet;
use std::process::Command;

/// Crates that MUST NEVER appear in `kata-effects`'s normal dependency closure.
const FORBIDDEN_EFFECTS_WORKER_CRATES: &[&str] = &[
    "kata-core",
    "kata-api",
    "kata-workflow",
    "kata-worker",
    "kata-agent",
    "kata-agent-nanocode",
    "kata-code-mode-host",
    "kata-gateway",
    "kata-gateway-contract",
    "nanocode-code-mode-engine",
    "nanocode-backend-codex",
    "nanocode-backend-claude",
    "nanocode-tool-host",
    "rquickjs-sys",
    "rusqlite",
    "oci-spec",
];

#[test]
fn kata_effects_dependency_closure_contains_no_authority_worker_agent_or_gateway_crates() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .args([
            "tree",
            "--offline",
            "-p",
            "kata-effects-bin",
            "--edges",
            "normal",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .output()
        .expect("run cargo tree -p kata-effects-bin");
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
        present.contains("kata-effects-bin")
            && present.contains("kata-effects-rpc")
            && present.contains("kata-effects-contract")
            && present.contains("kata-vcs"),
        "cargo tree output did not include expected effects worker crates: {stdout}"
    );

    let violations: Vec<&str> = FORBIDDEN_EFFECTS_WORKER_CRATES
        .iter()
        .copied()
        .filter(|crate_name| present.contains(crate_name))
        .collect();
    assert!(
        violations.is_empty(),
        "kata-effects pulled forbidden crate(s) into its normal dependency closure: {violations:?}"
    );
}
