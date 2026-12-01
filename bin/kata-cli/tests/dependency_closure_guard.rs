//! Manifest/dependency-closure guard for the thin `kata-cli` toolchain & client
//! binary (ADR 0003 §1 & A4, ADR 0005 Layer 1C).
//!
//! Asserts directly from `cargo tree` (outside the runtime it judges) that
//! `kata-cli` links ZERO control-plane, database, VCS, worker, agent,
//! confinement, or Linux-only runtime crates.

use std::collections::BTreeSet;
use std::process::Command;

/// Crates that MUST NEVER appear in `kata-cli`'s normal dependency closure.
const FORBIDDEN_RUNTIME_CRATES: &[&str] = &[
    "kata-core",
    "kata-worker",
    "kata-api",
    "kata-workflow",
    "kata-vcs",
    "kata-transport",
    "kata-agent",
    "kata-agent-nanocode",
    "kata-code-mode-host",
    "kata-eval-child",
    "kata-effects-contract",
    "rusqlite",
    "jj-lib",
    "gix",
    "gix-pack",
    "nanocode-code-mode-engine",
    "nanocode-backend-codex",
    "nanocode-backend-claude",
    "nanocode-tool-host",
    "rquickjs-sys",
    "oci-spec",
];

#[test]
fn kata_cli_dependency_closure_contains_no_runtime_or_control_plane_crates() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .args([
            "tree",
            "--offline",
            "-p",
            "kata-cli",
            "--edges",
            "normal",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ])
        .output()
        .expect("run cargo tree -p kata-cli");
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
        present.contains("kata-cli")
            && present.contains("kata-program")
            && present.contains("kata-client")
            && present.contains("kata-types"),
        "cargo tree output did not include expected toolchain & client crates: {stdout}"
    );

    let violations: Vec<&str> = FORBIDDEN_RUNTIME_CRATES
        .iter()
        .copied()
        .filter(|crate_name| present.contains(crate_name))
        .collect();
    assert!(
        violations.is_empty(),
        "kata-cli pulled forbidden control-plane/runtime crate(s) into its normal dependency closure: {violations:?}"
    );
}
