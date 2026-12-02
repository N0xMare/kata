//! Operator-facing containment posture CLI tests for `kata-worker execution-provider`.
//!
//! Host-independent by construction: asserts the report's shape, closed-world
//! backend derivation, refusal semantics, and exit-code/verdict agreement
//! without assuming a specific host's OCI capability posture.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::process::{Command, Output};

fn worker(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kata-worker"));
    cmd.args(args);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().expect("spawn kata-worker execution-provider")
}

#[test]
fn execution_provider_list_names_every_backend_this_build_knows() {
    let out = worker(&["execution-provider", "list"], &[]);
    assert!(
        out.status.success(),
        "list must succeed offline; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for (exec, posture) in [("host", "unconfined"), ("oci", "certified_containment")] {
        assert!(
            stdout.contains(exec) && stdout.contains(posture),
            "list must name {exec} as {posture}:\n{stdout}"
        );
    }
}

#[test]
fn execution_provider_list_is_derived_from_the_exec_backend_world() {
    let world: BTreeSet<String> = kata_types::sandbox::ExecBackend::all()
        .map(|b| b.authored_spelling().to_string())
        .collect();
    assert!(
        world.len() >= 2,
        "NON-VACUITY: derived world must not be empty or truncated; got {world:?}"
    );

    let out = worker(&["execution-provider", "list", "--format", "json"], &[]);
    assert!(
        out.status.success(),
        "list --format json must succeed offline; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("list --format json must emit JSON ({e}):\n{stdout}"));
    let rows = value
        .pointer("/providers")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("no /providers array in:\n{value:#}"));
    let listed: BTreeSet<String> = rows
        .iter()
        .map(|r| {
            r["exec"]
                .as_str()
                .unwrap_or_else(|| panic!("provider row has no `exec` string: {r}"))
                .to_string()
        })
        .collect();

    assert_eq!(listed, world);
}

#[test]
fn execution_provider_inspect_exposes_the_runtime_posture() {
    let out = worker(&["execution-provider", "inspect", "oci"], &[]);
    assert!(out.status.success(), "inspect must not judge, only report");
    let stdout = String::from_utf8_lossy(&out.stdout);
    for token in [
        "containment_runtime",
        "pinned_path",
        "pinned_sha256",
        "containment_userns",
        "apparmor_restrict_unprivileged_userns",
        "containment_syscall_fence",
        "containment_cgroup_delegation",
        "KNOWN CONTAINMENT LIMITS",
        "basis:",
    ] {
        assert!(
            stdout.contains(token),
            "inspect must expose {token}:\n{stdout}"
        );
    }
}

#[test]
fn execution_provider_honours_format_json() {
    for args in [
        vec!["execution-provider", "list", "--format", "json"],
        vec!["execution-provider", "inspect", "oci", "--format", "json"],
        vec!["execution-provider", "certify", "oci", "--format", "json"],
    ] {
        let out = worker(&args, &[]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let value: serde_json::Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("{args:?} must emit JSON ({e}); stdout:\n{stdout}"));
        assert!(
            value.get("op").is_none(),
            "{args:?} answers no operation, so it emits its report bare: {value}"
        );
        assert!(
            value["summary_kind"].is_string(),
            "{args:?} payload must carry its summary_kind: {value}"
        );
    }
}

#[test]
fn inspect_and_certify_refuse_an_unknown_provider_naming_the_closed_world() {
    let host = worker(&["execution-provider", "certify", "host"], &[]);
    assert!(
        host.status.success(),
        "`host` must certify; stderr: {}",
        String::from_utf8_lossy(&host.stderr)
    );

    for verb in ["inspect", "certify"] {
        for spelling in ["bwrap", "firecracker"] {
            let out = worker(&["execution-provider", verb, spelling], &[]);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !out.status.success(),
                "`{verb} {spelling}` must be refused; stdout:\n{}",
                String::from_utf8_lossy(&out.stdout)
            );
            assert!(
                stderr.contains(&format!("unknown execution provider \"{spelling}\""))
                    && stderr.contains("this build knows: host, oci"),
                "`{verb} {spelling}` must name the closed world:\n{stderr}"
            );
        }
    }
}

#[test]
fn certify_carries_the_one_certifications_verdict() {
    let out = worker(
        &["execution-provider", "certify", "oci", "--format", "json"],
        &[],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("certify --format json must emit JSON ({e}):\n{stdout}"));
    let verdict = value["certification"]["verdict"]
        .as_str()
        .unwrap_or_else(|| panic!("certify must carry the certification's verdict: {value}"));
    let certified = value["certified"].as_bool().expect("certified flag");
    assert_eq!(certified, verdict == "certified");
    assert_eq!(out.status.success(), certified);
    if !certified {
        let refusal = value["certification"]["refusal"]
            .as_str()
            .expect("a refused certification carries its sentence");
        assert!(
            value["refusal"]
                .as_str()
                .is_some_and(|text| text.contains(refusal) && text.contains(verdict)),
            "certify's refusal must quote the certification's token and sentence: {value}"
        );
    }
}
