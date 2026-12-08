//! Contract guard holding all four NixOS service modules (`nix/modules/kata-*.nix`)
//! aligned with the real binary CLI/env contracts and headless system-slice
//! delegation requirements.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonicalize workspace root")
}

/// Extract every `KATA_*` environment variable name assigned in a NixOS module's
/// `Environment = [...]` or `ExecStartPre` (`"KATA_FOO=..."` or `KATA_FOO=...`).
fn extract_nix_kata_env_assignments(nix_source: &str) -> BTreeSet<String> {
    let mut vars = BTreeSet::new();
    let bytes = nix_source.as_bytes();
    let mut i = 0;
    while i + 5 < bytes.len() {
        if &bytes[i..i + 5] == b"KATA_" {
            let mut j = i + 5;
            while j < bytes.len()
                && (bytes[j].is_ascii_uppercase() || bytes[j].is_ascii_digit() || bytes[j] == b'_')
            {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                vars.insert(nix_source[i..j].to_owned());
            }
            i = j;
        } else {
            i += 1;
        }
    }
    vars
}

/// Extract every `KATA_*` env var referenced anywhere in a set of Rust source files.
fn extract_rust_kata_env_reads(paths: &[&str]) -> BTreeSet<String> {
    let root = workspace_root();
    let mut vars = BTreeSet::new();
    for rel in paths {
        let src =
            std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let bytes = src.as_bytes();
        let mut i = 0;
        while i + 5 < bytes.len() {
            if &bytes[i..i + 5] == b"KATA_" {
                let mut j = i + 5;
                while j < bytes.len()
                    && (bytes[j].is_ascii_uppercase()
                        || bytes[j].is_ascii_digit()
                        || bytes[j] == b'_')
                {
                    j += 1;
                }
                vars.insert(src[i..j].to_owned());
                i = j;
            } else {
                i += 1;
            }
        }
    }
    vars
}

#[test]
fn every_nixos_module_env_var_is_actually_read_by_its_target_daemon() {
    let root = workspace_root();
    let mappings: &[(&str, &[&str])] = &[
        (
            "nix/modules/kata-control.nix",
            &["bin/kata-control/src/main.rs"],
        ),
        (
            "nix/modules/kata-effects.nix",
            &["bin/kata-effects/src/main.rs"],
        ),
        (
            "nix/modules/kata-gateway.nix",
            &["bin/kata-gateway/src/main.rs"],
        ),
        (
            "nix/modules/kata-node.nix",
            &[
                "bin/kata-worker/src/main.rs",
                "crates/worker/src/execution_route.rs",
                "crates/worker/src/provider_store.rs",
            ],
        ),
    ];

    for &(module_rel, rust_sources) in mappings {
        let nix_src = std::fs::read_to_string(root.join(module_rel))
            .unwrap_or_else(|e| panic!("read {module_rel}: {e}"));
        let assigned = extract_nix_kata_env_assignments(&nix_src);
        assert!(
            !assigned.is_empty(),
            "{module_rel} assigned no KATA_* env vars; extractor is likely broken"
        );
        let consumed = extract_rust_kata_env_reads(rust_sources);
        let dead: Vec<_> = assigned.difference(&consumed).cloned().collect();
        assert!(
            dead.is_empty(),
            "{module_rel} exports KATA_* env var(s) never read by {rust_sources:?}: {dead:?}"
        );
    }
}

#[test]
fn kata_node_nixos_module_uses_delegated_system_slice_sd_notify_and_provider_provisioning() {
    let root = workspace_root();
    let node_nix = std::fs::read_to_string(root.join("nix/modules/kata-node.nix"))
        .expect("read kata-node.nix");

    for required in [
        "systemd.slices.\"kata-capsules\"",
        "Slice = cfg.slice;",
        "Delegate = \"cpu io memory pids\";",
        "Type = \"notify\";",
        "WatchdogSec = \"10s\";",
        "NotifyAccess = \"main\";",
        "ExecStartPre =",
        "sandbox install-external-provider --name youki",
        "KATA_EXTERNAL_PROVIDER_STORE=",
        "KATA_EXTERNAL_EXECUTION_PROVIDER=youki",
        "KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS=",
        "KATA_FIRECRACKER_PROVIDER_BIN=",
        "KATA_FIRECRACKER_INIT_BIN=",
        "KATA_FIRECRACKER_TOOLHOST_BIN=",
        "KATA_FIRECRACKER_HARNESS_BIN=",
        "KATA_FIRECRACKER_JAILER_BIN=",
        "KATA_FIRECRACKER_JAILER_UID=",
        "KATA_FIRECRACKER_JAILER_GID=",
        "KATA_FIRECRACKER_JAILER_CHROOT_BASE=",
        "KATA_FIRECRACKER_WARM_SNAPSHOTS=1",
        "KATA_FIRECRACKER_SNAPSHOT_DIR=",
        "KATA_FIRECRACKER_SNAPSHOT_MAX_ENTRIES=",
        "KATA_BUILD_CACHE_DIR=",
        "KATA_BUILD_CACHE_R2=1",
        "KATA_GATEWAY_URL=",
        "warmSnapshots =",
        "buildCache =",
        "CAP_CHOWN",
        "CAP_SYS_CHROOT",
        "firecrackerPackage",
        "firecrackerKernelPackage",
        "environmentFile =",
    ] {
        assert!(
            node_nix.contains(required),
            "nix/modules/kata-node.nix is missing required headless NixOS directive: `{required}`"
        );
    }
    assert!(
        !node_nix.contains("KATA_EXTERNAL_EXECUTION_PROVIDER=firecracker"),
        "nix/modules/kata-node.nix must not set OCI KATA_EXTERNAL_EXECUTION_PROVIDER in microvm mode"
    );
    assert!(
        !node_nix.contains("KATA_CONTENT_PLANE_TOKEN=${cfg."),
        "nix/modules/kata-node.nix must not interpolate secrets into /nix/store unit files; use environmentFile"
    );
    assert!(
        !node_nix.contains("R2_SECRET_ACCESS_KEY=${cfg."),
        "nix/modules/kata-node.nix must not interpolate R2 secrets into /nix/store unit files; use environmentFile"
    );
}

#[test]
fn kata_control_nixos_module_wires_webhooks_without_inlining_secrets() {
    let root = workspace_root();
    let control_nix = std::fs::read_to_string(root.join("nix/modules/kata-control.nix"))
        .expect("read kata-control.nix");

    for required in [
        "webhooks = {",
        "KATA_WEBHOOK_SECRET_FILE=",
        "KATA_WEBHOOK_STATE_DIR=",
        "KATA_GITHUB_TOKEN_FILE=",
        "KATA_GITHUB_API_BASE=",
        "KATA_WEBHOOK_SWEEP_INTERVAL_SECS=",
    ] {
        assert!(
            control_nix.contains(required),
            "nix/modules/kata-control.nix is missing webhook wiring directive: `{required}`"
        );
    }
    for forbidden in ["KATA_WEBHOOK_SECRET=${cfg.", "KATA_GITHUB_TOKEN=${cfg."] {
        assert!(
            !control_nix.contains(forbidden),
            "nix/modules/kata-control.nix must pass secret file paths, never inline `{forbidden}` into /nix/store"
        );
    }
}
