//! Host-free spawned-binary tests for `kata-worker connect` daemon wiring
//! flags (`--gateway-url`, `--firecracker-warm-snapshots`,
//! `--firecracker-snapshot-dir`, `--firecracker-snapshot-max-entries`,
//! `--build-cache-dir`, `--build-cache-r2`).
//!
//! Runs the REAL compiled `kata-worker` binary in isolated `TempDir`s with
//! zero host containment/KVM requirements and verifies every fail-closed
//! refusal and `--help` CLI/env surface.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

fn worker_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_kata-worker"))
}

fn connect_cmd(state_dir: &Path, extra: &[&str]) -> Command {
    let mut cmd = Command::new(worker_bin());
    cmd.args([
        "connect",
        "--control-url",
        "ws://127.0.0.1:9",
        "--control-pubkey",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--content-plane-url",
        "http://127.0.0.1:9",
    ])
    .args(extra)
    .env_remove("KATA_GATEWAY_URL")
    .env_remove("KATA_FIRECRACKER_WARM_SNAPSHOTS")
    .env_remove("KATA_FIRECRACKER_SNAPSHOT_DIR")
    .env_remove("KATA_FIRECRACKER_SNAPSHOT_MAX_ENTRIES")
    .env_remove("KATA_BUILD_CACHE_DIR")
    .env_remove("KATA_BUILD_CACHE_R2")
    .env_remove("R2_ENDPOINT")
    .env_remove("R2_BUCKET")
    .env_remove("R2_ACCESS_KEY_ID")
    .env_remove("R2_SECRET_ACCESS_KEY")
    .env(kata_types::KATA_NO_DOTENV, "1");
    cmd
}

#[test]
fn kata_worker_connect_help_advertises_gateway_warm_snapshots_and_build_cache_flags() {
    let out = Command::new(worker_bin())
        .args(["connect", "--help"])
        .env(kata_types::KATA_NO_DOTENV, "1")
        .output()
        .expect("run kata-worker connect --help");
    assert!(out.status.success(), "connect --help failed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    for expected in [
        "--gateway-url",
        "KATA_GATEWAY_URL",
        "--firecracker-warm-snapshots",
        "KATA_FIRECRACKER_WARM_SNAPSHOTS",
        "--firecracker-snapshot-dir",
        "KATA_FIRECRACKER_SNAPSHOT_DIR",
        "--firecracker-snapshot-max-entries",
        "KATA_FIRECRACKER_SNAPSHOT_MAX_ENTRIES",
        "--build-cache-dir",
        "KATA_BUILD_CACHE_DIR",
        "--build-cache-r2",
        "KATA_BUILD_CACHE_R2",
    ] {
        assert!(
            stdout.contains(expected),
            "`kata-worker connect --help` missing `{expected}`:\n{stdout}"
        );
    }
}

#[test]
fn kata_worker_connect_refuses_invalid_gateway_warm_snapshot_and_build_cache_flags_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("node-state");
    let bc_dir = tmp.path().join("build-cache");
    let snap_dir = tmp.path().join("fc-snaps");

    struct RefusalCase<'a> {
        label: &'a str,
        args: Vec<&'a str>,
        envs: Vec<(&'a str, &'a str)>,
        expected: &'a str,
    }

    let cases = [
        RefusalCase {
            label: "invalid gateway-url scheme",
            args: vec!["--gateway-url", "ftp://bad.example"],
            envs: vec![],
            expected: "--gateway-url",
        },
        RefusalCase {
            label: "gateway-url with userinfo",
            args: vec!["--gateway-url", "https://user:pass@gw.example"],
            envs: vec![],
            expected: "--gateway-url",
        },
        RefusalCase {
            label: "warm snapshots on oci isolation",
            args: vec!["--isolation", "oci", "--firecracker-warm-snapshots"],
            envs: vec![],
            expected: "firecracker_warm_snapshots_requires_microvm",
        },
        RefusalCase {
            label: "warm snapshots env toggle on oci isolation",
            args: vec!["--isolation", "oci"],
            envs: vec![("KATA_FIRECRACKER_WARM_SNAPSHOTS", "1")],
            expected: "firecracker_warm_snapshots_requires_microvm",
        },
        RefusalCase {
            label: "snapshot-dir without warm-snapshots flag",
            args: vec![
                "--isolation",
                "microvm",
                "--firecracker-snapshot-dir",
                snap_dir.to_str().unwrap(),
            ],
            envs: vec![],
            expected: "firecracker_warm_snapshots_incomplete",
        },
        RefusalCase {
            label: "snapshot-max-entries zero",
            args: vec![
                "--isolation",
                "microvm",
                "--firecracker-warm-snapshots",
                "--firecracker-snapshot-max-entries",
                "0",
            ],
            envs: vec![],
            expected: "firecracker_warm_snapshots_invalid",
        },
        RefusalCase {
            label: "warm snapshots combined with jailer",
            args: vec![
                "--isolation",
                "microvm",
                "--firecracker-warm-snapshots",
                "--firecracker-jailer-bin",
                "/usr/bin/jailer",
                "--firecracker-jailer-uid",
                "10001",
                "--firecracker-jailer-gid",
                "10001",
                "--firecracker-jailer-chroot-base",
                "/srv/jailer",
            ],
            envs: vec![],
            expected: "firecracker_warm_snapshots_incompatible_with_jailer",
        },
        RefusalCase {
            label: "both build-cache-dir and build-cache-r2",
            args: vec![
                "--isolation",
                "oci",
                "--build-cache-dir",
                bc_dir.to_str().unwrap(),
                "--build-cache-r2",
            ],
            envs: vec![],
            expected: "build_cache_config_ambiguous",
        },
        RefusalCase {
            label: "build-cache-dir on microvm isolation",
            args: vec![
                "--isolation",
                "microvm",
                "--build-cache-dir",
                bc_dir.to_str().unwrap(),
            ],
            envs: vec![],
            expected: "build_cache_requires_oci",
        },
        RefusalCase {
            label: "build-cache-r2 without r2 endpoint",
            args: vec!["--isolation", "oci", "--build-cache-r2"],
            envs: vec![],
            expected: "build_cache_r2_incomplete",
        },
        RefusalCase {
            label: "build-cache-r2 env toggle without r2 endpoint",
            args: vec!["--isolation", "oci"],
            envs: vec![("KATA_BUILD_CACHE_R2", "1")],
            expected: "build_cache_r2_incomplete",
        },
        RefusalCase {
            label: "build-cache-r2 with endpoint+bucket but missing R2 creds",
            args: vec![
                "--isolation",
                "oci",
                "--build-cache-r2",
                "--r2-endpoint",
                "https://acct.r2.cloudflarestorage.com",
                "--r2-bucket",
                "kata-cache",
            ],
            envs: vec![],
            expected: "R2_ACCESS_KEY_ID",
        },
    ];

    for case in &cases {
        let mut cmd = connect_cmd(&state_dir, &case.args);
        for (k, v) in &case.envs {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("spawn kata-worker connect");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "{}: expected fail-closed non-zero exit\nstderr:\n{stderr}",
            case.label
        );
        assert!(
            stderr.contains(case.expected),
            "{}: expected `{}` in stderr, got:\n{stderr}",
            case.label,
            case.expected
        );
    }
}
