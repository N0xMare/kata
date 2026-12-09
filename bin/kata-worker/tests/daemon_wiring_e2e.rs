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
    .env_remove("KATA_NODE_AVAILABILITY")
    .env_remove("KATA_NODE_SUSPEND_WINDOW_SECS")
    .env_remove("KATA_GATEWAY_URL")
    .env_remove("KATA_FIRECRACKER_WARM_SNAPSHOTS")
    .env_remove("KATA_FIRECRACKER_SNAPSHOT_DIR")
    .env_remove("KATA_FIRECRACKER_SNAPSHOT_MAX_ENTRIES")
    .env_remove("KATA_FIRECRACKER_R2_SYNC")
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
        "--firecracker-r2-sync",
        "KATA_FIRECRACKER_R2_SYNC",
        "--build-cache-dir",
        "KATA_BUILD_CACHE_DIR",
        "--build-cache-r2",
        "KATA_BUILD_CACHE_R2",
        "--availability",
        "KATA_NODE_AVAILABILITY",
        "--suspend-window-secs",
        "KATA_NODE_SUSPEND_WINDOW_SECS",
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
            label: "build-cache-dir on microvm collides with state-dir (microvm accepted)",
            args: vec![
                "--isolation",
                "microvm",
                "--build-cache-dir",
                state_dir.to_str().unwrap(),
            ],
            envs: vec![],
            expected: "build_cache_dir_collision",
        },
        RefusalCase {
            label: "firecracker-r2-sync on oci isolation",
            args: vec!["--isolation", "oci", "--firecracker-r2-sync"],
            envs: vec![],
            expected: "firecracker_r2_sync_requires_microvm",
        },
        RefusalCase {
            label: "firecracker-r2-sync env toggle on oci isolation",
            args: vec!["--isolation", "oci"],
            envs: vec![("KATA_FIRECRACKER_R2_SYNC", "1")],
            expected: "firecracker_r2_sync_requires_microvm",
        },
        RefusalCase {
            label: "firecracker-r2-sync without r2 endpoint",
            args: vec!["--isolation", "microvm", "--firecracker-r2-sync"],
            envs: vec![],
            expected: "firecracker_r2_sync_incomplete",
        },
        RefusalCase {
            label: "firecracker-r2-sync with endpoint+bucket but missing R2 creds",
            args: vec![
                "--isolation",
                "microvm",
                "--firecracker-r2-sync",
                "--r2-endpoint",
                "https://acct.r2.cloudflarestorage.com",
                "--r2-bucket",
                "kata-cache",
            ],
            envs: vec![],
            expected: "R2_ACCESS_KEY_ID",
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
        RefusalCase {
            label: "build-cache-r2 with empty r2-region",
            args: vec![
                "--isolation",
                "oci",
                "--build-cache-r2",
                "--r2-endpoint",
                "https://acct.r2.cloudflarestorage.com",
                "--r2-bucket",
                "kata-cache",
                "--r2-region",
                "   ",
            ],
            envs: vec![
                ("R2_ACCESS_KEY_ID", "test-ak"),
                ("R2_SECRET_ACCESS_KEY", "test-sk"),
            ],
            expected: "build_cache_r2_incomplete",
        },
        RefusalCase {
            label: "always-on with nonzero suspend-window-secs",
            args: vec!["--availability", "always-on", "--suspend-window-secs", "60"],
            envs: vec![],
            expected: "invalid_availability",
        },
        RefusalCase {
            label: "default always-on with env KATA_NODE_SUSPEND_WINDOW_SECS > 0",
            args: vec![],
            envs: vec![("KATA_NODE_SUSPEND_WINDOW_SECS", "120")],
            expected: "invalid_availability",
        },
        RefusalCase {
            label: "intermittent with suspend-window-secs = 0",
            args: vec![
                "--availability",
                "intermittent",
                "--suspend-window-secs",
                "0",
            ],
            envs: vec![],
            expected: "invalid_availability",
        },
        RefusalCase {
            label: "intermittent with suspend-window-secs > 86400",
            args: vec![
                "--availability",
                "intermittent",
                "--suspend-window-secs",
                "86401",
            ],
            envs: vec![],
            expected: "invalid_availability",
        },
        RefusalCase {
            label: "intermittent env with suspend-window-secs > 86400",
            args: vec![],
            envs: vec![
                ("KATA_NODE_AVAILABILITY", "intermittent"),
                ("KATA_NODE_SUSPEND_WINDOW_SECS", "90000"),
            ],
            expected: "invalid_availability",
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

#[test]
fn kata_worker_connect_refuses_snapshot_dir_collisions_symlinks_and_loose_perms_fail_closed() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("node-state");
    let identity_dir = tmp.path().join("node-identity");
    let fc_cache_dir = tmp.path().join("fc-cache");
    let main_data_dir = tmp.path().join("main-data");
    let oci_worker_state = state_dir.join("oci-worker-state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&fc_cache_dir).unwrap();
    std::fs::create_dir_all(&main_data_dir).unwrap();

    // 1. Collisions with --state-dir, --identity-dir, --firecracker-cache-dir,
    //    --main-data-dir, and <state_dir>/oci-worker-state (including lexical `..` alias).
    let state_dotdot = state_dir.join("sub/..");
    let collision_cases: [(&str, Vec<String>); 6] = [
        (
            "collides with --state-dir",
            vec![
                "--isolation".into(),
                "microvm".into(),
                "--firecracker-warm-snapshots".into(),
                "--firecracker-snapshot-dir".into(),
                state_dir.to_string_lossy().into_owned(),
            ],
        ),
        (
            "collides with --state-dir via sub/..",
            vec![
                "--isolation".into(),
                "microvm".into(),
                "--firecracker-warm-snapshots".into(),
                "--firecracker-snapshot-dir".into(),
                state_dotdot.to_string_lossy().into_owned(),
            ],
        ),
        (
            "collides with --identity-dir",
            vec![
                "--isolation".into(),
                "microvm".into(),
                "--identity-dir".into(),
                identity_dir.to_string_lossy().into_owned(),
                "--firecracker-warm-snapshots".into(),
                "--firecracker-snapshot-dir".into(),
                identity_dir.to_string_lossy().into_owned(),
            ],
        ),
        (
            "collides with --firecracker-cache-dir",
            vec![
                "--isolation".into(),
                "microvm".into(),
                "--firecracker-cache-dir".into(),
                fc_cache_dir.to_string_lossy().into_owned(),
                "--firecracker-warm-snapshots".into(),
                "--firecracker-snapshot-dir".into(),
                fc_cache_dir.to_string_lossy().into_owned(),
            ],
        ),
        (
            "collides with --main-data-dir",
            vec![
                "--isolation".into(),
                "microvm".into(),
                "--main-data-dir".into(),
                main_data_dir.to_string_lossy().into_owned(),
                "--firecracker-warm-snapshots".into(),
                "--firecracker-snapshot-dir".into(),
                main_data_dir.to_string_lossy().into_owned(),
            ],
        ),
        (
            "collides with <state_dir>/oci-worker-state",
            vec![
                "--isolation".into(),
                "microvm".into(),
                "--firecracker-warm-snapshots".into(),
                "--firecracker-snapshot-dir".into(),
                oci_worker_state.to_string_lossy().into_owned(),
            ],
        ),
    ];

    for (label, args) in &collision_cases {
        let mut cmd = Command::new(worker_bin());
        cmd.args([
            "connect",
            "--control-url",
            "ws://127.0.0.1:9",
            "--control-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--state-dir",
            state_dir.to_str().unwrap(),
        ]);
        if !args.iter().any(|a| a == "--main-data-dir") {
            cmd.args(["--content-plane-url", "http://127.0.0.1:9"]);
        }
        cmd.args(args)
            .env_remove("KATA_FIRECRACKER_WARM_SNAPSHOTS")
            .env_remove("KATA_FIRECRACKER_SNAPSHOT_DIR")
            .env_remove("KATA_FIRECRACKER_SNAPSHOT_MAX_ENTRIES")
            .env(kata_types::KATA_NO_DOTENV, "1");
        let out = cmd.output().expect("spawn kata-worker connect");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "{label}: expected fail-closed exit\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains("firecracker_warm_snapshots_dir_collision"),
            "{label}: expected firecracker_warm_snapshots_dir_collision in stderr, got:\n{stderr}"
        );
    }

    // 2. Symlinked --firecracker-snapshot-dir must be refused before connecting, leaving target untouched.
    let target = tmp.path().join("symlink-target");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    let link = tmp.path().join("snap-link");
    symlink(&target, &link).unwrap();
    let out = connect_cmd(
        &state_dir,
        &[
            "--isolation",
            "microvm",
            "--firecracker-warm-snapshots",
            "--firecracker-snapshot-dir",
            link.to_str().unwrap(),
        ],
    )
    .output()
    .expect("spawn kata-worker connect with symlink snapshot dir");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "symlink snapshot dir must fail");
    assert!(
        stderr.contains("symlink") || stderr.contains("not a real directory"),
        "expected symlink refusal, got:\n{stderr}"
    );
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o755,
        "target dir permissions must remain untouched"
    );

    // 2b. Existing ancestor symlink in --firecracker-snapshot-dir must also be refused fail-closed.
    let ancestor_nested = link.join("nested/snaps");
    let out = connect_cmd(
        &state_dir,
        &[
            "--isolation",
            "microvm",
            "--firecracker-warm-snapshots",
            "--firecracker-snapshot-dir",
            ancestor_nested.to_str().unwrap(),
        ],
    )
    .output()
    .expect("spawn kata-worker connect with symlink ancestor snapshot dir");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "symlink ancestor snapshot dir must fail"
    );
    assert!(
        stderr.contains("symlink") || stderr.contains("not a real directory"),
        "expected symlink refusal, got:\n{stderr}"
    );
    assert!(
        !target.join("nested").exists(),
        "symlink target must remain untouched"
    );

    // 3. Loose existing 0755 --firecracker-snapshot-dir must be refused without chmodding it.
    let loose = tmp.path().join("loose-snaps");
    std::fs::create_dir(&loose).unwrap();
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = connect_cmd(
        &state_dir,
        &[
            "--isolation",
            "microvm",
            "--firecracker-warm-snapshots",
            "--firecracker-snapshot-dir",
            loose.to_str().unwrap(),
        ],
    )
    .output()
    .expect("spawn kata-worker connect with loose snapshot dir");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "loose 0755 snapshot dir must fail");
    assert!(
        stderr.contains("0700") || stderr.contains("owner-only"),
        "expected 0700 owner-only refusal, got:\n{stderr}"
    );
    assert_eq!(
        std::fs::metadata(&loose).unwrap().permissions().mode() & 0o777,
        0o755,
        "loose dir permissions must remain untouched (0755)"
    );

    // 4. Relative "." and "sub/.." inside a loose 0755 CWD MUST fail closed with
    //    `firecracker_warm_snapshots_invalid` (NOT bypass preflight to later checks).
    for rel in [".", "sub/.."] {
        let mut cmd = connect_cmd(
            &state_dir,
            &[
                "--isolation",
                "microvm",
                "--firecracker-warm-snapshots",
                "--firecracker-snapshot-dir",
                rel,
            ],
        );
        cmd.current_dir(&loose);
        let out = cmd
            .output()
            .expect("spawn kata-worker connect with relative snapshot dir in 0755 CWD");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "relative `{rel}` in 0755 CWD must fail"
        );
        assert!(
            stderr.contains("firecracker_warm_snapshots_invalid")
                && (stderr.contains("0700") || stderr.contains("owner-only")),
            "relative `{rel}` in 0755 CWD must fail closed with owner-only refusal, got:\n{stderr}"
        );
    }
    assert!(!loose.join("sub").exists());
}

#[test]
fn kata_worker_connect_refuses_build_cache_dir_collisions_symlinks_and_loose_perms_fail_closed() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("node-state");
    let identity_dir = tmp.path().join("node-identity");
    let fc_cache_dir = tmp.path().join("fc-cache");
    let main_data_dir = tmp.path().join("main-data");
    let oci_worker_state = state_dir.join("oci-worker-state");
    let default_fc_snaps = state_dir.join("fc-snapshots");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&fc_cache_dir).unwrap();
    std::fs::create_dir_all(&main_data_dir).unwrap();

    // 1. Collisions with --state-dir (direct, lexical `sub/..`, and via env),
    //    --identity-dir, --firecracker-cache-dir, --main-data-dir,
    //    <state_dir>/oci-worker-state, and <state_dir>/fc-snapshots.
    type CollisionCase<'a> = (&'a str, Vec<String>, Vec<(&'a str, String)>);
    let state_dotdot = state_dir.join("sub/..");
    let collision_cases: [CollisionCase<'_>; 8] = [
        (
            "collides with --state-dir",
            vec![
                "--isolation".into(),
                "oci".into(),
                "--build-cache-dir".into(),
                state_dir.to_string_lossy().into_owned(),
            ],
            vec![],
        ),
        (
            "collides with --state-dir via sub/..",
            vec![
                "--isolation".into(),
                "oci".into(),
                "--build-cache-dir".into(),
                state_dotdot.to_string_lossy().into_owned(),
            ],
            vec![],
        ),
        (
            "collides with --state-dir via KATA_BUILD_CACHE_DIR env",
            vec!["--isolation".into(), "oci".into()],
            vec![(
                "KATA_BUILD_CACHE_DIR",
                state_dir.to_string_lossy().into_owned(),
            )],
        ),
        (
            "collides with --identity-dir",
            vec![
                "--isolation".into(),
                "oci".into(),
                "--identity-dir".into(),
                identity_dir.to_string_lossy().into_owned(),
                "--build-cache-dir".into(),
                identity_dir.to_string_lossy().into_owned(),
            ],
            vec![],
        ),
        (
            "collides with --firecracker-cache-dir",
            vec![
                "--isolation".into(),
                "oci".into(),
                "--firecracker-cache-dir".into(),
                fc_cache_dir.to_string_lossy().into_owned(),
                "--build-cache-dir".into(),
                fc_cache_dir.to_string_lossy().into_owned(),
            ],
            vec![],
        ),
        (
            "collides with --main-data-dir",
            vec![
                "--isolation".into(),
                "oci".into(),
                "--main-data-dir".into(),
                main_data_dir.to_string_lossy().into_owned(),
                "--build-cache-dir".into(),
                main_data_dir.to_string_lossy().into_owned(),
            ],
            vec![],
        ),
        (
            "collides with <state_dir>/oci-worker-state",
            vec![
                "--isolation".into(),
                "oci".into(),
                "--build-cache-dir".into(),
                oci_worker_state.to_string_lossy().into_owned(),
            ],
            vec![],
        ),
        (
            "collides with <state_dir>/fc-snapshots",
            vec![
                "--isolation".into(),
                "oci".into(),
                "--build-cache-dir".into(),
                default_fc_snaps.to_string_lossy().into_owned(),
            ],
            vec![],
        ),
    ];

    for (label, args, envs) in &collision_cases {
        let mut cmd = Command::new(worker_bin());
        cmd.args([
            "connect",
            "--control-url",
            "ws://127.0.0.1:9",
            "--control-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--state-dir",
            state_dir.to_str().unwrap(),
        ]);
        if !args.iter().any(|a| a == "--main-data-dir") {
            cmd.args(["--content-plane-url", "http://127.0.0.1:9"]);
        }
        cmd.args(args)
            .env_remove("KATA_BUILD_CACHE_DIR")
            .env_remove("KATA_BUILD_CACHE_R2")
            .env(kata_types::KATA_NO_DOTENV, "1");
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("spawn kata-worker connect");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "{label}: expected fail-closed exit\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains("build_cache_dir_collision"),
            "{label}: expected build_cache_dir_collision in stderr, got:\n{stderr}"
        );
    }
    for dir in [&state_dir, &fc_cache_dir, &main_data_dir] {
        assert!(
            !dir.join("build-cache").exists(),
            "refused collision must never create build-cache/ inside {}",
            dir.display()
        );
    }

    // 2. Symlinked leaf AND symlinked existing ancestor must fail closed without touching target.
    let target = tmp.path().join("bc-symlink-target");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    let existing_0700 = target.join("existing");
    std::fs::create_dir(&existing_0700).unwrap();
    std::fs::set_permissions(&existing_0700, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link = tmp.path().join("bc-link");
    symlink(&target, &link).unwrap();

    for (label, path) in [
        ("leaf symlink", link.clone()),
        ("symlinked ancestor (absent leaf)", link.join("nested/bc")),
        (
            "symlinked ancestor (existing 0700 leaf)",
            link.join("existing"),
        ),
    ] {
        let out = connect_cmd(
            &state_dir,
            &[
                "--isolation",
                "oci",
                "--build-cache-dir",
                path.to_str().unwrap(),
            ],
        )
        .output()
        .expect("spawn kata-worker connect with symlink build-cache dir");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{label}: must fail closed");
        assert!(
            stderr.contains("symlink") || stderr.contains("not a real directory"),
            "{label}: expected symlink refusal, got:\n{stderr}"
        );
    }
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o755,
        "symlink target mode must remain untouched"
    );
    assert!(
        !target.join("nested").exists(),
        "must not create inside symlink target"
    );
    assert!(
        !target.join("build-cache").exists(),
        "must not create build-cache inside target"
    );
    assert!(
        !existing_0700.join("build-cache").exists(),
        "must not create build-cache inside symlinked existing leaf"
    );

    // 3. Regular file as --build-cache-dir must fail closed.
    let regular_file = tmp.path().join("bc-regular-file");
    std::fs::write(&regular_file, b"not-a-dir").unwrap();
    std::fs::set_permissions(&regular_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = connect_cmd(
        &state_dir,
        &[
            "--isolation",
            "oci",
            "--build-cache-dir",
            regular_file.to_str().unwrap(),
        ],
    )
    .output()
    .expect("spawn kata-worker connect with regular file build-cache dir");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "regular file build-cache dir must fail"
    );
    assert!(
        stderr.contains("not a real directory"),
        "expected non-directory refusal, got:\n{stderr}"
    );

    // 4. Existing loose 0755 --build-cache-dir must fail closed without chmodding or creating subdirs.
    let loose = tmp.path().join("loose-bc");
    std::fs::create_dir(&loose).unwrap();
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = connect_cmd(
        &state_dir,
        &[
            "--isolation",
            "oci",
            "--build-cache-dir",
            loose.to_str().unwrap(),
        ],
    )
    .output()
    .expect("spawn kata-worker connect with loose build-cache dir");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "loose 0755 build-cache dir must fail"
    );
    assert!(
        stderr.contains("0700") || stderr.contains("owner-only"),
        "expected 0700 owner-only refusal, got:\n{stderr}"
    );
    assert_eq!(
        std::fs::metadata(&loose).unwrap().permissions().mode() & 0o777,
        0o755,
        "loose build-cache dir must NEVER be silently chmod'ed"
    );
    assert!(
        !loose.join("build-cache").exists(),
        "refused loose build-cache dir must remain untouched"
    );

    // 4b. Unnormalized `loose/ghost/..` collapsing onto an existing loose 0755 dir must also refuse.
    let loose_dotdot = loose.join("ghost/..");
    let out = connect_cmd(
        &state_dir,
        &[
            "--isolation",
            "oci",
            "--build-cache-dir",
            loose_dotdot.to_str().unwrap(),
        ],
    )
    .output()
    .expect("spawn kata-worker connect with loose/ghost/.. build-cache dir");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "loose/ghost/.. build-cache dir must fail closed"
    );
    assert!(
        stderr.contains("0700") || stderr.contains("owner-only"),
        "expected 0700 owner-only refusal for loose/ghost/.., got:\n{stderr}"
    );
    assert!(
        !loose.join("ghost").exists(),
        "refused loose/ghost/.. must never create ghost/"
    );
}
