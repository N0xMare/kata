//! Spawned-CLI end-to-end tests for `kata-control install` (ADR 0003 §10 Stage R).
//!
//! Verifies every invariant from outside kata (filesystem metadata, octal modes,
//! raw file bytes, `parse_kata_config`, fake `systemctl` invocation trace, and
//! `systemd-analyze verify` when present on the host):
//! - Fresh `--mode user --no-systemctl` install (binaries, `provider-src/toolhost/*`,
//!   `0700` dirs, `0600` env files, Ed25519 identity, hardened units).
//! - Idempotent re-install preserving identity/env/config/slots bytes 100% while
//!   atomically refreshing binaries and units.
//! - `--dry-run` (text and `--json`) creating zero files or directories.
//! - Fail-closed refusals (missing binary, symlinked target dirs/files, loose
//!   `0755` pre-existing identity dir, loose `0644` env file, invalid
//!   `--gateway-url`, invalid `--worker-slots`).
//! - `--mode system` hardened unit rendering and `systemctl` ordering trace.

#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn control_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_kata-control"))
}

fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("lstat {}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o7777
}

fn write_mock_executable(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Populate a complete mock `--source-dir` containing host binaries and
/// `provider-src/toolhost/{kata-toolhost,kata-harness,kata-vm-init}`.
fn create_mock_source_dir(root: &Path, tag: &str) -> PathBuf {
    let src = root.join("src");
    std::fs::create_dir_all(src.join("provider-src/toolhost")).unwrap();
    for bin in [
        "kata",
        "kata-control",
        "kata-effects",
        "kata-worker",
        "kata-gateway",
        "kata-provider-firecracker",
    ] {
        write_mock_executable(&src.join(bin), &format!("#!/bin/sh\n# {tag}:{bin}\n"));
    }
    for bin in ["kata-provider-youki", "kata-oci-hook"] {
        write_mock_executable(
            &src.join("provider-src").join(bin),
            &format!("#!/bin/sh\n# {tag}:provider:{bin}\n"),
        );
    }
    for guest in ["kata-toolhost", "kata-harness", "kata-vm-init"] {
        write_mock_executable(
            &src.join("provider-src/toolhost").join(guest),
            &format!("#!/bin/sh\n# {tag}:guest:{guest}\n"),
        );
    }
    src
}

fn run_install(args: &[&str]) -> Output {
    Command::new(control_bin())
        .arg("install")
        .args(args)
        .output()
        .expect("spawn kata-control install")
}

fn assert_ok(out: &Output) {
    assert!(
        out.status.success(),
        "kata-control install failed ({}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn env_value(path: &Path, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        .lines()
        .filter_map(|l| l.strip_prefix(&prefix))
        .next_back()
        .map(str::to_owned)
}

fn verify_units_with_systemd_analyze(unit_paths: &[PathBuf]) {
    let Ok(check) = Command::new("systemd-analyze").arg("--version").output() else {
        return;
    };
    if !check.status.success() {
        return;
    }
    let out = Command::new("systemd-analyze")
        .arg("verify")
        .args(unit_paths)
        .output()
        .expect("run systemd-analyze verify");
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let lower = combined.to_ascii_lowercase();
    for bad in [
        "unknown key",
        "invalid",
        "failed to parse",
        "syntax error",
        "ordering cycle",
    ] {
        assert!(
            !lower.contains(bad),
            "systemd-analyze verify reported `{bad}`:\n{combined}"
        );
    }
}

#[test]
fn install_user_mode_fresh_stages_binaries_permissions_identity_and_hardened_units() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = create_mock_source_dir(tmp.path(), "v1");
    let bin_dir = tmp.path().join("bin");
    let cfg_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let units_dir = tmp.path().join("systemd");

    let out = run_install(&[
        "--mode",
        "user",
        "--no-systemctl",
        "--with-gateway",
        "--gateway-url",
        "https://gw.example.com",
        "--worker-slots",
        "4",
        "--source-dir",
        src.to_str().unwrap(),
        "--bin-dir",
        bin_dir.to_str().unwrap(),
        "--config-dir",
        cfg_dir.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--systemd-dir",
        units_dir.to_str().unwrap(),
    ]);
    assert_ok(&out);

    // 1. Every staged binary exists as a regular non-symlink 0755 file with exact bytes.
    for bin in [
        "kata",
        "kata-control",
        "kata-effects",
        "kata-worker",
        "kata-gateway",
        "kata-provider-firecracker",
        "kata-provider-youki",
        "kata-oci-hook",
        "kata-toolhost",
        "kata-harness",
        "kata-vm-init",
    ] {
        let p = bin_dir.join(bin);
        let meta = std::fs::symlink_metadata(&p)
            .unwrap_or_else(|e| panic!("missing binary {}: {e}", p.display()));
        assert!(
            meta.file_type().is_file(),
            "{} must be a regular file",
            p.display()
        );
        assert_eq!(mode_of(&p), 0o755, "{} mode", p.display());
    }
    for guest in ["kata-toolhost", "kata-harness", "kata-vm-init"] {
        let staged = data_dir.join("provider-src/toolhost").join(guest);
        assert_eq!(mode_of(&staged), 0o755, "{} mode", staged.display());
        assert_eq!(
            std::fs::read(&staged).unwrap(),
            std::fs::read(src.join("provider-src/toolhost").join(guest)).unwrap(),
            "{} bytes must match source",
            staged.display()
        );
    }

    // 2. Owner-only 0700 on config, data, state, identity, and runtime directories.
    for dir in [
        cfg_dir.clone(),
        data_dir.clone(),
        data_dir.join("run"),
        data_dir.join("control"),
        data_dir.join("control/data"),
        data_dir.join("control/identity"),
        data_dir.join("worker"),
        data_dir.join("worker/data"),
        data_dir.join("worker/identity"),
        data_dir.join("worker/providers"),
        data_dir.join("effects"),
        data_dir.join("gateway"),
        data_dir.join("gateway/data"),
        data_dir.join("gateway/identity"),
    ] {
        assert_eq!(
            mode_of(&dir),
            0o700,
            "{} must be owner-only 0700",
            dir.display()
        );
    }

    // 3. Control identity directory stamped with IDENTITY_FORMAT=1 and valid Ed25519 keypair.
    let ident = data_dir.join("control/identity");
    assert_eq!(
        std::fs::read_to_string(ident.join("IDENTITY_FORMAT"))
            .unwrap()
            .trim(),
        "1"
    );
    let key_path = ident.join("control.ed25519.key");
    let pub_path = ident.join("control.ed25519.pub");
    assert_eq!(mode_of(&key_path), 0o600);
    let key_hex = std::fs::read_to_string(&key_path).unwrap();
    let pub_hex = std::fs::read_to_string(&pub_path).unwrap();
    assert_eq!(key_hex.trim().len(), 64);
    assert_eq!(pub_hex.trim().len(), 64);
    assert_eq!(
        std::fs::read_to_string(data_dir.join("worker/control.ed25519.pub")).unwrap(),
        pub_hex
    );

    // 4. kata.toml parses cleanly with kata's real config parser.
    let toml_path = cfg_dir.join("kata.toml");
    assert_eq!(mode_of(&toml_path), 0o600);
    let toml_text = std::fs::read_to_string(&toml_path).unwrap();
    let parsed = kata_types::config::parse_kata_config(&toml_text, &toml_path)
        .unwrap_or_else(|e| panic!("generated kata.toml failed parse: {e}"));
    assert_eq!(parsed.api.bind, "127.0.0.1:8400");

    // 5. Env files are 0600, tokens match across co-located services, worker.env is secret-free.
    for env_name in ["control.env", "worker.env", "effects.env", "gateway.env"] {
        assert_eq!(mode_of(&cfg_dir.join(env_name)), 0o600, "{env_name} mode");
    }
    let cp_ctrl = env_value(&cfg_dir.join("control.env"), "KATA_CONTENT_PLANE_TOKEN").unwrap();
    let cp_work = env_value(&cfg_dir.join("worker.env"), "KATA_CONTENT_PLANE_TOKEN").unwrap();
    assert!(!cp_ctrl.is_empty());
    assert_eq!(cp_ctrl, cp_work);

    let gw_ctrl = env_value(&cfg_dir.join("control.env"), "KATA_GATEWAY_CONTROL_TOKEN").unwrap();
    let gw_gw = env_value(&cfg_dir.join("gateway.env"), "KATA_GATEWAY_CONTROL_TOKEN").unwrap();
    assert!(!gw_ctrl.is_empty());
    assert_eq!(gw_ctrl, gw_gw);

    assert_eq!(
        env_value(&cfg_dir.join("worker.env"), "KATA_NODE_SLOTS").as_deref(),
        Some("4")
    );
    assert_eq!(
        env_value(&cfg_dir.join("worker.env"), "KATA_GATEWAY_URL").as_deref(),
        Some("https://gw.example.com")
    );
    assert_eq!(
        env_value(&cfg_dir.join("worker.env"), "KATA_FIRECRACKER_HARNESS_BIN").as_deref(),
        Some(
            data_dir
                .join("provider-src/toolhost/kata-harness")
                .to_str()
                .unwrap()
        )
    );
    let worker_env_raw = std::fs::read_to_string(cfg_dir.join("worker.env")).unwrap();
    for forbidden in [
        "KATA_GATEWAY_CONTROL_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
    ] {
        assert!(
            !worker_env_raw.contains(forbidden),
            "worker.env must never hold {forbidden}"
        );
    }

    // 6. Hardened systemd unit contents and ordering.
    let unit_names = [
        "kata-capsules.slice",
        "kata-effects.service",
        "kata-gateway.service",
        "kata-control.service",
        "kata-worker.service",
    ];
    let unit_paths: Vec<PathBuf> = unit_names.iter().map(|u| units_dir.join(u)).collect();
    for p in &unit_paths {
        assert_eq!(mode_of(p), 0o644, "{} mode", p.display());
    }

    for hardened_svc in [
        "kata-effects.service",
        "kata-gateway.service",
        "kata-control.service",
    ] {
        let text = std::fs::read_to_string(units_dir.join(hardened_svc)).unwrap();
        for directive in [
            "Type=notify",
            "NotifyAccess=main",
            "KillMode=control-group",
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "ProtectSystem=strict",
            "ReadWritePaths=",
        ] {
            assert!(
                text.contains(directive),
                "{hardened_svc} missing `{directive}`:\n{text}"
            );
        }
    }

    let control_unit = std::fs::read_to_string(units_dir.join("kata-control.service")).unwrap();
    assert!(
        control_unit.contains("After=basic.target kata-effects.service kata-gateway.service"),
        "{control_unit}"
    );
    assert!(
        control_unit.contains("Wants=kata-effects.service kata-gateway.service"),
        "{control_unit}"
    );
    assert!(
        control_unit.contains("Environment=KATA_GATEWAY_URL=https://gw.example.com"),
        "{control_unit}"
    );

    let worker_unit = std::fs::read_to_string(units_dir.join("kata-worker.service")).unwrap();
    assert!(
        worker_unit.contains("After=basic.target kata-control.service"),
        "{worker_unit}"
    );
    assert!(
        worker_unit.contains("Wants=kata-control.service"),
        "{worker_unit}"
    );
    assert!(
        worker_unit.contains(&format!(
            "Environment=KATA_FIRECRACKER_HARNESS_BIN={}",
            data_dir
                .join("provider-src/toolhost/kata-harness")
                .display()
        )),
        "{worker_unit}"
    );
    assert!(
        worker_unit.contains("Environment=KATA_GATEWAY_URL=https://gw.example.com"),
        "{worker_unit}"
    );
    assert!(worker_unit.contains("Slice=kata-capsules.slice"));
    assert!(worker_unit.contains("Delegate=cpu io memory pids"));
    assert!(worker_unit.contains("KillSignal=SIGKILL"));
    assert!(worker_unit.contains("WatchdogSignal=SIGKILL"));

    verify_units_with_systemd_analyze(&unit_paths);
}

#[test]
fn install_idempotent_rerun_preserves_identity_env_config_and_slots_while_refreshing_bins_and_units()
 {
    use std::io::Write as _;

    let tmp = tempfile::tempdir().expect("tempdir");
    let src = create_mock_source_dir(tmp.path(), "v1");
    let bin_dir = tmp.path().join("bin");
    let cfg_dir = tmp.path().join("config");
    let data_dir = tmp.path().join("data");
    let units_dir = tmp.path().join("systemd");

    let base_args = [
        "--mode",
        "user",
        "--no-systemctl",
        "--with-gateway",
        "--source-dir",
        src.to_str().unwrap(),
        "--bin-dir",
        bin_dir.to_str().unwrap(),
        "--config-dir",
        cfg_dir.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--systemd-dir",
        units_dir.to_str().unwrap(),
    ];

    let mut first_args = base_args.to_vec();
    first_args.extend(["--worker-slots", "6"]);
    assert_ok(&run_install(&first_args));

    // Add operator customizations & secrets to config/env files.
    let append = |p: PathBuf, line: &str| {
        let mut f = std::fs::OpenOptions::new().append(true).open(p).unwrap();
        writeln!(f, "{line}").unwrap();
    };
    append(cfg_dir.join("kata.toml"), "# operator-custom-config");
    append(cfg_dir.join("control.env"), "KATA_R2_BUCKET=prod-bucket");
    append(cfg_dir.join("gateway.env"), "ANTHROPIC_API_KEY=sk-secret");
    append(
        cfg_dir.join("effects.env"),
        "KATA_EFFECTS_COMMIT_NAME=Operator",
    );
    append(cfg_dir.join("worker.env"), "# keep-worker-comment");

    // Snapshot raw bytes of every preserved file BEFORE re-install.
    let preserved_paths = [
        data_dir.join("control/identity/IDENTITY_FORMAT"),
        data_dir.join("control/identity/control.ed25519.key"),
        data_dir.join("control/identity/control.ed25519.pub"),
        cfg_dir.join("kata.toml"),
        cfg_dir.join("control.env"),
        cfg_dir.join("worker.env"),
        cfg_dir.join("effects.env"),
        cfg_dir.join("gateway.env"),
    ];
    let snapshots: Vec<(PathBuf, Vec<u8>)> = preserved_paths
        .iter()
        .map(|p| (p.clone(), std::fs::read(p).unwrap()))
        .collect();

    // Update source binaries to v2 and mutate a unit file to confirm refresh.
    let _ = create_mock_source_dir(tmp.path(), "v2");
    std::fs::write(units_dir.join("kata-control.service"), "# stale-unit\n").unwrap();

    // Re-install WITHOUT --worker-slots: preserves slots=6 and 100% of identity/env/config bytes.
    assert_ok(&run_install(&base_args));

    for (path, before_bytes) in &snapshots {
        let after_bytes = std::fs::read(path).unwrap();
        assert_eq!(
            &after_bytes,
            before_bytes,
            "idempotent re-install clobbered {}",
            path.display()
        );
    }
    assert_eq!(
        env_value(&cfg_dir.join("worker.env"), "KATA_NODE_SLOTS").as_deref(),
        Some("6")
    );

    // Binaries and units were refreshed cleanly.
    assert!(
        std::fs::read_to_string(bin_dir.join("kata-control"))
            .unwrap()
            .contains("# v2:kata-control")
    );
    assert!(
        std::fs::read_to_string(data_dir.join("provider-src/toolhost/kata-harness"))
            .unwrap()
            .contains("# v2:guest:kata-harness")
    );
    let refreshed_unit = std::fs::read_to_string(units_dir.join("kata-control.service")).unwrap();
    assert!(!refreshed_unit.contains("# stale-unit"));
    assert!(refreshed_unit.contains("NoNewPrivileges=yes"));

    // Explicit --worker-slots override updates ONLY KATA_NODE_SLOTS while preserving comments/tokens.
    let mut bump_args = base_args.to_vec();
    bump_args.extend(["--worker-slots", "10"]);
    assert_ok(&run_install(&bump_args));
    let worker_env = std::fs::read_to_string(cfg_dir.join("worker.env")).unwrap();
    assert_eq!(
        env_value(&cfg_dir.join("worker.env"), "KATA_NODE_SLOTS").as_deref(),
        Some("10")
    );
    assert!(worker_env.contains("# keep-worker-comment"));
    assert_eq!(mode_of(&cfg_dir.join("worker.env")), 0o600);
}

#[test]
fn install_dry_run_prints_plan_and_touches_zero_files_or_dirs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = create_mock_source_dir(tmp.path(), "dry");
    let target_root = tmp.path().join("untouched");
    let bin_dir = target_root.join("bin");
    let cfg_dir = target_root.join("config");
    let data_dir = target_root.join("data");
    let units_dir = target_root.join("systemd");

    let common = [
        "--mode",
        "user",
        "--dry-run",
        "--with-gateway",
        "--gateway-url",
        "https://gw.example.com",
        "--source-dir",
        src.to_str().unwrap(),
        "--bin-dir",
        bin_dir.to_str().unwrap(),
        "--config-dir",
        cfg_dir.to_str().unwrap(),
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--systemd-dir",
        units_dir.to_str().unwrap(),
    ];

    // 1. Human-readable dry-run plan.
    let text_out = run_install(&common);
    assert_ok(&text_out);
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(stdout.contains("dry-run"), "{stdout}");
    assert!(stdout.contains("kata-control.service"), "{stdout}");
    assert!(stdout.contains("kata-gateway.service"), "{stdout}");
    assert!(stdout.contains("systemctl --user restart"), "{stdout}");
    assert!(
        !target_root.exists(),
        "--dry-run (text) must create ZERO files or dirs, found {}",
        target_root.display()
    );

    // 2. JSON dry-run plan.
    let mut json_args = common.to_vec();
    json_args.push("--json");
    let json_out = run_install(&json_args);
    assert_ok(&json_out);
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("valid JSON plan");
    assert_eq!(parsed["dry_run"], Value::Bool(true));
    assert_eq!(parsed["mode"], Value::String("user".to_owned()));
    assert_eq!(
        parsed["gateway_url"],
        Value::String("https://gw.example.com".to_owned())
    );
    let bin_names: Vec<&str> = parsed["binaries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["name"].as_str().unwrap())
        .collect();
    for expected in [
        "kata-control",
        "kata-worker",
        "kata-effects",
        "kata-gateway",
        "provider-src/toolhost/kata-toolhost",
        "provider-src/toolhost/kata-harness",
        "provider-src/toolhost/kata-vm-init",
    ] {
        assert!(
            bin_names.contains(&expected),
            "JSON dry-run plan missing `{expected}`: {bin_names:?}"
        );
    }
    assert!(
        !target_root.exists(),
        "--dry-run (--json) must create ZERO files or dirs"
    );
}

#[test]
fn install_refuses_missing_binaries_symlinks_loose_identity_dir_and_invalid_gateway_url() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Missing required host binary names exact missing binary and writes nothing.
    {
        let sub = tmp.path().join("missing-host");
        let src = create_mock_source_dir(&sub, "v1");
        std::fs::remove_file(src.join("kata-worker")).unwrap();
        let out_root = sub.join("out");
        let out = run_install(&[
            "--mode",
            "user",
            "--no-systemctl",
            "--source-dir",
            src.to_str().unwrap(),
            "--bin-dir",
            out_root.join("bin").to_str().unwrap(),
            "--config-dir",
            out_root.join("cfg").to_str().unwrap(),
            "--data-dir",
            out_root.join("data").to_str().unwrap(),
            "--systemd-dir",
            out_root.join("units").to_str().unwrap(),
        ]);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("kata-worker"), "{stderr}");
        assert!(!out_root.exists());
    }

    // 2. Missing required guest binary (`kata-harness`) fails closed naming exact binary.
    {
        let sub = tmp.path().join("missing-harness");
        let src = create_mock_source_dir(&sub, "v1");
        std::fs::remove_file(src.join("provider-src/toolhost/kata-harness")).unwrap();
        let out_root = sub.join("out");
        let out = run_install(&[
            "--mode",
            "user",
            "--no-systemctl",
            "--source-dir",
            src.to_str().unwrap(),
            "--bin-dir",
            out_root.join("bin").to_str().unwrap(),
            "--config-dir",
            out_root.join("cfg").to_str().unwrap(),
            "--data-dir",
            out_root.join("data").to_str().unwrap(),
            "--systemd-dir",
            out_root.join("units").to_str().unwrap(),
        ]);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("kata-harness"), "{stderr}");
        assert!(!out_root.exists());
    }

    // 3. Symlinked --config-dir and symlinked --systemd-dir refused fail-closed.
    {
        let sub = tmp.path().join("symlinks");
        let src = create_mock_source_dir(&sub, "v1");
        let real_cfg = sub.join("real-cfg");
        let real_units = sub.join("real-units");
        std::fs::create_dir_all(&real_cfg).unwrap();
        std::fs::create_dir_all(&real_units).unwrap();
        std::fs::set_permissions(&real_cfg, std::fs::Permissions::from_mode(0o700)).unwrap();

        let sym_cfg = sub.join("sym-cfg");
        let sym_units = sub.join("sym-units");
        std::os::unix::fs::symlink(&real_cfg, &sym_cfg).unwrap();
        std::os::unix::fs::symlink(&real_units, &sym_units).unwrap();

        let out_cfg = run_install(&[
            "--mode",
            "user",
            "--no-systemctl",
            "--source-dir",
            src.to_str().unwrap(),
            "--bin-dir",
            sub.join("b1").to_str().unwrap(),
            "--config-dir",
            sym_cfg.to_str().unwrap(),
            "--data-dir",
            sub.join("d1").to_str().unwrap(),
            "--systemd-dir",
            sub.join("u1").to_str().unwrap(),
        ]);
        assert!(!out_cfg.status.success());
        assert!(
            String::from_utf8_lossy(&out_cfg.stderr).contains("symlink"),
            "{}",
            String::from_utf8_lossy(&out_cfg.stderr)
        );
        assert!(std::fs::read_dir(&real_cfg).unwrap().next().is_none());

        let out_units = run_install(&[
            "--mode",
            "user",
            "--no-systemctl",
            "--source-dir",
            src.to_str().unwrap(),
            "--bin-dir",
            sub.join("b2").to_str().unwrap(),
            "--config-dir",
            sub.join("c2").to_str().unwrap(),
            "--data-dir",
            sub.join("d2").to_str().unwrap(),
            "--systemd-dir",
            sym_units.to_str().unwrap(),
        ]);
        assert!(!out_units.status.success());
        assert!(
            String::from_utf8_lossy(&out_units.stderr).contains("symlink"),
            "{}",
            String::from_utf8_lossy(&out_units.stderr)
        );
        assert!(std::fs::read_dir(&real_units).unwrap().next().is_none());
    }

    // 4. Loose 0755 pre-existing identity directory refused without silently chmodding it.
    {
        let sub = tmp.path().join("loose-identity");
        let src = create_mock_source_dir(&sub, "v1");
        let data_dir = sub.join("data");
        let ctrl_dir = data_dir.join("control");
        let ident_dir = ctrl_dir.join("identity");
        std::fs::create_dir_all(&ident_dir).unwrap();
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ctrl_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ident_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let out = run_install(&[
            "--mode",
            "user",
            "--no-systemctl",
            "--source-dir",
            src.to_str().unwrap(),
            "--bin-dir",
            sub.join("bin").to_str().unwrap(),
            "--config-dir",
            sub.join("cfg").to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--systemd-dir",
            sub.join("units").to_str().unwrap(),
        ]);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("0755") && stderr.contains("0700"),
            "expected mode refusal naming 0755 and 0700, got:\n{stderr}"
        );
        assert_eq!(
            mode_of(&ident_dir),
            0o755,
            "refused install must not silently weaken or mutate identity dir mode"
        );
    }

    // 4b. Loose 0644 pre-existing env file, symlinked target binary, and missing kata-gateway
    //     when --with-gateway is set are all refused fail-closed.
    {
        let sub = tmp.path().join("loose-env-and-symbin");
        let src = create_mock_source_dir(&sub, "v1");
        let cfg = sub.join("cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o700)).unwrap();
        let loose_env = cfg.join("control.env");
        std::fs::write(&loose_env, "KATA_CONTENT_PLANE_TOKEN=abc\n").unwrap();
        std::fs::set_permissions(&loose_env, std::fs::Permissions::from_mode(0o644)).unwrap();

        let out_env = run_install(&[
            "--mode",
            "user",
            "--no-systemctl",
            "--source-dir",
            src.to_str().unwrap(),
            "--bin-dir",
            sub.join("b1").to_str().unwrap(),
            "--config-dir",
            cfg.to_str().unwrap(),
            "--data-dir",
            sub.join("d1").to_str().unwrap(),
            "--systemd-dir",
            sub.join("u1").to_str().unwrap(),
        ]);
        assert!(!out_env.status.success());
        let stderr = String::from_utf8_lossy(&out_env.stderr);
        assert!(
            stderr.contains("0644") && stderr.contains("0600"),
            "{stderr}"
        );

        let bin_dir = sub.join("b2");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::os::unix::fs::symlink(src.join("kata-control"), bin_dir.join("kata-control")).unwrap();
        let out_sym = run_install(&[
            "--mode",
            "user",
            "--no-systemctl",
            "--source-dir",
            src.to_str().unwrap(),
            "--bin-dir",
            bin_dir.to_str().unwrap(),
            "--config-dir",
            sub.join("c2").to_str().unwrap(),
            "--data-dir",
            sub.join("d2").to_str().unwrap(),
            "--systemd-dir",
            sub.join("u2").to_str().unwrap(),
        ]);
        assert!(!out_sym.status.success());
        assert!(
            String::from_utf8_lossy(&out_sym.stderr).contains("symlink"),
            "{}",
            String::from_utf8_lossy(&out_sym.stderr)
        );

        std::fs::remove_file(src.join("kata-gateway")).unwrap();
        let out_gw = run_install(&[
            "--mode",
            "user",
            "--no-systemctl",
            "--with-gateway",
            "--source-dir",
            src.to_str().unwrap(),
            "--bin-dir",
            sub.join("b3").to_str().unwrap(),
            "--config-dir",
            sub.join("c3").to_str().unwrap(),
            "--data-dir",
            sub.join("d3").to_str().unwrap(),
            "--systemd-dir",
            sub.join("u3").to_str().unwrap(),
        ]);
        assert!(!out_gw.status.success());
        assert!(
            String::from_utf8_lossy(&out_gw.stderr).contains("kata-gateway"),
            "{}",
            String::from_utf8_lossy(&out_gw.stderr)
        );
    }

    // 5. Invalid --gateway-url and --worker-slots 0 refused before creating any target dir.
    {
        let sub = tmp.path().join("bad-args");
        let src = create_mock_source_dir(&sub, "v1");
        for bad_url in [
            "not-a-url",
            "ftp://gw.example.com",
            "https://user:pass@gw.example.com",
            "https://gw.example.com:0",
            "https://gw.example.com\nEVIL=1",
        ] {
            let out_root = sub.join("out-url");
            let out = run_install(&[
                "--mode",
                "user",
                "--no-systemctl",
                "--gateway-url",
                bad_url,
                "--source-dir",
                src.to_str().unwrap(),
                "--bin-dir",
                out_root.join("bin").to_str().unwrap(),
                "--config-dir",
                out_root.join("cfg").to_str().unwrap(),
                "--data-dir",
                out_root.join("data").to_str().unwrap(),
                "--systemd-dir",
                out_root.join("units").to_str().unwrap(),
            ]);
            assert!(!out.status.success(), "bad URL `{bad_url}` was accepted");
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("--gateway-url"),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(!out_root.exists());
        }

        let out_slots = run_install(&[
            "--mode",
            "user",
            "--no-systemctl",
            "--worker-slots",
            "0",
            "--source-dir",
            src.to_str().unwrap(),
            "--bin-dir",
            sub.join("out-s/bin").to_str().unwrap(),
            "--config-dir",
            sub.join("out-s/cfg").to_str().unwrap(),
            "--data-dir",
            sub.join("out-s/data").to_str().unwrap(),
            "--systemd-dir",
            sub.join("out-s/units").to_str().unwrap(),
        ]);
        assert!(!out_slots.status.success());
        assert!(!sub.join("out-s").exists());
    }
}

#[test]
fn install_system_mode_units_and_systemctl_activation_order() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = create_mock_source_dir(tmp.path(), "sys");

    // 1. System mode (--no-systemctl) renders dedicated system users + ProtectHome=yes.
    let sys_root = tmp.path().join("sys");
    let sys_out = run_install(&[
        "--mode",
        "system",
        "--no-systemctl",
        "--source-dir",
        src.to_str().unwrap(),
        "--bin-dir",
        sys_root.join("bin").to_str().unwrap(),
        "--config-dir",
        sys_root.join("etc").to_str().unwrap(),
        "--data-dir",
        sys_root.join("var").to_str().unwrap(),
        "--systemd-dir",
        sys_root.join("units").to_str().unwrap(),
    ]);
    assert_ok(&sys_out);

    let ctrl_unit = std::fs::read_to_string(sys_root.join("units/kata-control.service")).unwrap();
    assert!(ctrl_unit.contains("User=kata-control"));
    assert!(ctrl_unit.contains("ProtectHome=yes"));
    assert!(ctrl_unit.contains("NoNewPrivileges=yes"));
    assert!(ctrl_unit.contains("PrivateTmp=yes"));
    assert!(ctrl_unit.contains("ProtectSystem=strict"));
    assert!(ctrl_unit.contains("WantedBy=multi-user.target"));
    assert!(!sys_root.join("units/kata-gateway.service").exists());

    let worker_unit = std::fs::read_to_string(sys_root.join("units/kata-worker.service")).unwrap();
    assert!(worker_unit.contains("User=kata-node"));
    assert!(worker_unit.contains("KATA_FIRECRACKER_HARNESS_BIN="));

    verify_units_with_systemd_analyze(&[
        sys_root.join("units/kata-capsules.slice"),
        sys_root.join("units/kata-effects.service"),
        sys_root.join("units/kata-control.service"),
        sys_root.join("units/kata-worker.service"),
    ]);

    // 2. Fake systemctl verifies exact daemon-reload -> enable -> restart dependency order.
    let stub_dir = tmp.path().join("stub-bin");
    std::fs::create_dir_all(&stub_dir).unwrap();
    let log_path = tmp.path().join("systemctl.log");
    let bash = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|d| d.join("bash"))
        .find(|p| p.is_file())
        .expect("bash on PATH");
    write_mock_executable(
        &stub_dir.join("systemctl"),
        &format!(
            "#!{}\nprintf '%s\\n' \"$*\" >> '{}'\n",
            bash.display(),
            log_path.display()
        ),
    );
    let path_env = std::env::join_paths(std::iter::once(stub_dir).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();
    let u_root = tmp.path().join("user-act");
    let act_out = Command::new(control_bin())
        .args([
            "install",
            "--mode",
            "user",
            "--source-dir",
            src.to_str().unwrap(),
            "--bin-dir",
            u_root.join("bin").to_str().unwrap(),
            "--config-dir",
            u_root.join("cfg").to_str().unwrap(),
            "--data-dir",
            u_root.join("data").to_str().unwrap(),
            "--systemd-dir",
            u_root.join("units").to_str().unwrap(),
        ])
        .env("PATH", path_env)
        .output()
        .expect("spawn kata-control install with fake systemctl");
    assert_ok(&act_out);

    let trace = std::fs::read_to_string(&log_path).expect("read systemctl trace");
    assert_eq!(
        trace,
        "--user daemon-reload\n\
         --user enable kata-effects.service kata-control.service kata-worker.service\n\
         --user restart kata-effects.service kata-control.service kata-worker.service\n"
    );
}
