//! Spawned-CLI end-to-end tests for `kata-control install` (ADR 0003 §10 Stage R).
//!
//! Verifies every invariant from outside kata (filesystem metadata, octal modes,
//! raw file bytes, `parse_kata_config`, fake `systemctl` invocation trace,
//! `provider.env` + by-hash provider provisioning, static-ELF guest enforcement,
//! and `systemd-analyze verify` when present on the host).

#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn control_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_kata-control"))
}

fn bash_path() -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|d| d.join("bash"))
        .find(|p| p.is_file())
        .expect("bash on PATH")
}

fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("lstat {}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o7777
}

fn write_mock_executable_bytes(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn write_mock_executable(path: &Path, content: &str) {
    write_mock_executable_bytes(path, content.as_bytes());
}

/// Build a valid static ELF64 binary (1 `PT_LOAD` program header, zero `PT_INTERP`)
/// carrying `marker` bytes in its payload so byte-preservation and refresh tests
/// can distinguish versions.
fn static_elf64_with_marker(marker: &str) -> Vec<u8> {
    let mut buf = vec![0u8; 64 + 56];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
    buf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    buf.extend_from_slice(marker.as_bytes());
    buf
}

/// Find a tiny dynamically-linked system ELF (e.g. `/bin/true` or `/usr/bin/env`)
/// for fast dynamic-ELF refusal tests, falling back to `kata-control`.
fn real_dynamic_elf() -> PathBuf {
    for candidate in ["/bin/true", "/usr/bin/true", "/usr/bin/env"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return p.to_path_buf();
        }
    }
    control_bin()
}

/// Populate a complete mock `--source-dir` containing host binaries (with a mock
/// `kata-worker` enforcing the `sandbox install-external-provider --name youki`
/// exact 2-file `toolhost/` contract), required OCI provider binaries, and valid
/// static-ELF64 guest binaries under `provider-src/toolhost/`.
fn create_mock_source_dir(root: &Path, tag: &str) -> PathBuf {
    let src = root.join("src");
    std::fs::create_dir_all(src.join("provider-src/toolhost")).unwrap();
    let bash = bash_path();

    for bin in [
        "kata",
        "kata-control",
        "kata-effects",
        "kata-gateway",
        "kata-provider-firecracker",
    ] {
        write_mock_executable(
            &src.join(bin),
            &format!("#!{}\n# {tag}:{bin}\n", bash.display()),
        );
    }

    let worker_script = format!(
        "#!{}\n\
         # {tag}:kata-worker\n\
         if [[ \"${{1:-}}\" == \"sandbox\" && \"${{2:-}}\" == \"install-external-provider\" ]]; then\n\
           stage=\"${{!#}}\"\n\
           [[ -x \"$stage/kata-provider-youki\" && -x \"$stage/kata-oci-hook\" ]] || exit 3\n\
           [[ -x \"$stage/toolhost/kata-toolhost\" && -x \"$stage/toolhost/kata-harness\" ]] || exit 4\n\
           [[ ! -e \"$stage/toolhost/kata-vm-init\" ]] || exit 5\n\
           mkdir -p \"$KATA_EXTERNAL_PROVIDER_STORE/mock-entry\"\n\
           cp -R \"$stage/.\" \"$KATA_EXTERNAL_PROVIDER_STORE/mock-entry/\"\n\
           printf 'export KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS=store:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\n'\n\
           exit 0\n\
         fi\n\
         exit 0\n",
        bash.display()
    );
    write_mock_executable(&src.join("kata-worker"), &worker_script);

    for bin in ["kata-provider-youki", "kata-oci-hook"] {
        write_mock_executable(
            &src.join("provider-src").join(bin),
            &format!("#!{}\n# {tag}:provider:{bin}\n", bash.display()),
        );
    }
    for guest in ["kata-toolhost", "kata-harness", "kata-vm-init"] {
        write_mock_executable_bytes(
            &src.join("provider-src/toolhost").join(guest),
            &static_elf64_with_marker(&format!("{tag}:guest:{guest}")),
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
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();

    let out = run_install(&[
        "--mode",
        "user",
        "--no-systemctl",
        "--with-gateway",
        "--gateway-url",
        "https://gw.example.com",
        "--worker-slots",
        "4",
        "--repo",
        repo_dir.to_str().unwrap(),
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

    // 1. Every staged binary exists as a regular non-symlink 0755 file.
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

    // 2. Owner-only 0700 on config, data, state, identity, provider-src, and runtime directories.
    for dir in [
        cfg_dir.clone(),
        data_dir.clone(),
        data_dir.join("provider-src"),
        data_dir.join("provider-src/toolhost"),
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
    assert_eq!(std::fs::read_to_string(&key_path).unwrap().trim().len(), 64);
    let pub_hex = std::fs::read_to_string(&pub_path).unwrap();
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

    // 5. Provider provisioned into worker/providers + 0600 worker/provider.env written.
    let provider_env = data_dir.join("worker/provider.env");
    assert_eq!(mode_of(&provider_env), 0o600);
    assert_eq!(
        env_value(&provider_env, "KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS").as_deref(),
        Some("store:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    assert!(
        data_dir
            .join("worker/providers/mock-entry/toolhost/kata-harness")
            .is_file()
    );
    assert!(
        !data_dir
            .join("worker/providers/mock-entry/toolhost/kata-vm-init")
            .exists(),
        "youki provider entry toolhost/ must contain exact 2-file set without kata-vm-init"
    );

    // 6. Env files are 0600, tokens match across services, --repo wired, worker.env secret-free.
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
        env_value(&cfg_dir.join("effects.env"), "KATA_EFFECTS_REPO").as_deref(),
        Some(repo_dir.to_str().unwrap())
    );
    assert_eq!(
        env_value(&cfg_dir.join("worker.env"), "KATA_NODE_SLOTS").as_deref(),
        Some("4")
    );
    assert_eq!(
        env_value(&cfg_dir.join("worker.env"), "KATA_GATEWAY_URL").as_deref(),
        Some("https://gw.example.com")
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

    // 7. Hardened systemd unit contents, quoted directives, and ordering.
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

    let effects_unit = std::fs::read_to_string(units_dir.join("kata-effects.service")).unwrap();
    assert!(
        effects_unit.contains(&format!("\"{}\"", repo_dir.display())),
        "kata-effects.service ReadWritePaths must include --repo:\n{effects_unit}"
    );

    let control_unit = std::fs::read_to_string(units_dir.join("kata-control.service")).unwrap();
    assert!(control_unit.contains("After=basic.target kata-effects.service kata-gateway.service"));
    assert!(control_unit.contains("Wants=kata-effects.service kata-gateway.service"));
    assert!(control_unit.contains("Environment=\"KATA_GATEWAY_URL=https://gw.example.com\""));

    let worker_unit = std::fs::read_to_string(units_dir.join("kata-worker.service")).unwrap();
    assert!(worker_unit.contains("After=basic.target kata-control.service"));
    assert!(worker_unit.contains("Wants=kata-control.service"));
    assert!(worker_unit.contains(&format!(
        "Environment=\"KATA_FIRECRACKER_HARNESS_BIN={}\"",
        data_dir.join("provider-src/toolhost/kata-harness").display()
    )));
    assert!(worker_unit.contains("Environment=\"KATA_GATEWAY_URL=https://gw.example.com\""));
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
    let harness_bytes = std::fs::read(data_dir.join("provider-src/toolhost/kata-harness")).unwrap();
    assert!(
        harness_bytes.ends_with(b"v2:guest:kata-harness"),
        "kata-harness was not refreshed to v2"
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

    let text_out = run_install(&common);
    assert_ok(&text_out);
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(stdout.contains("dry-run"), "{stdout}");
    assert!(stdout.contains("kata-control.service"), "{stdout}");
    assert!(stdout.contains("kata-gateway.service"), "{stdout}");
    assert!(stdout.contains("provider.env"), "{stdout}");
    assert!(stdout.contains("systemctl --user restart"), "{stdout}");
    assert!(!target_root.exists());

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
        "provider-src/kata-provider-youki",
        "provider-src/kata-oci-hook",
        "provider-src/toolhost/kata-toolhost",
        "provider-src/toolhost/kata-harness",
        "provider-src/toolhost/kata-vm-init",
    ] {
        assert!(
            bin_names.contains(&expected),
            "JSON dry-run plan missing `{expected}`: {bin_names:?}"
        );
    }
    assert!(!target_root.exists());
}

#[test]
fn install_refuses_missing_binaries_symlinks_loose_dirs_and_invalid_gateway_url() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Missing required host/guest/provider binaries fail closed naming the exact binary.
    for (label, rel_path, extra_flag) in [
        ("kata-worker", "kata-worker", None),
        ("kata-harness", "provider-src/toolhost/kata-harness", None),
        (
            "kata-provider-youki",
            "provider-src/kata-provider-youki",
            None,
        ),
        ("kata-oci-hook", "provider-src/kata-oci-hook", None),
        ("kata-gateway", "kata-gateway", Some("--with-gateway")),
    ] {
        let sub = tmp.path().join(format!("missing-{label}"));
        let src = create_mock_source_dir(&sub, "v1");
        std::fs::remove_file(src.join(rel_path)).unwrap();
        let out_root = sub.join("out");
        let b = out_root.join("bin");
        let c = out_root.join("cfg");
        let d = out_root.join("data");
        let u = out_root.join("units");
        let mut args = vec![
            "--mode",
            "user",
            "--no-systemctl",
            "--source-dir",
            src.to_str().unwrap(),
            "--bin-dir",
            b.to_str().unwrap(),
            "--config-dir",
            c.to_str().unwrap(),
            "--data-dir",
            d.to_str().unwrap(),
            "--systemd-dir",
            u.to_str().unwrap(),
        ];
        if let Some(flag) = extra_flag {
            args.push(flag);
        }
        let out = run_install(&args);
        assert!(!out.status.success(), "missing `{label}` was accepted");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(label), "{stderr}");
        assert!(!out_root.exists());
    }

    // 2. Symlinked --config-dir, --systemd-dir, and target binary refused fail-closed.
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
        assert!(String::from_utf8_lossy(&out_cfg.stderr).contains("symlink"));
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
        assert!(String::from_utf8_lossy(&out_units.stderr).contains("symlink"));
        assert!(std::fs::read_dir(&real_units).unwrap().next().is_none());

        let bin_dir = sub.join("b3");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::os::unix::fs::symlink(src.join("kata-control"), bin_dir.join("kata-control")).unwrap();
        let out_sym_bin = run_install(&[
            "--mode",
            "user",
            "--no-systemctl",
            "--source-dir",
            src.to_str().unwrap(),
            "--bin-dir",
            bin_dir.to_str().unwrap(),
            "--config-dir",
            sub.join("c3").to_str().unwrap(),
            "--data-dir",
            sub.join("d3").to_str().unwrap(),
            "--systemd-dir",
            sub.join("u3").to_str().unwrap(),
        ]);
        assert!(!out_sym_bin.status.success());
        assert!(String::from_utf8_lossy(&out_sym_bin.stderr).contains("symlink"));
    }

    // 3. Loose 0755 pre-existing identity dir, loose 0644 control.env, and loose 0644 provider.env refused.
    {
        let sub = tmp.path().join("loose-perms");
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
            "{stderr}"
        );
        assert_eq!(mode_of(&ident_dir), 0o755);

        // Fix identity dir, plant loose 0644 provider.env -> refused.
        std::fs::set_permissions(&ident_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let worker_dir = data_dir.join("worker");
        std::fs::create_dir_all(&worker_dir).unwrap();
        std::fs::set_permissions(&worker_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let loose_prov = worker_dir.join("provider.env");
        std::fs::write(&loose_prov, "KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS=x\n").unwrap();
        std::fs::set_permissions(&loose_prov, std::fs::Permissions::from_mode(0o644)).unwrap();

        let out_prov = run_install(&[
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
        assert!(!out_prov.status.success());
        let stderr = String::from_utf8_lossy(&out_prov.stderr);
        assert!(
            stderr.contains("0644") && stderr.contains("0600"),
            "{stderr}"
        );
    }

    // 4. Invalid --gateway-url and --worker-slots 0 refused before creating any target dir.
    {
        let sub = tmp.path().join("bad-args");
        let src = create_mock_source_dir(&sub, "v1");
        for bad_url in [
            "not-a-url",
            "ftp://gw.example.com",
            "http://a:b:80",
            "https://user:pass@gw.example.com",
            "https://gw.example.com:0",
            "https://gw.example.com/a\"b",
            "https://gw.example.com/a\\b",
            "https://gw.example.com/%h",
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
fn install_refuses_dynamic_guest_elf_path_injection_and_unnormalized_loose_dir() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Dynamically-linked ELF at provider-src/toolhost/kata-harness is refused.
    {
        let sub = tmp.path().join("dyn-elf");
        let src = create_mock_source_dir(&sub, "v1");
        std::fs::copy(
            real_dynamic_elf(),
            src.join("provider-src/toolhost/kata-harness"),
        )
        .unwrap();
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
        assert!(
            stderr.contains("PT_INTERP") && stderr.contains("dynamically linked"),
            "expected dynamic ELF PT_INTERP refusal, got:\n{stderr}"
        );
        assert!(!out_root.exists());
    }

    // 2. Missing provider-src/toolhost/kata-harness must NOT fall back to flat source_dir/kata-harness.
    {
        let sub = tmp.path().join("no-flat-fallback");
        let src = create_mock_source_dir(&sub, "v1");
        std::fs::remove_file(src.join("provider-src/toolhost/kata-harness")).unwrap();
        write_mock_executable_bytes(
            &src.join("kata-harness"),
            &static_elf64_with_marker("flat-trap"),
        );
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
        assert!(!out_root.exists());
    }

    // 3. Systemd directive / argument injection characters in path args refused.
    {
        let sub = tmp.path().join("injection");
        let src = create_mock_source_dir(&sub, "v1");
        for bad_dir in [
            sub.join("with space"),
            sub.join("with\"quote"),
            sub.join("with\\slash"),
            sub.join("with;semi"),
            sub.join("with$var"),
            sub.join("with%spec"),
        ] {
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
                bad_dir.to_str().unwrap(),
                "--systemd-dir",
                sub.join("units").to_str().unwrap(),
            ]);
            assert!(
                !out.status.success(),
                "unsafe path `{}` was accepted",
                bad_dir.display()
            );
        }
    }

    // 4. Unnormalized path collapsing onto a pre-existing loose 0755 dir refused (live & --dry-run).
    {
        let sub = tmp.path().join("unnorm-loose");
        let src = create_mock_source_dir(&sub, "v1");
        let loose = sub.join("loose-data");
        std::fs::create_dir_all(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sneaky = loose.join("ghost").join("..");
        let bin_p = sub.join("bin");
        let cfg_p = sub.join("cfg");
        let units_p = sub.join("units");

        for extra in [&["--dry-run"][..], &[][..]] {
            let mut args = vec![
                "--mode",
                "user",
                "--no-systemctl",
                "--source-dir",
                src.to_str().unwrap(),
                "--bin-dir",
                bin_p.to_str().unwrap(),
                "--config-dir",
                cfg_p.to_str().unwrap(),
                "--data-dir",
                sneaky.to_str().unwrap(),
                "--systemd-dir",
                units_p.to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            let out = run_install(&args);
            assert!(
                !out.status.success(),
                "unnormalized loose 0755 dir accepted (extra={extra:?})"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("0755") && stderr.contains("0700"),
                "{stderr}"
            );
            assert!(!loose.join("ghost").exists());
        }
    }
}

#[test]
fn install_system_mode_units_and_systemctl_activation_order() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = create_mock_source_dir(tmp.path(), "sys");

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

    // Fake systemctl verifies exact daemon-reload -> enable -> restart dependency order.
    let stub_dir = tmp.path().join("stub-bin");
    std::fs::create_dir_all(&stub_dir).unwrap();
    let log_path = tmp.path().join("systemctl.log");
    write_mock_executable(
        &stub_dir.join("systemctl"),
        &format!(
            "#!{}\nprintf '%s\\n' \"$*\" >> '{}'\n",
            bash_path().display(),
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
