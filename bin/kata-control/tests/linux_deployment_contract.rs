//! Contract guard holding standard Linux systemd deployment units
//! (`deploy/systemd/{system,user}/*`), `deploy/install-linux.sh`, and NixOS
//! service modules aligned with the real daemon CLI/env contracts, `sd_notify`
//! supervision, cgroup v2 delegation, and worker secret isolation.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonicalize workspace root")
}

/// The `bash` on `PATH`: mock shebangs name it absolutely, so they run on hosts and
/// inside hermetic Nix/OCI containers that have no `/usr/bin/env`.
fn bash_path() -> PathBuf {
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .map(|dir| dir.join("bash"))
        .find(|candidate| candidate.is_file())
        .expect("bash on PATH")
}

const MOCK_BINS: [&str; 7] = [
    "kata",
    "kata-control",
    "kata-worker",
    "kata-effects",
    "kata-gateway",
    "kata-toolhost",
    "kata-harness",
];

/// Writes mock kata binaries (`kata-control keygen` mints a fixed keypair) into
/// `<dir>/src-bin` and returns that directory.
fn write_mock_bins(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let mock_bin = dir.join("src-bin");
    std::fs::create_dir_all(&mock_bin).unwrap();
    let body = format!(
        "#!{}\n\
         if [[ \"${{1:-}}\" == \"keygen\" && \"${{2:-}}\" == \"--out-dir\" ]]; then\n\
           mkdir -p \"$3\"\n\
           printf '1\\n' > \"$3/IDENTITY_FORMAT\"\n\
           printf '0000000000000000000000000000000000000000000000000000000000000000\\n' > \"$3/control.ed25519.key\"\n\
           printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\n' > \"$3/control.ed25519.pub\"\n\
           printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\n'\n\
         fi\n",
        bash_path().display()
    );
    for bin in MOCK_BINS {
        let p = mock_bin.join(bin);
        std::fs::write(&p, &body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    mock_bin
}

/// Runs `bash deploy/install-linux.sh` with ARGS under a scrubbed environment
/// (HOME pinned to `home`, no caller XDG dirs or gateway token).
fn run_installer(home: &Path, args: &[&str]) -> Output {
    Command::new("bash")
        .arg(workspace_root().join("deploy/install-linux.sh"))
        .args(args)
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("KATA_GATEWAY_CONTROL_TOKEN")
        .output()
        .expect("run deploy/install-linux.sh")
}

fn assert_success(out: &Output) {
    assert!(
        out.status.success(),
        "install-linux.sh failed (status={}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// Every `KEY=VALUE` line of an env file, read straight off the filesystem.
fn read_env(path: &Path) -> Vec<(String, String)> {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

fn env_value(path: &Path, key: &str) -> Option<String> {
    read_env(path)
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// The `[Unit]` dependency directive VALUES (`After=`, `Wants=`, `Requires=`) of a unit file.
fn unit_directive(text: &str, key: &str) -> Vec<String> {
    let prefix = format!("{key}=");
    text.lines()
        .filter_map(|l| l.strip_prefix(&prefix))
        .flat_map(|v| v.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
        .collect()
}

/// Extract every `KATA_*` env var assigned (`KATA_FOO=...`) inside a text blob.
fn extract_kata_env_assignments(text: &str) -> BTreeSet<String> {
    let mut vars = BTreeSet::new();
    let bytes = text.as_bytes();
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
                vars.insert(text[i..j].to_owned());
            }
            i = j;
        } else {
            i += 1;
        }
    }
    vars
}

/// Extract every `KATA_*` env var identifier mentioned in a set of Rust source files.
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
fn every_installer_and_systemd_env_var_is_read_by_a_real_daemon() {
    let root = workspace_root();
    let all_daemon_sources = [
        "bin/kata-control/src/main.rs",
        "bin/kata-effects/src/main.rs",
        "bin/kata-gateway/src/main.rs",
        "bin/kata-worker/src/main.rs",
        "crates/worker/src/execution_route.rs",
        "crates/worker/src/provider_store.rs",
        "crates/program/src/library.rs",
    ];
    let consumed = extract_rust_kata_env_reads(&all_daemon_sources);

    let installer_src = std::fs::read_to_string(root.join("deploy/install-linux.sh"))
        .expect("read deploy/install-linux.sh");
    let assigned = extract_kata_env_assignments(&installer_src);
    assert!(
        !assigned.is_empty(),
        "deploy/install-linux.sh must emit KATA_* env vars for the four daemons"
    );
    let dead: Vec<_> = assigned.difference(&consumed).cloned().collect();
    assert!(
        dead.is_empty(),
        "deploy/install-linux.sh writes KATA_* env var(s) never read by any daemon: {dead:?}"
    );
}

#[test]
fn all_four_systemd_services_use_sd_notify_control_group_kill_and_hardening() {
    let root = workspace_root();

    for mode in ["system", "user"] {
        let slice_path = root.join(format!("deploy/systemd/{mode}/kata-capsules.slice"));
        let slice = std::fs::read_to_string(&slice_path)
            .unwrap_or_else(|e| panic!("read {}: {e}", slice_path.display()));
        for req in [
            "[Slice]",
            "CPUAccounting=yes",
            "MemoryAccounting=yes",
            "IOAccounting=yes",
            "TasksAccounting=yes",
        ] {
            assert!(
                slice.contains(req),
                "{} missing `{req}`",
                slice_path.display()
            );
        }

        for svc in [
            "kata-control.service",
            "kata-effects.service",
            "kata-gateway.service",
            "kata-worker.service",
        ] {
            let path = root.join(format!("deploy/systemd/{mode}/{svc}"));
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            for req in [
                "Type=notify",
                "NotifyAccess=main",
                "WatchdogSec=",
                "KillMode=control-group",
                "LimitNOFILE=65536",
            ] {
                assert!(text.contains(req), "{} missing `{req}`", path.display());
            }
            if mode == "system" && svc != "kata-worker.service" {
                for hard in [
                    "NoNewPrivileges=yes",
                    "PrivateTmp=yes",
                    "ProtectSystem=strict",
                    "ProtectHome=yes",
                    "StateDirectoryMode=0700",
                ] {
                    assert!(text.contains(hard), "{} missing `{hard}`", path.display());
                }
            }
        }

        let worker_path = root.join(format!("deploy/systemd/{mode}/kata-worker.service"));
        let worker = std::fs::read_to_string(&worker_path).expect("read kata-worker.service");
        for req in [
            "Slice=kata-capsules.slice",
            "Delegate=cpu io memory pids",
            "KillSignal=SIGKILL",
            "WatchdogSec=10s",
            "WatchdogSignal=SIGKILL",
        ] {
            assert!(
                worker.contains(req),
                "{} missing `{req}`",
                worker_path.display()
            );
        }
        for forbidden in [
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "KATA_GATEWAY_CONTROL_TOKEN",
            "KATA_R2_SECRET_ACCESS_KEY",
        ] {
            assert!(
                !worker.contains(forbidden),
                "{} must never reference secret `{forbidden}`",
                worker_path.display()
            );
        }
    }

    // All four NixOS modules must also declare Type = "notify" and KillMode = "control-group".
    for nix_mod in [
        "nix/modules/kata-control.nix",
        "nix/modules/kata-effects.nix",
        "nix/modules/kata-gateway.nix",
        "nix/modules/kata-node.nix",
    ] {
        let text = std::fs::read_to_string(root.join(nix_mod))
            .unwrap_or_else(|e| panic!("{nix_mod}: {e}"));
        assert!(
            text.contains("Type = \"notify\";"),
            "{nix_mod} must use Type = \"notify\""
        );
        assert!(
            text.contains("NotifyAccess = \"main\";"),
            "{nix_mod} must set NotifyAccess = \"main\""
        );
        assert!(
            text.contains("KillMode = \"control-group\";"),
            "{nix_mod} must set KillMode = \"control-group\""
        );
    }
}

#[test]
fn install_linux_script_self_test_passes_cleanly() {
    let root = workspace_root();
    let script = root.join("deploy/install-linux.sh");
    let out = Command::new("bash")
        .arg(&script)
        .arg("--self-test")
        .output()
        .expect("execute deploy/install-linux.sh --self-test");
    assert!(
        out.status.success(),
        "deploy/install-linux.sh --self-test failed (status={}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("self-test PASSED"),
        "expected self-test PASSED marker in output:\n{stdout}"
    );
}

#[test]
fn install_linux_script_generates_parseable_kata_toml() {
    let root = workspace_root();
    let tmp = tempfile::tempdir().expect("tempdir");
    let mock_bin = write_mock_bins(tmp.path());

    let cfg_dir = tmp.path().join("cfg");
    let out = Command::new("bash")
        .arg(root.join("deploy/install-linux.sh"))
        .args([
            "--mode",
            "user",
            "--role",
            "control",
            "--bin-dir",
            mock_bin.to_str().unwrap(),
            "--install-bin-dir",
            tmp.path().join("bin").to_str().unwrap(),
            "--config-dir",
            cfg_dir.to_str().unwrap(),
            "--state-dir",
            tmp.path().join("state").to_str().unwrap(),
            "--runtime-dir",
            tmp.path().join("run").to_str().unwrap(),
            "--unit-dir",
            tmp.path().join("units").to_str().unwrap(),
        ])
        .output()
        .expect("run deploy/install-linux.sh");
    assert!(
        out.status.success(),
        "install-linux.sh failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let cfg_path = cfg_dir.join("kata.toml");
    let cfg_text = std::fs::read_to_string(&cfg_path).expect("read generated kata.toml");
    let parsed = kata_types::config::parse_kata_config(&cfg_text, &cfg_path)
        .unwrap_or_else(|e| panic!("generated kata.toml failed parse_kata_config: {e}"));
    assert_eq!(parsed.api.bind, "127.0.0.1:8400");
}

const DAEMON_SERVICES: [&str; 4] = [
    "kata-control.service",
    "kata-effects.service",
    "kata-gateway.service",
    "kata-worker.service",
];

fn read_unit(mode: &str, unit: &str) -> String {
    let path = workspace_root().join(format!("deploy/systemd/{mode}/{unit}"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The user units must name the state root the installer writes
/// (`$XDG_DATA_HOME/kata` = `%h/.local/share/kata`), never `%S/kata` (which is
/// `~/.local/state/kata`), and must not order themselves `After=default.target`
/// while being `WantedBy=default.target` — an ordering cycle systemd breaks by
/// dropping a job.
#[test]
fn user_units_name_the_installer_state_root_and_have_no_default_target_cycle() {
    for unit in DAEMON_SERVICES {
        let text = read_unit("user", unit);
        assert!(!text.contains("%S/kata"), "user/{unit} names %S/kata");
        assert!(
            text.contains("%h/.local/share/kata/"),
            "user/{unit} must keep its state under %h/.local/share/kata"
        );
        let after = unit_directive(&text, "After");
        assert!(
            !after.iter().any(|a| a == "default.target"),
            "user/{unit} orders After=default.target while WantedBy=default.target"
        );
        assert!(
            after.iter().any(|a| a == "basic.target"),
            "user/{unit} must order After=basic.target"
        );
    }
}

/// A systemd time span (`300`, `300s`, `5min`, `5min 30s`) in seconds; `None` for a
/// form this test does not recognise, so an unparsed value fails instead of passing.
fn systemd_timespan_secs(value: &str) -> Option<u64> {
    value.split_whitespace().try_fold(0u64, |total, part| {
        let digits_end = part
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(part.len());
        let (num, unit) = part.split_at(digits_end);
        let n: u64 = num.parse().ok()?;
        let scale = match unit {
            "" | "s" | "sec" => 1,
            "m" | "min" => 60,
            "h" | "hr" => 3600,
            _ => return None,
        };
        Some(total + n * scale)
    })
}

/// `kata-control serve` runs `nix store verify` over its Nix environment closure
/// (several GiB) before `READY=1`; systemd's 90s default start timeout kills it
/// mid-verification on a cold page cache, so both units must raise it to >= 300s.
#[test]
fn control_units_allow_nix_closure_verification_before_ready() {
    for mode in ["user", "system"] {
        let text = read_unit(mode, "kata-control.service");
        let raw: Vec<&str> = text
            .lines()
            .filter_map(|l| l.trim().strip_prefix("TimeoutStartSec="))
            .collect();
        assert_eq!(
            raw.len(),
            1,
            "{mode}/kata-control.service must declare TimeoutStartSec= exactly once, got {raw:?}"
        );
        let secs = systemd_timespan_secs(raw[0].trim()).unwrap_or_else(|| {
            panic!(
                "{mode}/kata-control.service: unparsed TimeoutStartSec={}",
                raw[0]
            )
        });
        assert!(
            secs >= 300,
            "{mode}/kata-control.service TimeoutStartSec={} is {secs}s, below 300s",
            raw[0]
        );
    }
}

/// Ordering only: control starts after effects and gateway, workers after
/// control. Pulling a dependency in is limited to the same-host user pairs
/// (control wants effects, worker wants control); no unit `Requires=` another,
/// and nothing pulls in a gateway, which may be remote (Topology B).
#[test]
fn unit_ordering_is_after_based_and_never_requires_a_sibling() {
    for mode in ["user", "system"] {
        for unit in DAEMON_SERVICES {
            let text = read_unit(mode, unit);
            assert!(
                unit_directive(&text, "Requires").is_empty(),
                "{mode}/{unit} must not Requires= anything"
            );
            let wants = unit_directive(&text, "Wants");
            assert!(
                !wants.iter().any(|w| w == "kata-gateway.service"),
                "{mode}/{unit} must not pull in kata-gateway.service"
            );
            if mode == "system" {
                assert!(
                    wants.iter().all(|w| w == "network-online.target"),
                    "system/{unit} Wants= only network-online.target, got {wants:?}"
                );
            }
        }
        let control_after = unit_directive(&read_unit(mode, "kata-control.service"), "After");
        for dep in ["kata-effects.service", "kata-gateway.service"] {
            assert!(
                control_after.iter().any(|a| a == dep),
                "{mode}/kata-control.service must order After={dep}"
            );
        }
        let worker_after = unit_directive(&read_unit(mode, "kata-worker.service"), "After");
        assert!(
            worker_after.iter().any(|a| a == "kata-control.service"),
            "{mode}/kata-worker.service must order After=kata-control.service"
        );
    }
    assert_eq!(
        unit_directive(&read_unit("user", "kata-control.service"), "Wants"),
        ["kata-effects.service"]
    );
    assert_eq!(
        unit_directive(&read_unit("user", "kata-worker.service"), "Wants"),
        ["kata-control.service"]
    );
    for unit in ["kata-effects.service", "kata-gateway.service"] {
        assert!(unit_directive(&read_unit("user", unit), "Wants").is_empty());
    }
}

/// Custom-path install args rooted at `root`.
fn staged_args(root: &Path, mock_bin: &Path) -> Vec<String> {
    let p = |name: &str| root.join(name).to_str().unwrap().to_owned();
    vec![
        "--mode".into(),
        "user".into(),
        "--bin-dir".into(),
        mock_bin.to_str().unwrap().to_owned(),
        "--musl-bin-dir".into(),
        p("no-musl"),
        "--install-bin-dir".into(),
        p("bin"),
        "--config-dir".into(),
        p("cfg"),
        "--state-dir".into(),
        p("state"),
        "--runtime-dir".into(),
        p("run"),
        "--unit-dir".into(),
        p("units"),
    ]
}

fn run_staged(home: &Path, root: &Path, mock_bin: &Path, extra: &[&str]) -> Output {
    let mut args = staged_args(root, mock_bin);
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_installer(home, &refs)
}

#[test]
fn default_user_install_keeps_specifiers_and_custom_paths_are_rewritten() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let mock_bin = write_mock_bins(tmp.path());

    // Default paths: HOME-derived dirs match the templates, so units stay portable.
    let home = tmp.path().join("home");
    let runtime = tmp.path().join("run");
    assert_success(&run_installer(
        &home,
        &[
            "--role",
            "all",
            "--bin-dir",
            mock_bin.to_str().unwrap(),
            "--runtime-dir",
            runtime.to_str().unwrap(),
        ],
    ));
    let default_units = home.join(".config/systemd/user");
    for unit in DAEMON_SERVICES {
        let installed = std::fs::read_to_string(default_units.join(unit)).unwrap();
        assert_eq!(
            installed,
            read_unit("user", unit),
            "default install must copy {unit} verbatim"
        );
    }
    assert!(
        home.join(".local/share/kata/control/identity/control.ed25519.pub")
            .is_file()
    );

    // Custom paths: every default path in the units is rewritten to the real one.
    let root = tmp.path().join("custom");
    assert_success(&run_staged(&home, &root, &mock_bin, &["--role", "all"]));
    let state = root.join("state");
    let cfg = root.join("cfg");
    let bin = root.join("bin");
    for unit in DAEMON_SERVICES {
        let text = std::fs::read_to_string(root.join("units").join(unit)).unwrap();
        for stale in [
            "%S/kata",
            "%h/.local/share/kata",
            "%E/kata",
            "%h/.local/bin",
        ] {
            assert!(
                !text.contains(stale),
                "rewritten {unit} still names {stale}:\n{text}"
            );
        }
    }
    let control = std::fs::read_to_string(root.join("units/kata-control.service")).unwrap();
    assert!(control.contains(&format!("WorkingDirectory={}/control\n", state.display())));
    assert!(control.contains(&format!(
        "ExecStart={}/kata-control serve --config {}/kata.toml\n",
        bin.display(),
        cfg.display()
    )));
    let worker = std::fs::read_to_string(root.join("units/kata-worker.service")).unwrap();
    assert!(worker.contains(&format!(
        "EnvironmentFile=-{}/worker/provider.env\n",
        state.display()
    )));
    assert_eq!(mode_of(&cfg.join("kata.toml")), 0o644);
}

/// control.env names a gateway only when one exists for it: co-located (shared
/// token), or an explicit --gateway-url whose token is looked up, never minted.
/// KATA_EFFECTS_SOCKET appears only with the effects role or --effects-socket.
#[test]
fn control_env_gateway_and_effects_entries_follow_the_installed_roles() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let mock_bin = write_mock_bins(tmp.path());

    let all = tmp.path().join("all");
    assert_success(&run_staged(&home, &all, &mock_bin, &["--role", "all"]));
    let ctl = all.join("cfg/control.env");
    let gw_tok = env_value(&all.join("cfg/gateway.env"), "KATA_GATEWAY_CONTROL_TOKEN")
        .expect("gateway.env token");
    assert_eq!(env_value(&ctl, "KATA_GATEWAY_CONTROL_TOKEN"), Some(gw_tok));
    assert_eq!(
        env_value(&ctl, "KATA_GATEWAY_URL").as_deref(),
        Some("http://127.0.0.1:8460")
    );
    assert!(env_value(&ctl, "KATA_EFFECTS_SOCKET").is_some());

    let pair = tmp.path().join("pair");
    assert_success(&run_staged(
        &home,
        &pair,
        &mock_bin,
        &["--role", "control", "--role", "gateway"],
    ));
    let pair_ctl = pair.join("cfg/control.env");
    assert_eq!(
        env_value(&pair_ctl, "KATA_GATEWAY_CONTROL_TOKEN"),
        env_value(&pair.join("cfg/gateway.env"), "KATA_GATEWAY_CONTROL_TOKEN")
    );
    assert_eq!(
        env_value(&pair_ctl, "KATA_EFFECTS_SOCKET"),
        None,
        "no effects role, no --effects-socket"
    );

    let bare = tmp.path().join("bare");
    assert_success(&run_staged(&home, &bare, &mock_bin, &["--role", "control"]));
    let bare_ctl = bare.join("cfg/control.env");
    for absent in [
        "KATA_GATEWAY_URL",
        "KATA_GATEWAY_CONTROL_TOKEN",
        "KATA_EFFECTS_SOCKET",
    ] {
        assert_eq!(
            env_value(&bare_ctl, absent),
            None,
            "{absent} in control-only control.env"
        );
    }

    let token_file = tmp.path().join("gw.token");
    std::fs::write(&token_file, "cf-token-from-file\n").unwrap();
    let cf = tmp.path().join("cf");
    assert_success(&run_staged(
        &home,
        &cf,
        &mock_bin,
        &[
            "--role",
            "control",
            "--gateway-url",
            "https://gw.example.invalid",
            "--gateway-control-token-file",
            token_file.to_str().unwrap(),
            "--effects-socket",
            "/run/fx/effects.sock",
        ],
    ));
    let cf_ctl = cf.join("cfg/control.env");
    assert_eq!(
        env_value(&cf_ctl, "KATA_GATEWAY_URL").as_deref(),
        Some("https://gw.example.invalid")
    );
    assert_eq!(
        env_value(&cf_ctl, "KATA_GATEWAY_CONTROL_TOKEN").as_deref(),
        Some("cf-token-from-file")
    );
    assert_eq!(
        env_value(&cf_ctl, "KATA_EFFECTS_SOCKET").as_deref(),
        Some("/run/fx/effects.sock")
    );

    let cf_bare = tmp.path().join("cf-no-token");
    let out = run_staged(
        &home,
        &cf_bare,
        &mock_bin,
        &[
            "--role",
            "control",
            "--gateway-url",
            "https://gw.example.invalid",
        ],
    );
    assert_success(&out);
    let cf_bare_ctl = cf_bare.join("cfg/control.env");
    assert_eq!(
        env_value(&cf_bare_ctl, "KATA_GATEWAY_URL").as_deref(),
        Some("https://gw.example.invalid")
    );
    assert_eq!(
        env_value(&cf_bare_ctl, "KATA_GATEWAY_CONTROL_TOKEN"),
        None,
        "a token for a remote gateway must never be minted"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("no gateway control token"),
        "missing Topology B token warning:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The dogfooding layout `~/.local/bin/kata-control -> target/release/kata-control`
/// is replaced by a regular file and the build artifact it pointed at is untouched.
#[test]
fn installing_over_a_symlinked_binary_replaces_the_link_not_its_target() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let mock_bin = write_mock_bins(tmp.path());
    let src = mock_bin.join("kata-control");
    let before = std::fs::read(&src).unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir_all(root.join("bin")).unwrap();
    let dst = root.join("bin/kata-control");
    std::os::unix::fs::symlink(&src, &dst).unwrap();

    assert_success(&run_staged(&home, &root, &mock_bin, &["--role", "control"]));

    let meta = std::fs::symlink_metadata(&dst).unwrap();
    assert!(
        meta.file_type().is_file(),
        "{} is still a symlink",
        dst.display()
    );
    assert_eq!(mode_of(&dst), 0o755);
    assert_eq!(std::fs::read(&dst).unwrap(), before);
    assert_eq!(
        std::fs::read(&src).unwrap(),
        before,
        "build binary was modified"
    );
    assert!(
        std::fs::symlink_metadata(&src)
            .unwrap()
            .file_type()
            .is_file()
    );
}

/// Every daemon env that shells out gets a deterministic PATH; a re-run keeps
/// tokens and operator-added keys at 0600 while worker.env sheds any secret.
#[test]
fn env_files_carry_path_and_a_rerun_preserves_operator_keys() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let mock_bin = write_mock_bins(tmp.path());
    let root = tmp.path().join("root");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let repo_arg = format!("demo={}", repo.display());
    let extra = ["--role", "all", "--repo", repo_arg.as_str()];
    assert_success(&run_staged(&home, &root, &mock_bin, &extra));

    let cfg = root.join("cfg");
    let bin = root.join("bin");
    for file in ["control.env", "effects.env", "worker.env"] {
        let path =
            env_value(&cfg.join(file), "PATH").unwrap_or_else(|| panic!("{file} lacks PATH"));
        let dirs: Vec<&str> = path.split(':').collect();
        assert_eq!(
            dirs[0],
            bin.to_str().unwrap(),
            "{file} PATH starts with the install dir"
        );
        for want in [
            "/nix/var/nix/profiles/default/bin",
            "/usr/bin",
            "/bin",
            home.join(".local/bin").to_str().unwrap(),
            home.join(".nix-profile/bin").to_str().unwrap(),
        ] {
            assert!(dirs.contains(&want), "{file} PATH lacks {want}: {path}");
        }
        let unique: BTreeSet<&str> = dirs.iter().copied().collect();
        assert_eq!(
            unique.len(),
            dirs.len(),
            "{file} PATH has duplicates: {path}"
        );
        assert!(
            !path.contains("/nix/store/"),
            "{file} PATH names a GC-able store path"
        );
    }

    let gw_token = env_value(&cfg.join("gateway.env"), "KATA_GATEWAY_CONTROL_TOKEN");
    let cp_token = env_value(&cfg.join("control.env"), "KATA_CONTENT_PLANE_TOKEN");
    let append = |file: &str, line: &str| {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(cfg.join(file))
            .unwrap();
        writeln!(f, "{line}").unwrap();
    };
    append("gateway.env", "ANTHROPIC_API_KEY=sk-operator");
    append(
        "gateway.env",
        "KATA_ANTHROPIC_BASE_URL=https://cf.example.invalid/anthropic",
    );
    append("control.env", "KATA_STDLIB_DIR=/opt/kata/std");
    append("control.env", "KATA_R2_BUCKET=operator-bucket");
    append("effects.env", "KATA_EFFECTS_COMMIT_NAME=Operator");
    append("worker.env", "OPENAI_API_KEY=sk-leaked");
    append(
        "worker.env",
        "KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET=inline-leaked",
    );
    append(
        "worker.env",
        "KATA_GATEWAY_CF_ACCESS_CLIENT_ID=cf-worker-id",
    );
    append(
        "worker.env",
        "KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE=/etc/kata/worker-access.secret",
    );

    assert_success(&run_staged(&home, &root, &mock_bin, &extra));

    assert_eq!(
        env_value(&cfg.join("gateway.env"), "KATA_GATEWAY_CONTROL_TOKEN"),
        gw_token
    );
    assert_eq!(
        env_value(&cfg.join("control.env"), "KATA_CONTENT_PLANE_TOKEN"),
        cp_token
    );
    assert_eq!(
        env_value(&cfg.join("gateway.env"), "ANTHROPIC_API_KEY").as_deref(),
        Some("sk-operator")
    );
    let gateway = read_env(&cfg.join("gateway.env"));
    let base_urls: Vec<_> = gateway
        .iter()
        .filter(|(k, _)| k == "KATA_ANTHROPIC_BASE_URL")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(base_urls, ["https://cf.example.invalid/anthropic"]);
    assert_eq!(
        env_value(&cfg.join("control.env"), "KATA_STDLIB_DIR").as_deref(),
        Some("/opt/kata/std")
    );
    assert_eq!(
        env_value(&cfg.join("control.env"), "KATA_R2_BUCKET").as_deref(),
        Some("operator-bucket")
    );
    assert_eq!(
        env_value(&cfg.join("effects.env"), "KATA_EFFECTS_COMMIT_NAME").as_deref(),
        Some("Operator")
    );
    assert_eq!(env_value(&cfg.join("worker.env"), "OPENAI_API_KEY"), None);
    assert_eq!(
        env_value(
            &cfg.join("worker.env"),
            "KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET"
        ),
        None,
        "inline CF Access secret must still be dropped from worker.env"
    );
    assert_eq!(
        env_value(&cfg.join("worker.env"), "KATA_GATEWAY_CF_ACCESS_CLIENT_ID").as_deref(),
        Some("cf-worker-id")
    );
    assert_eq!(
        env_value(
            &cfg.join("worker.env"),
            "KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE"
        )
        .as_deref(),
        Some("/etc/kata/worker-access.secret")
    );
    for file in ["control.env", "effects.env", "worker.env", "gateway.env"] {
        assert_eq!(mode_of(&cfg.join(file)), 0o600, "{file} mode");
        let keys: Vec<_> = read_env(&cfg.join(file))
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let unique: BTreeSet<_> = keys.iter().collect();
        assert_eq!(
            unique.len(),
            keys.len(),
            "{file} has duplicate keys: {keys:?}"
        );
    }
}

#[test]
fn malformed_repo_arguments_are_refused_before_anything_is_written() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let mock_bin = write_mock_bins(tmp.path());
    for (i, bad) in ["noequals", "=/srv/repo", "name="].into_iter().enumerate() {
        let root = tmp.path().join(format!("bad{i}"));
        let out = run_staged(
            &home,
            &root,
            &mock_bin,
            &["--role", "effects", "--repo", bad],
        );
        assert!(!out.status.success(), "--repo '{bad}' was accepted");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("expected NAME=PATH"),
            "--repo '{bad}' refusal does not name the form"
        );
        assert!(
            !root.exists(),
            "--repo '{bad}' refusal still wrote {}",
            root.display()
        );
    }
}

/// Writes a fake `systemctl` into `<dir>/fake-systemctl` that appends its argv, one
/// invocation per line, to `<dir>/systemctl.log` and never reaches host systemd.
/// Returns the stub directory and the log path.
fn write_systemctl_stub(dir: &Path) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;
    let stub_dir = dir.join("fake-systemctl");
    std::fs::create_dir_all(&stub_dir).unwrap();
    let log = dir.join("systemctl.log");
    let stub = stub_dir.join("systemctl");
    std::fs::write(
        &stub,
        format!(
            "#!{}\nprintf '%s\\n' \"$*\" >> '{}'\n",
            bash_path().display(),
            log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    (stub_dir, log)
}

/// `run_staged` with the fake `systemctl` first on `PATH`.
fn run_staged_with_stub(
    home: &Path,
    root: &Path,
    mock_bin: &Path,
    stub_dir: &Path,
    extra: &[&str],
) -> Output {
    let mut args = staged_args(root, mock_bin);
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    let path = std::env::join_paths(std::iter::once(stub_dir.to_path_buf()).chain(
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
    ))
    .unwrap();
    Command::new("bash")
        .arg(workspace_root().join("deploy/install-linux.sh"))
        .args(&args)
        .env("HOME", home)
        .env("PATH", path)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("KATA_GATEWAY_CONTROL_TOKEN")
        .output()
        .expect("run deploy/install-linux.sh")
}

/// `enable --now` is a no-op on an already-active unit, so an upgrade re-run would
/// leave the old binaries and env files running: `--enable` must daemon-reload,
/// enable, then RESTART the installed units in dependency order — on every run,
/// re-runs included. `--dry-run` must run no `systemctl` at all.
#[test]
fn enable_reloads_enables_and_restarts_units_and_dry_run_runs_no_systemctl() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let mock_bin = write_mock_bins(tmp.path());
    let (stub_dir, log) = write_systemctl_stub(tmp.path());
    let root = tmp.path().join("stack");
    let units =
        "kata-effects.service kata-gateway.service kata-control.service kata-worker.service";
    let expected = format!("--user daemon-reload\n--user enable {units}\n--user restart {units}\n");

    // Fresh install, then an in-place upgrade over the (notionally active) stack.
    for run in 1..=2 {
        assert_success(&run_staged_with_stub(
            &home,
            &root,
            &mock_bin,
            &stub_dir,
            &["--role", "all", "--enable"],
        ));
        let calls = std::fs::read_to_string(&log).expect("systemctl was never invoked");
        assert_eq!(
            calls,
            expected.repeat(run),
            "systemctl calls after run {run}"
        );
        assert!(
            !calls.contains("--now"),
            "enable --now no-ops on active units"
        );
    }

    // A worker-only host restarts only what it installed.
    std::fs::remove_file(&log).unwrap();
    let worker_root = tmp.path().join("worker-only");
    assert_success(&run_staged_with_stub(
        &home,
        &worker_root,
        &mock_bin,
        &stub_dir,
        &["--role", "worker", "--enable"],
    ));
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "--user daemon-reload\n--user enable kata-worker.service\n--user restart kata-worker.service\n"
    );

    // --dry-run: zero systemctl invocations and nothing written.
    std::fs::remove_file(&log).unwrap();
    let dry_root = tmp.path().join("dry");
    let out = run_staged_with_stub(
        &home,
        &dry_root,
        &mock_bin,
        &stub_dir,
        &["--role", "all", "--enable", "--dry-run"],
    );
    assert_success(&out);
    assert!(!log.exists(), "--dry-run invoked systemctl");
    assert!(!dry_root.exists(), "--dry-run wrote {}", dry_root.display());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("DRY-RUN systemctl --user restart {units}")),
        "--dry-run does not report the planned restart:\n{stdout}"
    );
}

/// The installer's own `systemctl` calls are exactly the `--enable` block's
/// daemon-reload / enable / restart: no `enable --now` survives anywhere.
#[test]
fn installer_enable_block_restarts_instead_of_enable_now() {
    let script = std::fs::read_to_string(workspace_root().join("deploy/install-linux.sh")).unwrap();
    assert!(
        !script.contains("--now \"${INSTALLED_UNITS[@]}\""),
        "install-linux.sh still runs enable --now"
    );
    for verb in [
        "daemon-reload",
        "enable \"${INSTALLED_UNITS[@]}\"",
        "restart \"${INSTALLED_UNITS[@]}\"",
    ] {
        assert!(
            script.contains(&format!("\"${{SYSTEMCTL[@]}}\" {verb}")),
            "install-linux.sh --enable does not run systemctl {verb}"
        );
    }
}

#[test]
fn installer_syncs_and_preserves_local_worker_slots_in_node_registry() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    // Stage mock bins, replacing `kata-control` with the REAL compiled binary so
    // `keygen`, `node token-create`, `node admit`, and `node set-slots` run for real.
    let src_bin = write_mock_bins(tmp.path());
    let real_control = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    std::fs::copy(&real_control, src_bin.join("kata-control")).expect("copy real kata-control");

    let inst_bin = tmp.path().join("inst/bin");
    let cfg_dir = tmp.path().join("inst/cfg");
    let state_dir = tmp.path().join("inst/state");
    let run_dir = tmp.path().join("inst/run");
    let unit_dir = tmp.path().join("inst/units");
    let base_args = |extra: &[&str]| -> Vec<String> {
        let mut v = vec![
            "--mode".to_owned(),
            "user".to_owned(),
            "--role".to_owned(),
            "all".to_owned(),
            "--bin-dir".to_owned(),
            src_bin.to_string_lossy().into_owned(),
            "--install-bin-dir".to_owned(),
            inst_bin.to_string_lossy().into_owned(),
            "--config-dir".to_owned(),
            cfg_dir.to_string_lossy().into_owned(),
            "--state-dir".to_owned(),
            state_dir.to_string_lossy().into_owned(),
            "--runtime-dir".to_owned(),
            run_dir.to_string_lossy().into_owned(),
            "--unit-dir".to_owned(),
            unit_dir.to_string_lossy().into_owned(),
        ];
        v.extend(extra.iter().map(|s| (*s).to_owned()));
        v
    };

    // 1. Invalid --slots refused before writing anything.
    for bad in ["0", "-2", "abc"] {
        let args = base_args(&["--slots", bad]);
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = run_installer(&home, &arg_refs);
        assert!(!out.status.success(), "--slots {bad} must be refused");
    }
    assert!(!cfg_dir.exists(), "refused --slots must not write config");

    // 2. Initial install with default slots (2).
    let args = base_args(&[]);
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    assert_success(&run_installer(&home, &arg_refs));
    assert_eq!(
        env_value(&cfg_dir.join("worker.env"), "KATA_NODE_SLOTS").as_deref(),
        Some("2")
    );

    // 3. Enroll a local worker key with initial slots=2 and place its pubkey in state/worker/identity.
    let node_sk = kata_crypto::SigningKey::from_seed([0x55; 32]);
    let node_pub_hex = hex::encode(node_sk.verifying_key().to_bytes());
    let worker_pub_path = state_dir.join("worker/identity/node.ed25519.pub");
    std::fs::write(&worker_pub_path, format!("{node_pub_hex}\n")).unwrap();
    let token_path = tmp.path().join("join.json");
    let cfg_path = cfg_dir.join("kata.toml");
    let tc = Command::new(&real_control)
        .args([
            "node",
            "token-create",
            "--config",
            cfg_path.to_str().unwrap(),
            "--name",
            "local-oci",
            "--slots",
            "2",
            "--out",
            token_path.to_str().unwrap(),
        ])
        .output()
        .expect("token-create");
    assert_success(&tc);
    let admit = Command::new(&real_control)
        .args([
            "node",
            "admit",
            "--config",
            cfg_path.to_str().unwrap(),
            "--token-file",
            token_path.to_str().unwrap(),
            "--pubkey",
            &node_pub_hex,
        ])
        .output()
        .expect("admit");
    assert_success(&admit);

    let read_db_slots = || -> i64 {
        let ro = rusqlite::Connection::open_with_flags(
            state_dir.join("control/identity/admission.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .expect("open admission.db read-only");
        ro.query_row(
            "SELECT slots FROM admitted_nodes WHERE node_name = 'local-oci'",
            [],
            |r| r.get(0),
        )
        .expect("read admitted_nodes.slots")
    };
    assert_eq!(read_db_slots(), 2);

    // 4. --dry-run with --slots 5 leaves both worker.env and node_registry.db untouched.
    let dry_args = base_args(&["--slots", "5", "--dry-run"]);
    let dry_refs: Vec<&str> = dry_args.iter().map(String::as_str).collect();
    assert_success(&run_installer(&home, &dry_refs));
    assert_eq!(
        env_value(&cfg_dir.join("worker.env"), "KATA_NODE_SLOTS").as_deref(),
        Some("2")
    );
    assert_eq!(read_db_slots(), 2);

    // 5. Re-run with --slots 4 updates worker.env AND syncs node_registry.db to 4.
    let up_args = base_args(&["--slots", "4"]);
    let up_refs: Vec<&str> = up_args.iter().map(String::as_str).collect();
    assert_success(&run_installer(&home, &up_refs));
    assert_eq!(
        env_value(&cfg_dir.join("worker.env"), "KATA_NODE_SLOTS").as_deref(),
        Some("4")
    );
    assert_eq!(read_db_slots(), 4);

    // 6. Upgrade re-run WITHOUT --slots preserves slots=4 (never resets to 2).
    let keep_args = base_args(&[]);
    let keep_refs: Vec<&str> = keep_args.iter().map(String::as_str).collect();
    assert_success(&run_installer(&home, &keep_refs));
    assert_eq!(
        env_value(&cfg_dir.join("worker.env"), "KATA_NODE_SLOTS").as_deref(),
        Some("4")
    );
    assert_eq!(read_db_slots(), 4);

    // 7. Unenrolled local worker pubkey warns cleanly without failing install.
    let unknown_sk = kata_crypto::SigningKey::from_seed([0x66; 32]);
    std::fs::write(
        &worker_pub_path,
        format!("{}\n", hex::encode(unknown_sk.verifying_key().to_bytes())),
    )
    .unwrap();
    let warn_out = run_installer(&home, &up_refs);
    assert_success(&warn_out);
    assert!(
        String::from_utf8_lossy(&warn_out.stderr).contains("not yet admitted"),
        "expected unenrolled warning on stderr, got: {}",
        String::from_utf8_lossy(&warn_out.stderr)
    );

    // 8. Revoked local worker pubkey fails loudly instead of silently succeeding.
    std::fs::write(&worker_pub_path, format!("{node_pub_hex}\n")).unwrap();
    let rev = Command::new(&real_control)
        .args([
            "node",
            "revoke",
            "--config",
            cfg_path.to_str().unwrap(),
            "--name",
            "local-oci",
        ])
        .output()
        .expect("revoke");
    assert_success(&rev);
    let fail_out = run_installer(&home, &up_refs);
    assert!(
        !fail_out.status.success(),
        "re-installing over a revoked local worker must fail loudly"
    );
    assert!(
        String::from_utf8_lossy(&fail_out.stderr).contains("node_revoked"),
        "expected node_revoked on stderr, got: {}",
        String::from_utf8_lossy(&fail_out.stderr)
    );
}
