//! Contract guard holding standard Linux systemd deployment units
//! (`deploy/systemd/{system,user}/*`), `deploy/install-linux.sh`, and NixOS
//! service modules aligned with the real daemon CLI/env contracts, `sd_notify`
//! supervision, cgroup v2 delegation, and worker secret isolation.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonicalize workspace root")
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
    let mock_bin = tmp.path().join("src-bin");
    std::fs::create_dir_all(&mock_bin).unwrap();
    for bin in [
        "kata",
        "kata-control",
        "kata-worker",
        "kata-effects",
        "kata-gateway",
        "kata-toolhost",
    ] {
        let p = mock_bin.join(bin);
        std::fs::write(
            &p,
            "#!/usr/bin/env bash\n\
             if [[ \"${1:-}\" == \"keygen\" && \"${2:-}\" == \"--out-dir\" ]]; then\n\
               mkdir -p \"$3\"\n\
               printf '0000000000000000000000000000000000000000000000000000000000000000\\n' > \"$3/control.ed25519.key\"\n\
               printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\n' > \"$3/control.ed25519.pub\"\n\
               printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\\n'\n\
             fi\n",
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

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
