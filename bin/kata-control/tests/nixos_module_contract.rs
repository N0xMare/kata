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
        "KATA_FIRECRACKER_R2_SYNC=1",
        "KATA_BUILD_CACHE_DIR=",
        "KATA_BUILD_CACHE_R2=1",
        "KATA_GATEWAY_URL=",
        "KATA_NODE_AVAILABILITY=",
        "KATA_NODE_SUSPEND_WINDOW_SECS=",
        "availability =",
        "suspendWindowSecs =",
        "warmSnapshots =",
        "r2Sync =",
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

    // KATA_GITHUB_API_BASE must be exported unconditionally when webhooks.enable = true
    // (never silently dropped when githubTokenFile is null), and overriding githubApiBase
    // without githubTokenFile must fail closed via module assertion.
    assert!(
        control_nix.contains("cfg.webhooks.githubApiBase == \"https://api.github.com\""),
        "nix/modules/kata-control.nix must assert githubTokenFile is set when githubApiBase is overridden"
    );
    let webhook_block_start = control_nix
        .find("++ lib.optionals cfg.webhooks.enable (")
        .expect("webhooks env block");
    let token_gate_offset = control_nix[webhook_block_start..]
        .find("cfg.webhooks.githubTokenFile != null")
        .expect("githubTokenFile gate");
    let api_base_offset = control_nix[webhook_block_start..]
        .find("KATA_GITHUB_API_BASE=${cfg.webhooks.githubApiBase}")
        .expect("KATA_GITHUB_API_BASE assignment");
    assert!(
        api_base_offset < token_gate_offset,
        "KATA_GITHUB_API_BASE must be emitted unconditionally under webhooks.enable, before the githubTokenFile gate"
    );
}

#[test]
fn system_manager_modules_wrap_nixos_modules_and_expose_all_flake_outputs() {
    let root = workspace_root();
    let flake_nix = std::fs::read_to_string(root.join("flake.nix")).expect("read flake.nix");

    let sm_block_start = flake_nix
        .find("systemManagerModules =")
        .expect("flake.nix must export systemManagerModules");
    let sm_block = &flake_nix[sm_block_start..];
    for attr in [
        "kata-node = kataNodeModule;",
        "kata-control = kataControlModule;",
        "kata-gateway = kataGatewayModule;",
        "kata-effects = kataEffectsModule;",
        "kata-server = kataServerModule;",
        "default = kataServerModule;",
    ] {
        assert!(
            sm_block.contains(attr),
            "flake.nix systemManagerModules missing `{attr}`"
        );
    }

    let sm_lib = std::fs::read_to_string(root.join("nix/system-manager/lib.nix"))
        .expect("read nix/system-manager/lib.nix");
    for required in [
        "adaptNixosModule =",
        "DynamicUser = true;",
        "systemd.services = adaptedServices;",
        "environment.etc =",
        "environment.systemPackages = systemPackages;",
        "systemd/system/${name}.slice",
        "tmpfiles.d/kata-${roleName}.conf",
        "sysctl.d/99-kata-${roleName}.conf",
        "nix/kata-${roleName}-substituters.conf",
        "lib.assertMsg",
    ] {
        assert!(
            sm_lib.contains(required),
            "nix/system-manager/lib.nix missing `{required}`"
        );
    }
    for forbidden_top_level in [
        "users.users =",
        "users.groups =",
        "boot.kernel.sysctl =",
        "nix.settings =",
        "systemd.slices =",
        "systemd.tmpfiles.rules =",
    ] {
        assert!(
            !sm_lib.contains(forbidden_top_level),
            "nix/system-manager/lib.nix must not assign NixOS-only `{forbidden_top_level}`"
        );
    }

    let expected_wrappers: &[(&str, &str)] = &[
        (
            "nix/system-manager/kata-control.nix",
            "../modules/kata-control.nix",
        ),
        (
            "nix/system-manager/kata-gateway.nix",
            "../modules/kata-gateway.nix",
        ),
        (
            "nix/system-manager/kata-effects.nix",
            "../modules/kata-effects.nix",
        ),
        (
            "nix/system-manager/kata-node.nix",
            "../modules/kata-node.nix",
        ),
        (
            "nix/system-manager/kata-server.nix",
            "../modules/kata-server.nix",
        ),
    ];
    for &(sm_rel, nixos_ref) in expected_wrappers {
        let src = std::fs::read_to_string(root.join(sm_rel))
            .unwrap_or_else(|e| panic!("read {sm_rel}: {e}"));
        assert!(
            src.contains(nixos_ref),
            "{sm_rel} must reuse {nixos_ref} instead of duplicating module options"
        );
    }

    // Parse-check all Nix files when `nix-instantiate` is present on PATH.
    if std::process::Command::new("nix-instantiate")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        for rel in [
            "flake.nix",
            "nix/modules/kata-control.nix",
            "nix/modules/kata-effects.nix",
            "nix/modules/kata-gateway.nix",
            "nix/system-manager/lib.nix",
            "nix/system-manager/kata-control.nix",
            "nix/system-manager/kata-gateway.nix",
            "nix/system-manager/kata-effects.nix",
            "nix/system-manager/kata-node.nix",
            "nix/system-manager/kata-server.nix",
        ] {
            let out = std::process::Command::new("nix-instantiate")
                .arg("--parse")
                .arg(root.join(rel))
                .output()
                .expect("run nix-instantiate --parse");
            assert!(
                out.status.success(),
                "nix-instantiate --parse {rel} failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    // Verify `adaptNixosModule` declares `pkgs` in its lambda signature so real
    // `numtide/system-manager` (`config._module.args.pkgs`) can pass `pkgs` via
    // `builtins.functionArgs` without requiring `specialArgs`.
    assert!(
        sm_lib.contains("pkgs,"),
        "nix/system-manager/lib.nix must include `pkgs,` in its module lambda signature for config._module.args.pkgs"
    );

    // Evaluate all 5 systemManagerModules via `lib.evalModules` using ONLY
    // `config._module.args.pkgs` (no `specialArgs`) when `nix` is available offline.
    if std::process::Command::new("nix")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let eval_expr = format!(
            r#"
let
  root = {root:?};
  lock = builtins.fromJSON (builtins.readFile (root + "/flake.lock"));
  np = lock.nodes.nixpkgs.locked;
  nixpkgs = builtins.getFlake "github:${{np.owner}}/${{np.repo}}/${{np.rev}}";
  pkgs = import nixpkgs {{ system = "x86_64-linux"; }};
  lib = pkgs.lib;
  dummyPkg = pkgs.runCommand "kata-dummy" {{}} "mkdir -p $out/bin";
  kataControlModule = import (root + "/nix/system-manager/kata-control.nix") {{ kataDefaultPackage = dummyPkg; }};
  kataGatewayModule = import (root + "/nix/system-manager/kata-gateway.nix") {{ kataDefaultPackage = dummyPkg; }};
  kataEffectsModule = import (root + "/nix/system-manager/kata-effects.nix") {{ kataDefaultPackage = dummyPkg; }};
  kataNodeModule = import (root + "/nix/system-manager/kata-node.nix") {{
    kataDefaultPackage = dummyPkg;
    youkiDefaultPackage = dummyPkg;
    firecrackerDefaultPackage = dummyPkg;
    firecrackerKernelDefaultPackage = dummyPkg;
    nodeEnvDefaultPackage = dummyPkg;
  }};
  kataServerModule = import (root + "/nix/system-manager/kata-server.nix") {{
    inherit kataControlModule kataGatewayModule kataEffectsModule kataNodeModule;
  }};
  smStub = {{ lib, ... }}: {{
    options = {{
      systemd.services = lib.mkOption {{ type = lib.types.attrsOf lib.types.anything; default = {{}}; }};
      environment.etc = lib.mkOption {{ type = lib.types.attrsOf lib.types.anything; default = {{}}; }};
      environment.systemPackages = lib.mkOption {{ type = lib.types.listOf lib.types.anything; default = []; }};
    }};
    config._module.args.pkgs = pkgs;
  }};
  res = (lib.evalModules {{
    modules = [
      smStub
      kataServerModule
      {{
        services.kata.server.enable = true;
        services.kata.gateway.enable = true;
        services.kata.effects.enable = true;
        services.kata.control.webhooks = {{
          enable = true;
          secretFile = "/etc/kata/webhook.secret";
        }};
      }}
    ];
  }}).config;
in {{
  services = builtins.attrNames res.systemd.services;
  etc = builtins.attrNames res.environment.etc;
  effectsExec = res.systemd.services.kata-effects.serviceConfig.ExecStart;
  nodeExec = res.systemd.services.kata-node.serviceConfig.ExecStart;
  hasGithubApiBase = builtins.any (e: e == "KATA_GITHUB_API_BASE=https://api.github.com") res.systemd.services.kata-control.serviceConfig.Environment;
}}
"#,
            root = root.to_str().unwrap()
        );
        let out = std::process::Command::new("nix")
            .args([
                "eval",
                "--offline",
                "--impure",
                "--json",
                "--expr",
                &eval_expr,
            ])
            .output()
            .expect("run nix eval for systemManagerModules");
        assert!(
            out.status.success(),
            "nix eval of systemManagerModules via config._module.args.pkgs failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("parse nix eval JSON");
        assert_eq!(
            parsed["services"],
            serde_json::json!(["kata-control", "kata-effects", "kata-gateway", "kata-node"])
        );
        assert_eq!(parsed["hasGithubApiBase"], serde_json::json!(true));
    }
}

#[test]
fn kata_control_nixos_module_wires_per_login_mode_gateway_routes_without_inlining_secrets() {
    let root = workspace_root();
    let control_nix = std::fs::read_to_string(root.join("nix/modules/kata-control.nix"))
        .expect("read kata-control.nix");

    for required in [
        "routes = {",
        "apiKey =",
        "oauth =",
        "claudeOauth =",
        "chatgptOauth =",
        "googleOauth =",
        "oauthControlTokenFile =",
        "oauthNoCfAccess =",
        "cfAccessOnlyDefault =",
        "KATA_GATEWAY_URL_API_KEY=",
        "KATA_GATEWAY_URL_OAUTH=",
        "KATA_GATEWAY_URL_CLAUDE_OAUTH=",
        "KATA_GATEWAY_URL_CHATGPT_OAUTH=",
        "KATA_GATEWAY_URL_GOOGLE_OAUTH=",
        "KATA_GATEWAY_CONTROL_TOKEN_OAUTH_FILE=",
        "KATA_GATEWAY_OAUTH_NO_CF_ACCESS=true",
        "KATA_GATEWAY_CF_ACCESS_ONLY_DEFAULT=true",
    ] {
        assert!(
            control_nix.contains(required),
            "nix/modules/kata-control.nix is missing multi-gateway route directive: `{required}`"
        );
    }
    assert!(
        !control_nix.contains("KATA_GATEWAY_CONTROL_TOKEN_OAUTH=${cfg."),
        "nix/modules/kata-control.nix must pass OAuth token file path, never inline token bytes into /nix/store"
    );
}

#[test]
fn nixos_modules_wire_adr_0009_outbound_wss_tunnels_without_inlining_secrets() {
    let root = workspace_root();
    let effects_nix = std::fs::read_to_string(root.join("nix/modules/kata-effects.nix"))
        .expect("read kata-effects.nix");
    let gateway_nix = std::fs::read_to_string(root.join("nix/modules/kata-gateway.nix"))
        .expect("read kata-gateway.nix");
    let control_nix = std::fs::read_to_string(root.join("nix/modules/kata-control.nix"))
        .expect("read kata-control.nix");

    for required in [
        "controlUrl =",
        "controlPublicKey =",
        "peerId =",
        "keyFile =",
        "cfAccessClientIdFile =",
        "cfAccessClientSecretFile =",
        "KATA_EFFECTS_CONTROL_URL=",
        "KATA_EFFECTS_CONTROL_PUBLIC_KEY=",
        "KATA_EFFECTS_PEER_ID=",
        "KATA_EFFECTS_KEY_FILE=",
        "KATA_EFFECTS_CF_ACCESS_CLIENT_ID_FILE=",
        "KATA_EFFECTS_CF_ACCESS_CLIENT_SECRET_FILE=",
        "(cfg.controlUrl == null) \"KATA_EFFECTS_SOCKET=",
    ] {
        assert!(
            effects_nix.contains(required),
            "nix/modules/kata-effects.nix missing outbound WSS tunnel directive `{required}`"
        );
    }
    for forbidden in ["CF_ACCESS_CLIENT_SECRET=${cfg.", "KATA_EFFECTS_KEY=${cfg."] {
        assert!(
            !effects_nix.contains(forbidden),
            "nix/modules/kata-effects.nix must never inline `{forbidden}` into /nix/store"
        );
    }

    for required in [
        "controlUrl =",
        "controlPublicKey =",
        "gatewayId =",
        "keyFile =",
        "cfAccessClientIdFile =",
        "cfAccessClientSecretFile =",
        "noControlListen =",
        "KATA_GATEWAY_CONTROL_URL=",
        "KATA_GATEWAY_CONTROL_PUBLIC_KEY=",
        "KATA_GATEWAY_ID=",
        "KATA_GATEWAY_KEY_FILE=",
        "KATA_GATEWAY_CF_ACCESS_CLIENT_ID_FILE=",
        "KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE=",
        "KATA_GATEWAY_NO_CONTROL_LISTEN=true",
    ] {
        assert!(
            gateway_nix.contains(required),
            "nix/modules/kata-gateway.nix missing outbound WSS tunnel directive `{required}`"
        );
    }
    for forbidden in ["CF_ACCESS_CLIENT_SECRET=${cfg.", "KATA_GATEWAY_KEY=${cfg."] {
        assert!(
            !gateway_nix.contains(forbidden),
            "nix/modules/kata-gateway.nix must never inline `{forbidden}` into /nix/store"
        );
    }

    for required in [
        "effectsTunnelPublicKeys =",
        "gatewayTunnelPublicKeys =",
        "gatewayTunnelDataUrls =",
        "KATA_EFFECTS_TUNNEL_PUBLIC_KEYS=",
        "KATA_GATEWAY_TUNNEL_PUBLIC_KEYS=",
        "KATA_GATEWAY_TUNNEL_DATA_URLS=",
    ] {
        assert!(
            control_nix.contains(required),
            "nix/modules/kata-control.nix missing outbound WSS tunnel acceptor directive `{required}`"
        );
    }
}
