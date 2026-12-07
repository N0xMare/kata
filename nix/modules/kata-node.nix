# Declarative NixOS module for `kata-node` (ADR 0003 §4, ADR 0005 §5).
#
# Configures an execution host atomically:
# - Dedicated `kata-node` system user/group with subuid/subgid ranges for
#   rootless OCI containers (pinned patched `youki`).
# - Systemd cgroup v2 delegation (`Delegate=yes`) and double-fault backstops
#   (`KillMode=control-group`, `KillSignal=SIGKILL`, `WatchdogSec=10s`,
#   `WatchdogSignal=SIGKILL`, `NotifyAccess=main`).
# - Substitution-only Nix binary cache settings (`extra-substituters` /
#   `extra-trusted-public-keys`) so declared stage environments realize cleanly
#   via signed substitution without running untrusted PR flake builds.
# - Zero inbound firewall ports opened: `kata-node` dials `kata-control`
#   outbound over WSS/HTTPS using its owner-only Ed25519 identity key.
{
  kataDefaultPackage,
  youkiDefaultPackage,
  firecrackerDefaultPackage,
  firecrackerKernelDefaultPackage,
  nodeEnvDefaultPackage,
}:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.kata.node;
in
{
  options.services.kata.node = {
    enable = lib.mkEnableOption "kata remote execution node (rootless OCI on pinned youki)";

    package = lib.mkOption {
      type = lib.types.package;
      default = kataDefaultPackage;
      description = "kata package providing `kata-worker` and the provisioned provider members.";
    };

    youkiPackage = lib.mkOption {
      type = lib.types.package;
      default = youkiDefaultPackage;
      description = "Pinned patched `youki` OCI runtime package.";
    };

    firecrackerPackage = lib.mkOption {
      type = lib.types.package;
      default = firecrackerDefaultPackage;
      description = "Pinned Firecracker VMM + `erofs-utils` package (ADR 0006).";
    };

    firecrackerKernelPackage = lib.mkOption {
      type = lib.types.package;
      default = firecrackerKernelDefaultPackage;
      description = "Pinned deterministic PVH Linux `vmlinux` guest kernel for Firecracker microVMs (ADR 0006).";
    };

    nodeEnvPackage = lib.mkOption {
      type = lib.types.package;
      default = nodeEnvDefaultPackage;
      description = "Built-in minimal container-tools Nix closure substrate (`nix/node-environment.nix`).";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "kata-node";
      description = "Dedicated system user owning `kata-node` state and rootless capsules.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "kata-node";
      description = "Dedicated system group for `kata-node`.";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/kata-node";
      description = "Owner-only (0700) state root holding `data/` (intake journal, attempt roots, local NVMe cache), `providers/`, and `identity/`.";
    };

    identityDir = lib.mkOption {
      type = lib.types.str;
      default = "${cfg.stateDir}/identity";
      defaultText = lib.literalExpression ''"\${config.services.kata.node.stateDir}/identity"'';
      description = "Owner-only (0700) identity directory holding `IDENTITY_FORMAT`, `node.ed25519.{key,pub}`, and pinned `control.ed25519.pub` (ADR 0003 §2).";
    };

    controlUrl = lib.mkOption {
      type = lib.types.str;
      default = "wss://127.0.0.1:8440";
      description = "Outbound WebSocket URL of `kata-control`'s Remote Node Session endpoint (zero inbound ports on this host).";
    };

    controlPubkeyFile = lib.mkOption {
      type = lib.types.str;
      default = "${cfg.identityDir}/control.ed25519.pub";
      defaultText = lib.literalExpression ''"\${config.services.kata.node.identityDir}/control.ed25519.pub"'';
      description = "Path to the pinned Ed25519 verifying key (`.pub`) of `kata-control`.";
    };

    mainDataDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional co-located data directory (leave null when using `contentPlaneUrl` for zero shared filesystem).";
    };

    contentPlaneUrl = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Remote Content Plane HTTP/HTTPS URL (`kata-control --content-plane-listen` or R2) for zero-shared-filesystem execution.";
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Absolute host path to an owner-only systemd EnvironmentFile holding `KATA_CONTENT_PLANE_TOKEN` (typed `str` so Nix never copies secrets into `/nix/store`).";
    };

    gatewayCfAccessClientId = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional Cloudflare Access Service Token client ID (`CF-Access-Client-Id`) for Model Gateways protected by Cloudflare Access Service Auth.";
    };

    gatewayCfAccessClientSecretFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Absolute host path to an owner-only (`0600`) file holding this node's Cloudflare Access Service Token client secret (typed `str` so Nix never copies secrets into `/nix/store`).";
    };

    slots = lib.mkOption {
      type = lib.types.ints.positive;
      default = 2;
      description = "Maximum concurrent stage execution slots advertised by this node.";
    };

    isolationClass = lib.mkOption {
      type = lib.types.enum [
        "oci"
        "microvm"
      ];
      default = "oci";
      description = "Containment provider class advertised by this node (`oci` for rootless youki, `microvm` for KVM Firecracker per ADR 0006).";
    };

    firecrackerEnvManifest = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional path to a `nix/mk-erofs-env.nix` `manifest.json` for R2-cached or prebuilt Firecracker `/dev/vdb` EROFS closures.";
    };

    firecrackerCacheDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional NVMe directory override caching Firecracker runtime & environment EROFS images (useful on mixed-use hosts to isolate disk I/O onto a secondary SSD).";
    };

    cpuWeight = lib.mkOption {
      type = lib.types.ints.between 1 10000;
      default = 50;
      description = "cgroup v2 CPUWeight for `kata-capsules.slice` and `kata-node` (lower than default 100 so kata is a polite neighbor on mixed-use servers).";
    };

    ioWeight = lib.mkOption {
      type = lib.types.ints.between 1 10000;
      default = 50;
      description = "cgroup v2 IOWeight for `kata-capsules.slice` and `kata-node`.";
    };

    memoryHigh = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional cgroup v2 `MemoryHigh` soft ceiling (e.g. `\"32G\"` or `\"50%\"`) throttling kata before impacting co-located workloads.";
    };

    slice = lib.mkOption {
      type = lib.types.str;
      default = "kata-capsules.slice";
      description = "Dedicated systemd system slice with delegated cgroup v2 controllers (`cpu`, `io`, `memory`, `pids`) for headless capsule isolation without a `systemd --user` session.";
    };

    subUidStart = lib.mkOption {
      type = lib.types.ints.positive;
      default = 200000;
      description = "Starting subordinate UID/GID for rootless OCI user namespaces.";
    };

    subUidCount = lib.mkOption {
      type = lib.types.ints.positive;
      default = 65536;
      description = "Number of subordinate UIDs/GIDs delegated to `kata-node`.";
    };

    substituters = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "https://cache.nixos.org"
        "https://katacode.cachix.org"
      ];
      description = "Trusted Nix binary caches (R2 / Cachix / cache.nixos.org) for substitution-only closure realization.";
    };

    trustedPublicKeys = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="
        "katacode.cachix.org-1:F9Q2oVULvBhPpfp9CmEeD/aHy5i2JMkHK83C/HISZIU="
      ];
      description = "Public signing keys trusting `substituters`.";
    };

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional CLI flags appended to `kata-worker`.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.groups.${cfg.group} = { };

    users.users.${cfg.user} = {
      isSystemUser = true;
      group = cfg.group;
      extraGroups = lib.optionals (cfg.isolationClass == "microvm") [ "kvm" ];
      home = cfg.stateDir;
      createHome = true;
      subUidRanges = [
        {
          startUid = cfg.subUidStart;
          count = cfg.subUidCount;
        }
      ];
      subGidRanges = [
        {
          startGid = cfg.subUidStart;
          count = cfg.subUidCount;
        }
      ];
    };

    # Kernel posture required for rootless OCI user namespaces without AppArmor drift.
    boot.kernel.sysctl = {
      "kernel.unprivileged_userns_clone" = lib.mkDefault 1;
      "user.max_user_namespaces" = lib.mkDefault 65536;
    };

    # Signed binary substitution for declared repository Nix closures.
    nix.settings = {
      extra-substituters = cfg.substituters;
      extra-trusted-public-keys = cfg.trustedPublicKeys;
    };

    # Keep the pinned runtime for the active isolation class and built-in node-env substrate live in /nix/store.
    environment.systemPackages =
      [
        cfg.package
        cfg.nodeEnvPackage
      ]
      ++ lib.optionals (cfg.isolationClass == "oci") [ cfg.youkiPackage ]
      ++ lib.optionals (cfg.isolationClass == "microvm") [
        cfg.firecrackerPackage
        cfg.firecrackerKernelPackage
      ];

    # Dedicated system slice for headless rootless-OCI capsule delegation without
    # requiring `systemd --user` / `logind` sessions.
    systemd.slices."kata-capsules" = {
      description = "Delegated cgroup v2 slice for kata execution nodes and rootless OCI capsules";
      sliceConfig = {
        CPUAccounting = true;
        MemoryAccounting = true;
        IOAccounting = true;
        TasksAccounting = true;
        CPUWeight = cfg.cpuWeight;
        IOWeight = cfg.ioWeight;
      }
      // lib.optionalAttrs (cfg.memoryHigh != null) {
        MemoryHigh = cfg.memoryHigh;
      };
    };

    systemd.services.kata-node = {
      description =
        if cfg.isolationClass == "microvm" then
          "kata execution node (Firecracker KVM microVM)"
        else
          "kata execution node (rootless OCI on pinned youki)";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      path = [
        cfg.nodeEnvPackage
        pkgs.pkgsStatic.busybox
      ];

      serviceConfig = {
        Type = "notify";
        Slice = cfg.slice;
        User = cfg.user;
        Group = cfg.group;
        StateDirectory = "kata-node";
        StateDirectoryMode = "0700";
        WorkingDirectory = cfg.stateDir;

        # ADR 0003 §4 + ADR 0005 §5: system-slice cgroup v2 delegation and double-fault backstops.
        Delegate = "cpu io memory pids";
        CPUAccounting = true;
        MemoryAccounting = true;
        IOAccounting = true;
        TasksAccounting = true;
        Nice = 5;
        CPUWeight = cfg.cpuWeight;
        IOWeight = cfg.ioWeight;
        KillMode = "control-group";
        KillSignal = "SIGKILL";
        WatchdogSec = "10s";
        WatchdogSignal = "SIGKILL";
        NotifyAccess = "main";

        Restart = "on-failure";
        RestartSec = "2s";
        LimitNOFILE = 65536;

        EnvironmentFile =
          lib.optional (cfg.environmentFile != null) cfg.environmentFile
          ++ lib.optional (cfg.isolationClass == "oci") "-${cfg.stateDir}/provider.env";

        Environment =
          [
            "KATA_STATE_DIR=${cfg.stateDir}/data"
            "KATA_NODE_IDENTITY_DIR=${cfg.identityDir}"
            "KATA_CONTROL_URL=${cfg.controlUrl}"
            "KATA_CONTROL_PUBKEY=${cfg.controlPubkeyFile}"
            "KATA_NODE_SLOTS=${toString cfg.slots}"
          ]
          ++ lib.optionals (cfg.isolationClass == "oci") [
            "KATA_EXTERNAL_PROVIDER_STORE=${cfg.stateDir}/providers"
            "KATA_EXTERNAL_EXECUTION_PROVIDER=youki"
          ]
          ++ lib.optionals (cfg.isolationClass == "microvm") [
            "KATA_ISOLATION_CLASS=microvm"
            "KATA_FIRECRACKER_PROVIDER_BIN=${cfg.package}/bin/kata-provider-firecracker"
            "KATA_FIRECRACKER_INIT_BIN=${cfg.package}/share/kata/microvm/kata-vm-init"
            "KATA_FIRECRACKER_TOOLHOST_BIN=${cfg.package}/share/kata/provider-source/toolhost/kata-toolhost"
          ]
          ++ lib.optionals (cfg.mainDataDir != null) [ "KATA_MAIN_DATA_DIR=${cfg.mainDataDir}" ]
          ++ lib.optionals (cfg.contentPlaneUrl != null) [
            "KATA_CONTENT_PLANE_URL=${cfg.contentPlaneUrl}"
          ]
          ++ lib.optionals (cfg.firecrackerEnvManifest != null) [
            "KATA_FIRECRACKER_ENV_MANIFEST=${cfg.firecrackerEnvManifest}"
          ]
          ++ lib.optionals (cfg.firecrackerCacheDir != null) [
            "KATA_FIRECRACKER_CACHE_DIR=${cfg.firecrackerCacheDir}"
          ]
          ++ lib.optional (
            cfg.gatewayCfAccessClientId != null
          ) "KATA_GATEWAY_CF_ACCESS_CLIENT_ID=${cfg.gatewayCfAccessClientId}"
          ++ lib.optional (
            cfg.gatewayCfAccessClientSecretFile != null
          ) "KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE=${cfg.gatewayCfAccessClientSecretFile}";

        ExecStartPre = lib.mkIf (cfg.isolationClass == "oci") (
          pkgs.writeShellScript "kata-node-provision-provider" ''
            set -euo pipefail
            stage="$(${pkgs.coreutils}/bin/mktemp -d "${cfg.stateDir}/.provider-stage-XXXXXX")"
            trap '${pkgs.coreutils}/bin/rm -rf "$stage"' EXIT
            ${pkgs.coreutils}/bin/cp -rL "${cfg.package}/share/kata/provider-source/." "$stage/"
            ${pkgs.coreutils}/bin/cp -L "${pkgs.iproute2}/bin/ip" "$stage/ip"
            ${pkgs.coreutils}/bin/chmod 0755 "$stage/ip"
            out="$(KATA_EXTERNAL_PROVIDER_STORE="${cfg.stateDir}/providers" \
              "${cfg.package}/bin/kata-worker" sandbox install-external-provider --name youki "$stage")"
            addr="$(printf '%s\n' "$out" | ${pkgs.gnused}/bin/sed -n 's/^export KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS=//p')"
            test -n "$addr"
            printf 'KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS=%s\n' "$addr" > "${cfg.stateDir}/provider.env.tmp"
            ${pkgs.coreutils}/bin/chmod 0600 "${cfg.stateDir}/provider.env.tmp"
            ${pkgs.coreutils}/bin/mv "${cfg.stateDir}/provider.env.tmp" "${cfg.stateDir}/provider.env"
          ''
        );

        ExecStart = "${cfg.package}/bin/kata-worker connect ${lib.escapeShellArgs cfg.extraArgs}";
      };
    };
  };
}
