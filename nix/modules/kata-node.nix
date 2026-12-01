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
{ kataDefaultPackage, youkiDefaultPackage, nodeEnvDefaultPackage }:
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
      description = "Owner-only (0700) state directory holding intake journal, attempt roots, provider store, and local NVMe cache.";
    };

    controlUrl = lib.mkOption {
      type = lib.types.str;
      default = "wss://127.0.0.1:8440";
      description = "Outbound WebSocket URL of `kata-control`'s Remote Node Session endpoint (zero inbound ports on this host).";
    };

    controlPubkeyFile = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/kata-node/control.ed25519.pub";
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

    contentPlaneToken = lib.mkOption {
      type = lib.types.str;
      default = "";
      description = "Bearer token authenticating requests to `contentPlaneUrl` (prefer passing via systemd EnvironmentFile in production).";
    };

    nodeName = lib.mkOption {
      type = lib.types.str;
      default = config.networking.hostName;
      description = "Operator-visible node identity name enrolled with `kata-control`.";
    };

    slots = lib.mkOption {
      type = lib.types.ints.positive;
      default = 2;
      description = "Maximum concurrent stage execution slots advertised by this node.";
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

    # Keep the pinned youki runtime and built-in node-env substrate live in /nix/store.
    environment.systemPackages = [
      cfg.package
      cfg.youkiPackage
      cfg.nodeEnvPackage
    ];

    systemd.services.kata-node = {
      description = "kata execution node (rootless OCI on pinned youki)";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      path = [
        cfg.nodeEnvPackage
        pkgs.pkgsStatic.busybox
      ];

      serviceConfig = {
        Type = "notify";
        User = cfg.user;
        Group = cfg.group;
        StateDirectory = "kata-node";
        StateDirectoryMode = "0700";
        WorkingDirectory = cfg.stateDir;

        # ADR 0003 §4 + ADR 0005 §5: cgroup v2 delegation and double-fault backstops.
        Delegate = true;
        KillMode = "control-group";
        KillSignal = "SIGKILL";
        WatchdogSec = "10s";
        WatchdogSignal = "SIGKILL";
        NotifyAccess = "main";

        Restart = "on-failure";
        RestartSec = "2s";
        LimitNOFILE = 65536;

        Environment =
          [
            "KATA_STATE_DIR=${cfg.stateDir}"
            "KATA_CONTROL_URL=${cfg.controlUrl}"
            "KATA_CONTROL_PUBKEY=${cfg.controlPubkeyFile}"
            "KATA_NODE_NAME=${cfg.nodeName}"
            "KATA_NODE_SLOTS=${toString cfg.slots}"
            "KATA_YOUKI_BIN=${cfg.youkiPackage}/bin/youki"
            "KATA_NODE_ENV_CLOSURE=${cfg.nodeEnvPackage}"
          ]
          ++ lib.optionals (cfg.mainDataDir != null) [ "KATA_MAIN_DATA_DIR=${cfg.mainDataDir}" ]
          ++ lib.optionals (cfg.contentPlaneUrl != null) [
            "KATA_CONTENT_PLANE_URL=${cfg.contentPlaneUrl}"
            "KATA_CONTENT_PLANE_TOKEN=${cfg.contentPlaneToken}"
          ];

        ExecStart = "${cfg.package}/bin/kata-worker connect ${lib.escapeShellArgs cfg.extraArgs}";
      };
    };
  };
}
