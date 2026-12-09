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

    gatewayUrl = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional Model Gateway base URL (`http://...`, `https://...`, `ws://...`, or `wss://...`) pinning this node to strict zero-credential Model Gateway mode (ADR 0003 §5 S3).";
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

    availability = lib.mkOption {
      type = lib.types.enum [
        "always-on"
        "intermittent"
      ];
      default = "always-on";
      description = "Availability class advertised to `kata-control` (`always-on` server or `intermittent` sleeping/preemptible host restricted to offline shell capsules per ADR 0008).";
    };

    suspendWindowSecs = lib.mkOption {
      type = lib.types.nullOr lib.types.ints.unsigned;
      default = null;
      description = "Bounded CLOCK_BOOTTIME suspend window in seconds for `availability = \"intermittent\"` (defaults to 1800 when intermittent, 0 when always-on; max 86400; ADR 0008).";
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

    firecracker = {
      jailer = {
        enable = lib.mkEnableOption "Firecracker jailer chroot + UID/GID drop + PID-namespace hardening (--mode system KVM nodes only; disabled by default)";

        jailerBin = lib.mkOption {
          type = lib.types.str;
          default = "${cfg.firecrackerPackage}/bin/jailer";
          defaultText = lib.literalExpression ''"\${config.services.kata.node.firecrackerPackage}/bin/jailer"'';
          description = "Absolute path to the Firecracker `jailer` binary.";
        };

        uid = lib.mkOption {
          type = lib.types.ints.positive;
          default = 65534;
          description = "Non-zero unprivileged UID `jailer` switches to before execing `firecracker` (uid=0 is refused fail-closed).";
        };

        gid = lib.mkOption {
          type = lib.types.ints.positive;
          default = 65534;
          description = "Non-zero unprivileged GID `jailer` switches to before execing `firecracker` (gid=0 is refused fail-closed).";
        };

        chrootBaseDir = lib.mkOption {
          type = lib.types.str;
          default = "/srv/jailer";
          description = "Absolute chroot base directory hosting per-VM Firecracker jails (`<chrootBaseDir>/<exec_basename>/<vm_id>/root/`).";
        };

        netns = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional absolute path to a Linux network namespace file passed to `jailer --netns`.";
        };

        newPidNs = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Launch each jailed Firecracker VMM inside a dedicated PID namespace (`--new-pid-ns`).";
        };

        cgroupVersion = lib.mkOption {
          type = lib.types.nullOr (
            lib.types.enum [
              "1"
              "2"
            ]
          );
          default = "2";
          description = "Optional cgroup version passed to `jailer --cgroup-version` (`\"1\"` or `\"2\"`).";
        };
      };

      warmSnapshots = {
        enable = lib.mkEnableOption "digest-pinned Firecracker microVM warm snapshots for sub-15 ms KVM clone restores (ADR 0006 §7; disabled by default)";

        dir = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional directory override storing warm snapshots (defaults to `<stateDir>/data/fc-snapshots`).";
        };

        maxEntries = lib.mkOption {
          type = lib.types.ints.positive;
          default = 8;
          description = "Maximum warm snapshot entries retained in the bounded LRU store.";
        };
      };

      r2Sync = {
        enable = lib.mkEnableOption "cross-node Cloudflare R2 sync for portable Firecracker warm snapshots (`fc-snapshots/v1/`) and EROFS environments (`fc-envs/v1/`, ADR 0006 §7; disabled by default)";

        endpoint = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Cloudflare R2 S3-compatible endpoint (`https://<account>.r2.cloudflarestorage.com`) for Firecracker warm snapshot / EROFS sync.";
        };

        bucket = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Cloudflare R2 bucket name storing `fc-snapshots/v1/` and `fc-envs/v1/`.";
        };

        region = lib.mkOption {
          type = lib.types.str;
          default = "auto";
          description = "Cloudflare R2 signing region (`auto`).";
        };
      };
    };

    buildCache = {
      enable = lib.mkEnableOption "scoped hermetic capsule build-cache proxy (ADR 0007; disabled by default)";

      backend = lib.mkOption {
        type = lib.types.enum [
          "local"
          "r2"
        ];
        default = "local";
        description = "Build-cache backing store: `local` (NVMe directory) or `r2` (Cloudflare R2 via SigV4).";
      };

      dir = lib.mkOption {
        type = lib.types.str;
        default = "${cfg.stateDir}/build-cache";
        defaultText = lib.literalExpression ''"\${config.services.kata.node.stateDir}/build-cache"'';
        description = "Local build-cache storage directory when `buildCache.backend = \"local\"`.";
      };

      r2 = {
        endpoint = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Cloudflare R2 S3-compatible endpoint (`https://<account>.r2.cloudflarestorage.com`) when `buildCache.backend = \"r2\"`.";
        };

        bucket = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Cloudflare R2 bucket name when `buildCache.backend = \"r2\"`.";
        };

        region = lib.mkOption {
          type = lib.types.str;
          default = "auto";
          description = "Cloudflare R2 signing region (`auto`).";
        };
      };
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
    assertions = [
      {
        assertion = !cfg.firecracker.jailer.enable || cfg.isolationClass == "microvm";
        message = "services.kata.node.firecracker.jailer.enable requires services.kata.node.isolationClass = \"microvm\".";
      }
      {
        assertion = !cfg.firecracker.jailer.enable || (cfg.firecracker.jailer.uid > 0 && cfg.firecracker.jailer.gid > 0);
        message = "services.kata.node.firecracker.jailer.{uid,gid} must both be non-zero (root refused fail-closed).";
      }
      {
        assertion = !cfg.firecracker.warmSnapshots.enable || cfg.isolationClass == "microvm";
        message = "services.kata.node.firecracker.warmSnapshots.enable requires services.kata.node.isolationClass = \"microvm\".";
      }
      {
        assertion = !(cfg.firecracker.warmSnapshots.enable && cfg.firecracker.jailer.enable);
        message = "services.kata.node.firecracker.warmSnapshots.enable cannot be combined with services.kata.node.firecracker.jailer.enable (ADR 0006 §7).";
      }
      {
        assertion = !cfg.firecracker.r2Sync.enable || cfg.isolationClass == "microvm";
        message = "services.kata.node.firecracker.r2Sync.enable requires services.kata.node.isolationClass = \"microvm\" (ADR 0006 §7).";
      }
      {
        assertion =
          !cfg.firecracker.r2Sync.enable
          || (
            cfg.firecracker.r2Sync.endpoint != null
            && cfg.firecracker.r2Sync.bucket != null
            && cfg.environmentFile != null
          );
        message = "services.kata.node.firecracker.r2Sync.{endpoint,bucket} and services.kata.node.environmentFile (supplying R2_ACCESS_KEY_ID / R2_SECRET_ACCESS_KEY) must be set when firecracker.r2Sync.enable = true.";
      }
      {
        assertion =
          !(cfg.buildCache.enable && cfg.buildCache.backend == "r2")
          || (
            cfg.buildCache.r2.endpoint != null
            && cfg.buildCache.r2.bucket != null
            && cfg.environmentFile != null
          );
        message = "services.kata.node.buildCache.r2.{endpoint,bucket} and services.kata.node.environmentFile (supplying R2_ACCESS_KEY_ID / R2_SECRET_ACCESS_KEY) must be set when buildCache.backend = \"r2\".";
      }
      {
        assertion =
          !(cfg.firecracker.r2Sync.enable && cfg.buildCache.enable && cfg.buildCache.backend == "r2")
          || (
            cfg.firecracker.r2Sync.endpoint == cfg.buildCache.r2.endpoint
            && cfg.firecracker.r2Sync.bucket == cfg.buildCache.r2.bucket
            && cfg.firecracker.r2Sync.region == cfg.buildCache.r2.region
          );
        message = "services.kata.node.firecracker.r2Sync and services.kata.node.buildCache.r2 must use the same R2 endpoint, bucket, and region when both are enabled.";
      }
      {
        assertion =
          cfg.availability != "always-on"
          || cfg.suspendWindowSecs == null
          || cfg.suspendWindowSecs == 0;
        message = "services.kata.node.suspendWindowSecs must be null or 0 when services.kata.node.availability = \"always-on\" (ADR 0008).";
      }
      {
        assertion =
          cfg.availability != "intermittent"
          || cfg.suspendWindowSecs == null
          || (cfg.suspendWindowSecs >= 1 && cfg.suspendWindowSecs <= 86400);
        message = "services.kata.node.suspendWindowSecs must be between 1 and 86400 when services.kata.node.availability = \"intermittent\" (ADR 0008).";
      }
    ];

    systemd.tmpfiles.rules = lib.optionals cfg.firecracker.jailer.enable [
      "d ${cfg.firecracker.jailer.chrootBaseDir} 0750 ${cfg.user} ${cfg.group} -"
    ];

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

        # When Firecracker `jailer` hardening is enabled (--mode system), grant ONLY the
        # minimal capabilities `jailer` needs to chroot, mknod `/dev/kvm`, fchown, and drop to uid/gid.
        AmbientCapabilities = lib.mkIf cfg.firecracker.jailer.enable [
          "CAP_CHOWN"
          "CAP_MKNOD"
          "CAP_SETGID"
          "CAP_SETUID"
          "CAP_SYS_ADMIN"
          "CAP_SYS_CHROOT"
        ];
        CapabilityBoundingSet = lib.mkIf cfg.firecracker.jailer.enable [
          "CAP_CHOWN"
          "CAP_MKNOD"
          "CAP_SETGID"
          "CAP_SETUID"
          "CAP_SYS_ADMIN"
          "CAP_SYS_CHROOT"
        ];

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
            "KATA_NODE_AVAILABILITY=${cfg.availability}"
          ]
          ++ lib.optionals (cfg.suspendWindowSecs != null) [
            "KATA_NODE_SUSPEND_WINDOW_SECS=${toString cfg.suspendWindowSecs}"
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
            "KATA_FIRECRACKER_HARNESS_BIN=${cfg.package}/share/kata/provider-source/toolhost/kata-harness"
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
          ++ lib.optionals cfg.firecracker.jailer.enable (
            [
              "KATA_FIRECRACKER_JAILER_BIN=${cfg.firecracker.jailer.jailerBin}"
              "KATA_FIRECRACKER_JAILER_UID=${toString cfg.firecracker.jailer.uid}"
              "KATA_FIRECRACKER_JAILER_GID=${toString cfg.firecracker.jailer.gid}"
              "KATA_FIRECRACKER_JAILER_CHROOT_BASE=${cfg.firecracker.jailer.chrootBaseDir}"
              "KATA_FIRECRACKER_JAILER_NEW_PID_NS=${lib.boolToString cfg.firecracker.jailer.newPidNs}"
            ]
            ++ lib.optionals (cfg.firecracker.jailer.netns != null) [
              "KATA_FIRECRACKER_JAILER_NETNS=${cfg.firecracker.jailer.netns}"
            ]
            ++ lib.optionals (cfg.firecracker.jailer.cgroupVersion != null) [
              "KATA_FIRECRACKER_JAILER_CGROUP_VERSION=${cfg.firecracker.jailer.cgroupVersion}"
            ]
          )
          ++ lib.optional (cfg.gatewayUrl != null) "KATA_GATEWAY_URL=${cfg.gatewayUrl}"
          ++ lib.optionals cfg.firecracker.warmSnapshots.enable (
            [
              "KATA_FIRECRACKER_WARM_SNAPSHOTS=1"
              "KATA_FIRECRACKER_SNAPSHOT_MAX_ENTRIES=${toString cfg.firecracker.warmSnapshots.maxEntries}"
            ]
            ++ lib.optional (
              cfg.firecracker.warmSnapshots.dir != null
            ) "KATA_FIRECRACKER_SNAPSHOT_DIR=${cfg.firecracker.warmSnapshots.dir}"
          )
          ++ lib.optional cfg.firecracker.r2Sync.enable "KATA_FIRECRACKER_R2_SYNC=1"
          ++ lib.optionals (cfg.buildCache.enable && cfg.buildCache.backend == "local") [
            "KATA_BUILD_CACHE_DIR=${cfg.buildCache.dir}"
          ]
          ++ lib.optional (cfg.buildCache.enable && cfg.buildCache.backend == "r2") "KATA_BUILD_CACHE_R2=1"
          ++ lib.optionals (
            (cfg.buildCache.enable && cfg.buildCache.backend == "r2") || cfg.firecracker.r2Sync.enable
          ) (
            let
              r2Endpoint =
                if cfg.firecracker.r2Sync.enable then
                  cfg.firecracker.r2Sync.endpoint
                else
                  cfg.buildCache.r2.endpoint;
              r2Bucket =
                if cfg.firecracker.r2Sync.enable then
                  cfg.firecracker.r2Sync.bucket
                else
                  cfg.buildCache.r2.bucket;
              r2Region =
                if cfg.firecracker.r2Sync.enable then
                  cfg.firecracker.r2Sync.region
                else
                  cfg.buildCache.r2.region;
            in
            [
              "R2_ENDPOINT=${r2Endpoint}"
              "R2_BUCKET=${r2Bucket}"
              "R2_REGION=${r2Region}"
            ]
          )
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
