# Declarative NixOS module for `kata-effects` (ADR 0003 §1, §7 & X1, ADR 0005 Layer 5).
#
# Runs the isolated Linux VCS & Forge Effects Worker under its own dedicated
# system account (`User=kata-effects`):
# - Sole process touching the jj repositories and host git / `gh` credentials.
# - Serves `ExecutionWorkspaceProvider` and `Forge` over an Ed25519-authenticated
#   Unix domain socket (`0660`, shared group with `kata-control`), supporting
#   single-repo (`repoPath`), multi-repo (`repos`), explicit commit identity
#   (`commitName` / `commitEmail`), and optional idle-timeout exit.
# - Zero authority DB, zero model credentials, zero agent/container runtime.
{ kataDefaultPackage }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.kata.effects;
  namedRepoSpecs = lib.mapAttrsToList (name: path: "${name}=${path}") cfg.repos;
  allRepoPaths =
    lib.optional (cfg.repoPath != null && cfg.repoPath != "") cfg.repoPath
    ++ lib.attrValues cfg.repos;
in
{
  options.services.kata.effects = {
    enable = lib.mkEnableOption "kata isolated VCS and forge effects worker (`kata-effects`)";

    package = lib.mkOption {
      type = lib.types.package;
      default = kataDefaultPackage;
      description = "kata package providing `kata-effects`.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "kata-effects";
      description = "Dedicated system user owning the jj repository and git/gh credentials.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "kata-effects";
      description = "Dedicated system group owning the RPC Unix domain socket (`0660`).";
    };

    repoPath = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = "/var/lib/kata-effects/repo";
      description = "Absolute host path to the default jj/git repository managed by `kata-effects` (set `null` when using only `repos`).";
    };

    repos = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      description = "Named repositories served by this `kata-effects` daemon (`{ name = \"/path/to/repo\"; }`).";
    };

    defaultRepo = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Default repository name for clients omitting `--effects-repo` in multi-repo mode.";
    };

    commitName = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Explicit git commit author/committer name (bypasses ambient host `~/.gitconfig`).";
    };

    commitEmail = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Explicit git commit author/committer email (bypasses ambient host `~/.gitconfig`).";
    };

    socketPath = lib.mkOption {
      type = lib.types.str;
      default = "/run/kata-effects/effects.sock";
      description = "Unix domain socket path bound by `kata-effects` (ignored when `controlUrl` is set for zero-inbound-port outbound WSS mode).";
    };

    controlUrl = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional outbound WSS control-plane URL (`wss://.../internal/effects-ws`, ADR 0009). When set, `kata-effects` binds zero inbound sockets.";
    };

    controlPublicKey = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Pinned 64-hex Ed25519 verifying key of `kata-control` / `ControlDO` required when `controlUrl` is set.";
    };

    peerId = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional stable peer identifier announced in `TunnelHello` when `controlUrl` is set.";
    };

    keyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Absolute host path to an owner-only (`0600`) Ed25519 signing seed file for `controlUrl` mode (typed `str` so Nix never copies secrets into `/nix/store`).";
    };

    cfAccessClientIdFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional absolute host path to an owner-only (`0600`) file holding `CF-Access-Client-Id` for outbound `controlUrl` dials (typed `str` so Nix never copies secrets into `/nix/store`).";
    };

    cfAccessClientSecretFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional absolute host path to an owner-only (`0600`) file holding `CF-Access-Client-Secret` for outbound `controlUrl` dials (typed `str` so Nix never copies secrets into `/nix/store`).";
    };

    controlPubkeys = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Hex-encoded Ed25519 verifying keys of `kata-control` instances authorized to issue effects RPCs.";
    };

    idleTimeoutSecs = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 60;
      description = "Idle exit timeout in seconds (0 disables idle exit).";
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional owner-only systemd EnvironmentFile (typed `str` so Nix never copies secrets into `/nix/store`).";
    };

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional CLI flags passed to `kata-effects`.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.controlUrl == null || cfg.controlPublicKey != null;
        message = "services.kata.effects.controlPublicKey must be set when services.kata.effects.controlUrl is configured.";
      }
      {
        assertion = (cfg.cfAccessClientIdFile == null) == (cfg.cfAccessClientSecretFile == null);
        message = "services.kata.effects.cfAccessClientIdFile and cfAccessClientSecretFile must either both be set or both be null.";
      }
    ];

    users.groups.${cfg.group} = { };

    users.users.${cfg.user} = {
      isSystemUser = true;
      group = cfg.group;
      home = "/var/lib/kata-effects";
      createHome = true;
    };

    systemd.services.kata-effects = {
      description = "kata isolated VCS and forge effects worker";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      path = [
        pkgs.git
        pkgs.gh
        pkgs.openssh
      ];

      serviceConfig = {
        Type = "notify";
        NotifyAccess = "main";
        WatchdogSec = "15s";
        KillMode = "control-group";
        User = cfg.user;
        Group = cfg.group;
        StateDirectory = "kata-effects";
        StateDirectoryMode = "0700";
        RuntimeDirectory = "kata-effects";
        RuntimeDirectoryMode = "0750";
        WorkingDirectory = "/var/lib/kata-effects";

        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ReadWritePaths = [ "/var/lib/kata-effects" ] ++ allRepoPaths;
        Restart = "on-failure";
        RestartSec = "2s";
        LimitNOFILE = 65536;

        EnvironmentFile = lib.optional (cfg.environmentFile != null) cfg.environmentFile;

        Environment = [
          "KATA_EFFECTS_IDLE_TIMEOUT_SECS=${toString cfg.idleTimeoutSecs}"
        ]
        ++ lib.optional (cfg.controlUrl == null) "KATA_EFFECTS_SOCKET=${cfg.socketPath}"
        ++ lib.optional (cfg.controlUrl != null) "KATA_EFFECTS_CONTROL_URL=${cfg.controlUrl}"
        ++ lib.optional (
          cfg.controlPublicKey != null
        ) "KATA_EFFECTS_CONTROL_PUBLIC_KEY=${cfg.controlPublicKey}"
        ++ lib.optional (cfg.peerId != null) "KATA_EFFECTS_PEER_ID=${cfg.peerId}"
        ++ lib.optional (cfg.keyFile != null) "KATA_EFFECTS_KEY_FILE=${cfg.keyFile}"
        ++ lib.optional (
          cfg.cfAccessClientIdFile != null
        ) "KATA_EFFECTS_CF_ACCESS_CLIENT_ID_FILE=${cfg.cfAccessClientIdFile}"
        ++ lib.optional (
          cfg.cfAccessClientSecretFile != null
        ) "KATA_EFFECTS_CF_ACCESS_CLIENT_SECRET_FILE=${cfg.cfAccessClientSecretFile}"
        ++ lib.optional (cfg.repoPath != null && cfg.repoPath != "") "KATA_EFFECTS_REPO=${cfg.repoPath}"
        ++ lib.optional (namedRepoSpecs != [ ]) "KATA_EFFECTS_REPOS=${lib.concatStringsSep "," namedRepoSpecs}"
        ++ lib.optional (cfg.defaultRepo != null) "KATA_EFFECTS_DEFAULT_REPO=${cfg.defaultRepo}"
        ++ lib.optional (cfg.commitName != null) "KATA_EFFECTS_COMMIT_NAME=${cfg.commitName}"
        ++ lib.optional (cfg.commitEmail != null) "KATA_EFFECTS_COMMIT_EMAIL=${cfg.commitEmail}"
        ++ lib.optional (
          cfg.controlPubkeys != [ ]
        ) "KATA_EFFECTS_CONTROL_PUBKEYS=${lib.concatStringsSep "," cfg.controlPubkeys}";

        ExecStart = "${cfg.package}/bin/kata-effects ${lib.escapeShellArgs cfg.extraArgs}";
      };
    };
  };
}
