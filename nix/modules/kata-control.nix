# Declarative NixOS module for `kata-control` (ADR 0003 S1, ADR 0005 §5).
#
# Runs the dedicated Linux control plane under its own system UID
# with strict systemd sandboxing (`ProtectSystem=strict`, `NoNewPrivileges`,
# owner-only state directory) and declarative Content Plane selection
# (`local-cas` for Topology A or `r2` for Topology B).
{ kataDefaultPackage }:
{
  config,
  lib,
  ...
}:
let
  cfg = config.services.kata.control;
in
{
  options.services.kata.control = {
    enable = lib.mkEnableOption "kata durable control plane (`kata-control`)";

    package = lib.mkOption {
      type = lib.types.package;
      default = kataDefaultPackage;
      description = "kata package providing `kata-control`.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "kata-control";
      description = "Dedicated system user owning `kata-control` durable authority.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "kata-control";
      description = "Dedicated system group for `kata-control`.";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/kata-control";
      description = "Owner-only (0700) state root holding `data/` (operational.db, cas.db, memory.db) and `identity/`.";
    };

    identityDir = lib.mkOption {
      type = lib.types.str;
      default = "${cfg.stateDir}/identity";
      defaultText = lib.literalExpression ''"\${config.services.kata.control.stateDir}/identity"'';
      description = "Owner-only (0700) identity directory holding `IDENTITY_FORMAT`, `control.ed25519.{key,pub}`, and `admission.db` (ADR 0003 §2).";
    };

    listenAddress = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1:8400";
      description = "Host:port for the kata REST/SSE API listener.";
    };

    nodeSessionListenAddress = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1:8440";
      description = "Host:port for the outbound-dialing `kata-node` WebSocket session listener.";
    };

    contentPlaneListenAddress = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional host:port for the Topology A local CAS Content Plane HTTP listener.";
    };

    effectsSocket = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional Unix domain socket path of the isolated `kata-effects` worker.";
    };

    effectsRepoName = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional repository selector sent to a multi-repo `kata-effects` daemon.";
    };

    gatewayUrl = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional Model Gateway base URL (Linux `kata-gateway` or `cloudflare/gateway/`).";
    };

    gatewayCfAccessClientId = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional Cloudflare Access Service Token client ID (`CF-Access-Client-Id`) when `gatewayUrl` is protected by Cloudflare Access Service Auth.";
    };

    gatewayCfAccessClientSecretFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Absolute host path to an owner-only (`0600`) file holding the Cloudflare Access Service Token client secret (typed `str` so Nix never copies secrets into `/nix/store`).";
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional owner-only systemd EnvironmentFile holding `KATA_GATEWAY_CONTROL_TOKEN`, `KATA_CONTENT_PLANE_TOKEN`, and/or `KATA_R2_ACCESS_KEY_ID` / `KATA_R2_SECRET_ACCESS_KEY` (typed `str` so Nix never copies secrets into `/nix/store`).";
    };

    configFile = lib.mkOption {
      type = lib.types.str;
      default = "/etc/kata/kata.toml";
      description = "Path to the control plane's `kata.toml` configuration file.";
    };

    contentPlane = lib.mkOption {
      type = lib.types.enum [
        "local-cas"
        "r2"
      ];
      default = "local-cas";
      description = "Content Plane backend: `local-cas` (Topology A Linux) or `r2` (Topology B 100%-Rust Cloudflare R2).";
    };

    r2 = {
      endpoint = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Cloudflare R2 S3-compatible endpoint (`https://<account>.r2.cloudflarestorage.com`).";
      };

      bucket = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "R2 bucket name storing `cas/<aa>/<64-hex>.sha256` objects.";
      };

      region = lib.mkOption {
        type = lib.types.str;
        default = "auto";
        description = "R2 signing region (`auto`).";
      };

      credentialsFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Absolute host path to an owner-only file loaded via systemd `LoadCredential` holding R2 S3 access/secret keys (typed `str` so Nix never copies secrets into `/nix/store`).";
      };
    };

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional CLI flags passed to `kata-control`.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion =
          cfg.contentPlane != "r2"
          || (cfg.r2.endpoint != null && cfg.r2.bucket != null && cfg.r2.credentialsFile != null);
        message = "services.kata.control.r2.{endpoint,bucket,credentialsFile} must all be set when contentPlane = \"r2\".";
      }
    ];

    users.groups.${cfg.group} = { };

    users.users.${cfg.user} = {
      isSystemUser = true;
      group = cfg.group;
      home = cfg.stateDir;
      createHome = true;
    };

    systemd.services.kata-control = {
      description = "kata control plane";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];

      serviceConfig = {
        Type = "notify";
        NotifyAccess = "main";
        WatchdogSec = "15s";
        KillMode = "control-group";
        User = cfg.user;
        Group = cfg.group;
        StateDirectory = "kata-control";
        StateDirectoryMode = "0700";
        WorkingDirectory = cfg.stateDir;

        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ReadWritePaths = lib.unique [
          cfg.stateDir
          cfg.identityDir
        ];
        Restart = "on-failure";
        RestartSec = "2s";
        LimitNOFILE = 65536;

        EnvironmentFile = lib.optional (cfg.environmentFile != null) cfg.environmentFile;

        LoadCredential = lib.optional (cfg.r2.credentialsFile != null) "r2-credentials:${toString cfg.r2.credentialsFile}";

        Environment = [
          "KATA_CONTROL_IDENTITY_DIR=${cfg.identityDir}"
          "KATA_NODE_SESSION_LISTEN=${cfg.nodeSessionListenAddress}"
        ]
        ++ lib.optional (
          cfg.contentPlaneListenAddress != null
        ) "KATA_CONTENT_PLANE_LISTEN=${cfg.contentPlaneListenAddress}"
        ++ lib.optional (cfg.effectsSocket != null) "KATA_EFFECTS_SOCKET=${cfg.effectsSocket}"
        ++ lib.optional (cfg.effectsRepoName != null) "KATA_EFFECTS_REPO_NAME=${cfg.effectsRepoName}"
        ++ lib.optional (cfg.gatewayUrl != null) "KATA_GATEWAY_URL=${cfg.gatewayUrl}"
        ++ lib.optional (
          cfg.gatewayCfAccessClientId != null
        ) "KATA_GATEWAY_CF_ACCESS_CLIENT_ID=${cfg.gatewayCfAccessClientId}"
        ++ lib.optional (
          cfg.gatewayCfAccessClientSecretFile != null
        ) "KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE=${cfg.gatewayCfAccessClientSecretFile}"
        ++ lib.optionals (cfg.contentPlane == "r2") [
          "KATA_R2_ENDPOINT=${cfg.r2.endpoint}"
          "KATA_R2_BUCKET=${cfg.r2.bucket}"
          "KATA_R2_REGION=${cfg.r2.region}"
        ];

        ExecStart = "${cfg.package}/bin/kata-control serve --config ${lib.escapeShellArg cfg.configFile} ${lib.escapeShellArgs cfg.extraArgs}";
      };
    };
  };
}
