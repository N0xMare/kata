# Declarative NixOS module for `kata-gateway` (ADR 0003 §5 & S3, ADR 0005 Layer 4).
#
# Runs the standalone Linux Model Gateway under its own dedicated system UID:
# - Holds upstream model provider credentials via systemd `LoadCredential` /
#   `EnvironmentFile` (typed `str` so Nix never copies secrets into `/nix/store`).
# - Enforces spend slices, cross-slice bounded scopes (M0 F2), durable SQLite
#   OPEN/CLOSED/UNKNOWN marks (`gateway.db`), and immediate node revocations.
# - Upstream provider base URLs may point directly at OpenAI / Anthropic OR
#   through Cloudflare AI Gateway (`https://gateway.ai.cloudflare.com/...`).
{ kataDefaultPackage }:
{
  config,
  lib,
  ...
}:
let
  cfg = config.services.kata.gateway;
in
{
  options.services.kata.gateway = {
    enable = lib.mkEnableOption "kata Linux Model Gateway (`kata-gateway`)";

    package = lib.mkOption {
      type = lib.types.package;
      default = kataDefaultPackage;
      description = "kata package providing `kata-gateway`.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "kata-gateway";
      description = "Dedicated system user owning `gateway.db` and upstream credentials.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "kata-gateway";
      description = "Dedicated system group for `kata-gateway`.";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/kata-gateway";
      description = "Owner-only (0700) state root holding `data/gateway.db` and `identity/admission_mirror.db`.";
    };

    identityDir = lib.mkOption {
      type = lib.types.str;
      default = "${cfg.stateDir}/identity";
      defaultText = lib.literalExpression ''"\${config.services.kata.gateway.stateDir}/identity"'';
      description = "Owner-only (0700) identity directory holding `IDENTITY_FORMAT` and `admission_mirror.db` (ADR 0003 §2).";
    };

    listenAddress = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1:8460";
      description = "Host:port for the Model Gateway control and node proxy endpoints.";
    };

    openaiBaseUrl = lib.mkOption {
      type = lib.types.str;
      default = "https://api.openai.com";
      description = "Upstream OpenAI base URL (direct or Cloudflare AI Gateway URL).";
    };

    anthropicBaseUrl = lib.mkOption {
      type = lib.types.str;
      default = "https://api.anthropic.com";
      description = "Upstream Anthropic base URL (direct or Cloudflare AI Gateway URL).";
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Absolute host path to an owner-only systemd EnvironmentFile holding `KATA_GATEWAY_CONTROL_TOKEN`, `OPENAI_API_KEY`, and/or `ANTHROPIC_API_KEY` (typed `str` so Nix never copies secrets into `/nix/store`).";
    };

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional CLI flags passed to `kata-gateway`.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.groups.${cfg.group} = { };

    users.users.${cfg.user} = {
      isSystemUser = true;
      group = cfg.group;
      home = cfg.stateDir;
      createHome = true;
    };

    systemd.services.kata-gateway = {
      description = "kata Linux Model Gateway";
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
        StateDirectory = "kata-gateway";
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

        Environment = [
          "KATA_GATEWAY_LISTEN=${cfg.listenAddress}"
          "KATA_GATEWAY_DB=${cfg.stateDir}/data/gateway.db"
          "KATA_GATEWAY_IDENTITY_DIR=${cfg.identityDir}"
          "KATA_OPENAI_BASE_URL=${cfg.openaiBaseUrl}"
          "KATA_ANTHROPIC_BASE_URL=${cfg.anthropicBaseUrl}"
        ];

        ExecStart = "${cfg.package}/bin/kata-gateway ${lib.escapeShellArgs cfg.extraArgs}";
      };
    };
  };
}
