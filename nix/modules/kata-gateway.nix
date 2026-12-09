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

    controlUrl = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional outbound WSS control-plane URL (`wss://.../internal/gateway-ws`, ADR 0009) so `/control/v1/*` requests arrive over a mutually authenticated reverse tunnel.";
    };

    controlPublicKey = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Pinned 64-hex Ed25519 verifying key of `kata-control` / `ControlDO` required when `controlUrl` is set.";
    };

    gatewayId = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Canonical gateway identifier announced in `TunnelHello` and targeted by `tunnel://<gatewayId>` routes (required when `controlUrl` is set).";
    };

    keyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional absolute host path to an owner-only (`0600`) Ed25519 signing seed file for `controlUrl` mode (defaults to `<identityDir>/gateway.ed25519.key`; typed `str` so Nix never copies secrets into `/nix/store`).";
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

    noControlListen = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "When true (requires `controlUrl`), strip `/control/v1/*` from `listenAddress` so inbound TCP serves only worker `/v1/*` proxy routes and `/healthz`.";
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
    assertions = [
      {
        assertion = cfg.controlUrl == null || (cfg.controlPublicKey != null && cfg.gatewayId != null);
        message = "services.kata.gateway.{controlPublicKey,gatewayId} must both be set when services.kata.gateway.controlUrl is configured.";
      }
      {
        assertion = !cfg.noControlListen || cfg.controlUrl != null;
        message = "services.kata.gateway.noControlListen = true requires services.kata.gateway.controlUrl.";
      }
      {
        assertion = (cfg.cfAccessClientIdFile == null) == (cfg.cfAccessClientSecretFile == null);
        message = "services.kata.gateway.cfAccessClientIdFile and cfAccessClientSecretFile must either both be set or both be null.";
      }
    ];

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
        ]
        ++ lib.optional (cfg.controlUrl != null) "KATA_GATEWAY_CONTROL_URL=${cfg.controlUrl}"
        ++ lib.optional (
          cfg.controlPublicKey != null
        ) "KATA_GATEWAY_CONTROL_PUBLIC_KEY=${cfg.controlPublicKey}"
        ++ lib.optional (cfg.gatewayId != null) "KATA_GATEWAY_ID=${cfg.gatewayId}"
        ++ lib.optional (cfg.keyFile != null) "KATA_GATEWAY_KEY_FILE=${cfg.keyFile}"
        ++ lib.optional (
          cfg.cfAccessClientIdFile != null
        ) "KATA_GATEWAY_CF_ACCESS_CLIENT_ID_FILE=${cfg.cfAccessClientIdFile}"
        ++ lib.optional (
          cfg.cfAccessClientSecretFile != null
        ) "KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE=${cfg.cfAccessClientSecretFile}"
        ++ lib.optional cfg.noControlListen "KATA_GATEWAY_NO_CONTROL_LISTEN=true";

        ExecStart = "${cfg.package}/bin/kata-gateway ${lib.escapeShellArgs cfg.extraArgs}";
      };
    };
  };
}
