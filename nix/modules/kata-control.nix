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
      description = "Optional Unix domain socket path of the isolated `kata-effects` worker (mutually exclusive with `effectsTunnelPublicKeys`).";
    };

    effectsTunnelPublicKeys = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Authorized 64-hex Ed25519 public keys of outbound-dialing `kata-effects` peers connecting to `/internal/effects-ws` (ADR 0009; mutually exclusive with `effectsSocket`).";
    };

    gatewayTunnelPublicKeys = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Per-gateway authorized Ed25519 public key bindings (`<gatewayId>=<64-hex-pubkey>`) of outbound-dialing `kata-gateway` peers connecting to `/internal/gateway-ws` (ADR 0009; required for `tunnel://<gatewayId>` routes).";
    };

    gatewayTunnelDataUrls = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Worker-facing HTTP(S) data-plane URL bindings (`<gatewayId>=<http(s)://...>`) for tunneled `kata-gateway` routes (`tunnel://<gatewayId>`), emitted as `GatewaySliceGrant.gateway_url` (ADR 0009).";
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

    gateway = {
      routes = {
        apiKey = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional Model Gateway URL dedicated to `api_key` slices (e.g. Cloudflare `GatewayDO`).";
        };

        oauth = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional Model Gateway URL shorthand for all OAuth subscription modes (`claude_oauth`, `chat_gpt_oauth`, `google_oauth`).";
        };

        claudeOauth = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional Model Gateway URL override specifically for `claude_oauth` slices.";
        };

        chatgptOauth = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional Model Gateway URL override specifically for `chat_gpt_oauth` slices.";
        };

        googleOauth = lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          default = null;
          description = "Optional Model Gateway URL override specifically for `google_oauth` slices.";
        };
      };

      oauthControlTokenFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional absolute host path to an owner-only (`0600`) file holding the control-plane bearer token for OAuth Model Gateway routes (typed `str` so Nix never copies secrets into `/nix/store`).";
      };

      oauthNoCfAccess = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "When true, omit Cloudflare Access headers on OAuth Model Gateway routes while still sending them to the default / `apiKey` endpoint.";
      };

      cfAccessOnlyDefault = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "When true, send Cloudflare Access headers ONLY to `gatewayUrl` (omitting them from mode-specific route overrides).";
      };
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

    webhooks = {
      enable = lib.mkEnableOption "signed GitHub webhook and cron trigger ingress (`POST /api/v1/webhooks/github`, `/api/v1/triggers`)";

      secretFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Absolute host path to an owner-only (`0600`) file holding the GitHub webhook HMAC-SHA256 shared secret (typed `str` so Nix never copies secrets into `/nix/store`). Required when `webhooks.enable = true`.";
      };

      stateDir = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional dedicated owner-only (`0700`) state directory holding `webhooks.db` (defaults to `<data_dir>/webhooks`; must never equal `<data_dir>` root).";
      };

      githubTokenFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional absolute host path to an owner-only (`0600`) file holding a GitHub token for ADR 0002 marked PR comment and Check Run reporting (typed `str` so Nix never copies secrets into `/nix/store`).";
      };

      githubApiBase = lib.mkOption {
        type = lib.types.str;
        default = "https://api.github.com";
        description = "GitHub REST API base URL for PR comment and Check Run reporting (requires `githubTokenFile` when overridden).";
      };

      sweepIntervalSecs = lib.mkOption {
        type = lib.types.ints.positive;
        default = 30;
        description = "Interval in seconds between cron-trigger and GitHub report reconciliation sweeps.";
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
        assertion = cfg.effectsTunnelPublicKeys == [ ] || cfg.effectsSocket == null;
        message = "services.kata.control.effectsTunnelPublicKeys and services.kata.control.effectsSocket are mutually exclusive.";
      }
      {
        assertion =
          cfg.contentPlane != "r2"
          || (cfg.r2.endpoint != null && cfg.r2.bucket != null && cfg.r2.credentialsFile != null);
        message = "services.kata.control.r2.{endpoint,bucket,credentialsFile} must all be set when contentPlane = \"r2\".";
      }
      {
        assertion = !cfg.webhooks.enable || cfg.webhooks.secretFile != null;
        message = "services.kata.control.webhooks.secretFile must be set when services.kata.control.webhooks.enable = true.";
      }
      {
        assertion =
          !cfg.webhooks.enable
          || cfg.webhooks.githubApiBase == "https://api.github.com"
          || cfg.webhooks.githubTokenFile != null;
        message = "services.kata.control.webhooks.githubTokenFile must be set when services.kata.control.webhooks.githubApiBase is overridden.";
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
        ReadWritePaths = lib.unique (
          [
            cfg.stateDir
            cfg.identityDir
          ]
          ++ lib.optional (cfg.webhooks.enable && cfg.webhooks.stateDir != null) cfg.webhooks.stateDir
        );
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
        ++ lib.optional (
          cfg.effectsTunnelPublicKeys != [ ]
        ) "KATA_EFFECTS_TUNNEL_PUBLIC_KEYS=${lib.concatStringsSep "," cfg.effectsTunnelPublicKeys}"
        ++ lib.optional (
          cfg.gatewayTunnelPublicKeys != [ ]
        ) "KATA_GATEWAY_TUNNEL_PUBLIC_KEYS=${lib.concatStringsSep "," cfg.gatewayTunnelPublicKeys}"
        ++ lib.optional (
          cfg.gatewayTunnelDataUrls != [ ]
        ) "KATA_GATEWAY_TUNNEL_DATA_URLS=${lib.concatStringsSep "," cfg.gatewayTunnelDataUrls}"
        ++ lib.optional (cfg.effectsRepoName != null) "KATA_EFFECTS_REPO_NAME=${cfg.effectsRepoName}"
        ++ lib.optional (cfg.gatewayUrl != null) "KATA_GATEWAY_URL=${cfg.gatewayUrl}"
        ++ lib.optional (
          cfg.gateway.routes.apiKey != null
        ) "KATA_GATEWAY_URL_API_KEY=${cfg.gateway.routes.apiKey}"
        ++ lib.optional (
          cfg.gateway.routes.oauth != null
        ) "KATA_GATEWAY_URL_OAUTH=${cfg.gateway.routes.oauth}"
        ++ lib.optional (
          cfg.gateway.routes.claudeOauth != null
        ) "KATA_GATEWAY_URL_CLAUDE_OAUTH=${cfg.gateway.routes.claudeOauth}"
        ++ lib.optional (
          cfg.gateway.routes.chatgptOauth != null
        ) "KATA_GATEWAY_URL_CHATGPT_OAUTH=${cfg.gateway.routes.chatgptOauth}"
        ++ lib.optional (
          cfg.gateway.routes.googleOauth != null
        ) "KATA_GATEWAY_URL_GOOGLE_OAUTH=${cfg.gateway.routes.googleOauth}"
        ++ lib.optional (
          cfg.gateway.oauthControlTokenFile != null
        ) "KATA_GATEWAY_CONTROL_TOKEN_OAUTH_FILE=${cfg.gateway.oauthControlTokenFile}"
        ++ lib.optional cfg.gateway.oauthNoCfAccess "KATA_GATEWAY_OAUTH_NO_CF_ACCESS=true"
        ++ lib.optional cfg.gateway.cfAccessOnlyDefault "KATA_GATEWAY_CF_ACCESS_ONLY_DEFAULT=true"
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
        ]
        ++ lib.optionals cfg.webhooks.enable (
          [
            "KATA_WEBHOOK_SECRET_FILE=${cfg.webhooks.secretFile}"
            "KATA_GITHUB_API_BASE=${cfg.webhooks.githubApiBase}"
            "KATA_WEBHOOK_SWEEP_INTERVAL_SECS=${toString cfg.webhooks.sweepIntervalSecs}"
          ]
          ++ lib.optional (
            cfg.webhooks.stateDir != null
          ) "KATA_WEBHOOK_STATE_DIR=${cfg.webhooks.stateDir}"
          ++ lib.optional (
            cfg.webhooks.githubTokenFile != null
          ) "KATA_GITHUB_TOKEN_FILE=${cfg.webhooks.githubTokenFile}"
        );

        ExecStart = "${cfg.package}/bin/kata-control serve --config ${lib.escapeShellArg cfg.configFile} ${lib.escapeShellArgs cfg.extraArgs}";
      };
    };
  };
}
