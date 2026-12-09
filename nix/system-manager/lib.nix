# Shared adapter projecting kata's NixOS modules (`nix/modules/kata-*.nix`) onto
# `numtide/system-manager` for non-NixOS Linux hosts (Ubuntu, Debian, Arch,
# Omarchy — ADR 0003 §10 Stage R) without duplicating options or hardening.
#
# Target surface (strictly `system-manager`-supported options):
# - `config.systemd.services.*` (`enable = true`, optional `DynamicUser = true`)
# - `config.environment.etc.*` (`systemd/system/*.slice`, `tmpfiles.d/*.conf`,
#   `sysctl.d/*.conf`, `nix/*-substituters.conf`)
# - `config.environment.systemPackages`
#
# NixOS-only top-level options (`users.*`, `boot.*`, `nix.settings`,
# `systemd.slices`, `systemd.tmpfiles`, `assertions`) are never emitted;
# module assertions are enforced directly via `lib.assertMsg` when enabled.
{
  adaptNixosModule =
    {
      roleName,
      nixosModule,
      allowDynamicUser ? true,
    }:
    {
      config,
      lib,
      pkgs,
      ...
    }@args:
    let
      raw = nixosModule args;
      cfg = config.services.kata.${roleName};
      rawCfg =
        if (raw.config._type or null) == "if" then raw.config.content else raw.config;

      unwrapOverride =
        val: if builtins.isAttrs val && (val._type or null) == "override" then val.content else val;

      formatIniValue =
        val:
        let
          v = unwrapOverride val;
        in
        if builtins.isBool v then
          if v then "yes" else "no"
        else
          toString v;

      renderSlice =
        slice:
        let
          sliceLines = lib.mapAttrsToList (k: v: "${k}=${formatIniValue v}") (slice.sliceConfig or { });
        in
        ''
          [Unit]
          Description=${slice.description or "kata systemd slice"}

          [Slice]
          ${lib.concatStringsSep "\n" sliceLines}
        '';

      renderSysctl =
        sysctlAttrs:
        lib.concatStringsSep "\n" (
          lib.mapAttrsToList (k: v: "${k} = ${toString (unwrapOverride v)}") sysctlAttrs
        )
        + "\n";

      renderNixSettings =
        settings:
        let
          formatSetting =
            v: if builtins.isList v then lib.concatStringsSep " " (map toString v) else toString v;
        in
        lib.concatStringsSep "\n" (
          lib.mapAttrsToList (k: v: "${k} = ${formatSetting (unwrapOverride v)}") settings
        )
        + "\n";

      # Enforce module assertions on leaf unit values rather than wrapping attrset
      # keys, keeping `lib.evalModules` option-key discovery strictly lazy.
      assertEnabled =
        value:
        lib.foldl' (
          acc: item:
          assert lib.assertMsg (!cfg.enable || item.assertion) item.message;
          acc
        ) value (rawCfg.assertions or [ ]);

      adaptService =
        _svcName: svc:
        let
          useDynamic = allowDynamicUser && (cfg.dynamicUser or false);
          baseServiceConfig = svc.serviceConfig or { };
          serviceConfig =
            (
              if useDynamic then
                (builtins.removeAttrs baseServiceConfig [
                  "User"
                  "Group"
                ])
                // {
                  DynamicUser = true;
                }
              else
                baseServiceConfig
            )
            // lib.optionalAttrs (baseServiceConfig ? ExecStart) {
              ExecStart = assertEnabled baseServiceConfig.ExecStart;
            };
        in
        svc
        // {
          enable = true;
          description = assertEnabled (svc.description or "");
          inherit serviceConfig;
        };

      slices = rawCfg.systemd.slices or { };
      tmpfilesRules = rawCfg.systemd.tmpfiles.rules or [ ];
      sysctlAttrs = rawCfg.boot.kernel.sysctl or { };
      nixSettings = rawCfg.nix.settings or { };
      adaptedServices = lib.mapAttrs adaptService (rawCfg.systemd.services or { });
      systemPackages = rawCfg.environment.systemPackages or [ ];
    in
    {
      options.services.kata.${roleName} =
        raw.options.services.kata.${roleName}
        // lib.optionalAttrs allowDynamicUser {
          dynamicUser = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = "Run this service with systemd `DynamicUser=yes` instead of a pre-created host account on non-NixOS `system-manager` hosts.";
          };
        };

      config = lib.mkIf cfg.enable {
        systemd.services = adaptedServices;
        environment.etc = lib.mkMerge [
          (lib.mapAttrs' (
            name: slice:
            lib.nameValuePair "systemd/system/${name}.slice" {
              text = renderSlice slice;
            }
          ) slices)
          (lib.mkIf (tmpfilesRules != [ ]) {
            "tmpfiles.d/kata-${roleName}.conf".text = lib.concatStringsSep "\n" tmpfilesRules + "\n";
          })
          (lib.mkIf (sysctlAttrs != { }) {
            "sysctl.d/99-kata-${roleName}.conf".text = renderSysctl sysctlAttrs;
          })
          (lib.mkIf (nixSettings != { }) {
            "nix/kata-${roleName}-substituters.conf".text = renderNixSettings nixSettings;
          })
        ];
        environment.systemPackages = systemPackages;
      };
    };
}
