# Declarative `system-manager` module for `kata-effects` on non-NixOS Linux hosts
# (ADR 0003 §10 Stage R). Reuses `nix/modules/kata-effects.nix` options and
# systemd hardening (`NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths`,
# optional `DynamicUser`).
{ kataDefaultPackage }:
let
  smLib = import ./lib.nix;
  nixosModule = import ../modules/kata-effects.nix { inherit kataDefaultPackage; };
in
smLib.adaptNixosModule {
  roleName = "effects";
  inherit nixosModule;
  allowDynamicUser = true;
}
