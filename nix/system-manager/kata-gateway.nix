# Declarative `system-manager` module for `kata-gateway` on non-NixOS Linux hosts
# (ADR 0003 §10 Stage R). Reuses `nix/modules/kata-gateway.nix` options and
# systemd hardening (`NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths`,
# optional `DynamicUser`).
{ kataDefaultPackage }:
let
  smLib = import ./lib.nix;
  nixosModule = import ../modules/kata-gateway.nix { inherit kataDefaultPackage; };
in
smLib.adaptNixosModule {
  roleName = "gateway";
  inherit nixosModule;
  allowDynamicUser = true;
}
