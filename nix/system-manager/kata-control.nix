# Declarative `system-manager` module for `kata-control` on non-NixOS Linux hosts
# (ADR 0003 §10 Stage R). Reuses `nix/modules/kata-control.nix` options, webhooks,
# R2 config, and systemd hardening (`NoNewPrivileges`, `ProtectSystem=strict`,
# `ReadWritePaths`, optional `DynamicUser`).
{ kataDefaultPackage }:
let
  smLib = import ./lib.nix;
  nixosModule = import ../modules/kata-control.nix { inherit kataDefaultPackage; };
in
smLib.adaptNixosModule {
  roleName = "control";
  inherit nixosModule;
  allowDynamicUser = true;
}
