# Declarative `system-manager` module for `kata-node` on non-NixOS Linux hosts
# (ADR 0003 §10 Stage R). Reuses `nix/modules/kata-node.nix` options,
# `KATA_FIRECRACKER_HARNESS_BIN`, `warmSnapshots`, `buildCache`, and `jailer`
# hardening, placing `kata-capsules.slice`, sysctl, tmpfiles, and Nix
# substituter configs under `config.environment.etc`.
{
  kataDefaultPackage,
  youkiDefaultPackage,
  firecrackerDefaultPackage,
  firecrackerKernelDefaultPackage,
  nodeEnvDefaultPackage,
}:
let
  smLib = import ./lib.nix;
  nixosModule = import ../modules/kata-node.nix {
    inherit
      kataDefaultPackage
      youkiDefaultPackage
      firecrackerDefaultPackage
      firecrackerKernelDefaultPackage
      nodeEnvDefaultPackage
      ;
  };
in
smLib.adaptNixosModule {
  roleName = "node";
  inherit nixosModule;
  # Rootless OCI (`newuidmap` / `/etc/subuid`) requires a persistent host user.
  allowDynamicUser = false;
}
