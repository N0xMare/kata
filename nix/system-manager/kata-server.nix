# Single-host Topology A `system-manager` composition module
# (`systemManagerModules.kata-server`, ADR 0003 §10 Stage R).
#
# Composes the `system-manager` `kata-control`, `kata-gateway`, `kata-effects`,
# and `kata-node` modules on one non-NixOS Linux host.
{
  kataControlModule,
  kataGatewayModule,
  kataEffectsModule,
  kataNodeModule,
}:
import ../modules/kata-server.nix {
  inherit
    kataControlModule
    kataGatewayModule
    kataEffectsModule
    kataNodeModule
    ;
}
