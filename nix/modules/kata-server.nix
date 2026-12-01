# Single-host Topology A NixOS composition module (`nixosModules.kata-server`).
#
# Composes `kata-control`, `kata-gateway`, `kata-effects`, and `kata-node` on
# one NixOS host under separate dedicated system UIDs wired over loopback /
# local Unix sockets.
{
  kataControlModule,
  kataGatewayModule,
  kataEffectsModule,
  kataNodeModule,
}:
{
  config,
  lib,
  ...
}:
let
  cfg = config.services.kata.server;
in
{
  imports = [
    kataControlModule
    kataGatewayModule
    kataEffectsModule
    kataNodeModule
  ];

  options.services.kata.server = {
    enable = lib.mkEnableOption "single-host all-Linux kata server (kata-control + kata-node + optional gateway/effects)";
  };

  config = lib.mkIf cfg.enable {
    services.kata.control.enable = lib.mkDefault true;
    services.kata.node.enable = lib.mkDefault true;
    services.kata.node.controlUrl = lib.mkDefault "ws://${config.services.kata.control.nodeSessionListenAddress}";
  };
}
