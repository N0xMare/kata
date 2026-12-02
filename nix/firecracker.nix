# Pinned Firecracker VMM + EROFS tooling from kata's locked nixpkgs revision
# (ADR 0006). Realized from the same nixpkgs revision as `nix/youki.nix` so
# desktop and server nodes share identical `firecracker_sha256` digests in
# `FirecrackerMeasuredBasis`.
#
# Realize from the kata checkout:
#     nix build -o .kata/firecracker-root -f nix/firecracker.nix
{
  pkgs ? import (import ./nixpkgs-pin.nix) { system = builtins.currentSystem; },
}:

pkgs.symlinkJoin {
  name = "kata-firecracker-${pkgs.firecracker.version}";
  paths = [
    pkgs.firecracker
    pkgs.erofs-utils
  ];
  passthru = {
    firecracker = pkgs.firecracker;
    erofsUtils = pkgs.erofs-utils;
  };
}
