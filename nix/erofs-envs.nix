# Ready-to-build Firecracker microVM EROFS toolchain environments (ADR 0006 v2).
#
# Each attribute builds a deterministic read-only `/nix/store` EROFS image
# (`$out/env.erofs` + `$out/manifest.json`) using `nix/mk-erofs-env.nix`:
#
#   nix build -o .kata/erofs-base   -f nix/erofs-envs.nix base
#   nix build -o .kata/erofs-python -f nix/erofs-envs.nix python
#   nix build -o .kata/erofs-node   -f nix/erofs-envs.nix node
#   nix build -o .kata/erofs-rust   -f nix/erofs-envs.nix rust
#
# Downstream repositories can call `nix/mk-erofs-env.nix` directly with their
# own `devShell` packages and upload `$out/env.erofs` to the Content Plane
# (Cloudflare R2 or local CAS) by its manifest SHA-256.
{
  pkgs ? import (import ./nixpkgs-pin.nix) {
    system = builtins.currentSystem;
  },
}:

let
  mkErofsEnv = import ./mk-erofs-env.nix { inherit pkgs; };

  floorRoots = [
    pkgs.pkgsStatic.busybox
    pkgs.pkgsStatic.getent
    pkgs.gitMinimal
    pkgs.cacert
  ];
in
{
  # Minimal kata capsule floor (busybox, getent, gitMinimal, cacert).
  base = mkErofsEnv {
    name = "kata-base";
    roots = floorRoots;
  };

  # Dynamically-linked Python 3 environment (glibc + python3 + coreutils + floor).
  python = mkErofsEnv {
    name = "kata-python";
    roots = floorRoots ++ [
      pkgs.python3Minimal
      pkgs.coreutils
    ];
  };

  # Dynamically-linked Node.js environment (glibc + nodejs + floor).
  node = mkErofsEnv {
    name = "kata-node";
    roots = floorRoots ++ [
      pkgs.nodejs_22
      pkgs.coreutils
    ];
  };

  # Dynamically-linked Rust toolchain environment (rustc + cargo + gcc + floor).
  rust = mkErofsEnv {
    name = "kata-rust";
    roots = floorRoots ++ [
      pkgs.rustc
      pkgs.cargo
      pkgs.gcc
      pkgs.coreutils
    ];
  };
}
