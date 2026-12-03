# Deterministic Nix closure -> read-only EROFS image builder for Firecracker
# microVMs (ADR 0006 v2).
#
# Takes any list of Nix root packages (e.g., busybox + git + cacert + rustc +
# cargo + nodejs + python3) and produces a bit-for-bit reproducible read-only
# EROFS image containing the COMPLETE transitive `/nix/store/*` closure, ready
# to be cached in the Content Plane (Cloudflare R2 or local CAS) by SHA-256 and
# mounted read-only at `/nix/store` (`/dev/vdb`) inside a Firecracker microVM.
#
# Usage:
#   mkErofsEnv = import ./nix/mk-erofs-env.nix { inherit pkgs; };
#   env = mkErofsEnv {
#     name = "my-repo-rust";
#     roots = [ pkgs.pkgsStatic.busybox pkgs.gitMinimal pkgs.cacert pkgs.rustc pkgs.cargo ];
#   };
#
# Outputs:
#   $out/env.erofs       — deterministic read-only EROFS image (root entries are
#                          `/nix/store` basenames, mounted directly at `/nix/store`)
#   $out/manifest.json   — SHA-256 digest, size, roots, closure paths, PATH
#                          entries, shell/env binary hints, and CA bundle path.
{
  pkgs ? import (import ./nixpkgs-pin.nix) {
    system = builtins.currentSystem;
  },
}:

{
  name,
  roots,
  pathPrepend ? null,
  # Default compression: lz4hc (level 9) — supported natively by Linux
  # CONFIG_EROFS_FS_ZIP=y in nix/firecracker-kernel.nix. Set to null for
  # uncompressed EROFS.
  compress ? "lz4hc,9",
}:

let
  inherit (pkgs) lib;
  closure = pkgs.closureInfo { rootPaths = roots; };
  effectivePathPrepend =
    if pathPrepend != null then
      pathPrepend
    else
      map (r: "${r}/bin") roots;

  metaSeed = pkgs.writeText "${name}-erofs-meta.json" (
    builtins.toJSON {
      schema = 1;
      label = name;
      system = pkgs.stdenv.hostPlatform.system;
      roots = map builtins.toString roots;
      path_prepend = effectivePathPrepend;
    }
  );
  compressArgs = lib.optionals (compress != null) [
    "-z"
    compress
  ];
in
pkgs.runCommand "kata-erofs-env-${name}"
  {
    nativeBuildInputs = [
      pkgs.erofs-utils
      pkgs.jq
    ];
    passthru = {
      inherit
        name
        roots
        closure
        ;
      pathPrepend = effectivePathPrepend;
    };
  }
  ''
    set -euo pipefail
    stage="$TMPDIR/store-stage"
    mkdir -p "$stage" "$out"

    # Copy every transitive store path in sorted order, preserving symlinks.
    while IFS= read -r store_path; do
      [ -n "$store_path" ] || continue
      base="$(basename "$store_path")"
      cp -a --no-preserve=ownership "$store_path" "$stage/$base"
    done < <(LC_ALL=C sort "${closure}/store-paths")

    mkfs.erofs \
      -T 0 \
      --all-time \
      --all-root \
      -x -1 \
      -U 00000000-0000-0000-0000-000000000000 \
      ${lib.escapeShellArgs compressArgs} \
      --quiet \
      "$out/env.erofs" \
      "$stage"

    sha256="$(sha256sum "$out/env.erofs" | awk '{print $1}')"
    size_bytes="$(stat -c '%s' "$out/env.erofs")"

    # Detect standard guest shim targets from the declared roots (in order).
    busybox_path=""
    sh_path=""
    env_path=""
    ssl_cert_file=""
    for root in ${lib.escapeShellArgs (map builtins.toString roots)}; do
      if [ -z "$busybox_path" ] && [ -x "$root/bin/busybox" ]; then
        busybox_path="$root/bin/busybox"
      fi
      if [ -z "$sh_path" ] && [ -x "$root/bin/sh" ]; then
        sh_path="$root/bin/sh"
      fi
      if [ -z "$env_path" ] && [ -x "$root/bin/env" ]; then
        env_path="$root/bin/env"
      fi
      if [ -z "$ssl_cert_file" ] && [ -f "$root/etc/ssl/certs/ca-bundle.crt" ]; then
        ssl_cert_file="$root/etc/ssl/certs/ca-bundle.crt"
      fi
    done
    if [ -z "$sh_path" ] && [ -n "$busybox_path" ]; then
      sh_path="$busybox_path"
    fi
    if [ -z "$env_path" ] && [ -n "$busybox_path" ]; then
      env_path="$busybox_path"
    fi

    # Keep only path_prepend entries whose bin/ directory actually exists.
    existing_path_prepend=()
    for entry in ${lib.escapeShellArgs effectivePathPrepend}; do
      if [ -d "$entry" ]; then
        existing_path_prepend+=("$entry")
      fi
    done
    path_prepend_json="$(printf '%s\n' "''${existing_path_prepend[@]}" | jq -R . | jq -s 'map(select(length > 0))')"
    closure_json="$(LC_ALL=C sort "${closure}/store-paths" | jq -R . | jq -s 'map(select(length > 0))')"

    jq -n \
      --slurpfile seed "${metaSeed}" \
      --arg sha256 "$sha256" \
      --argjson size_bytes "$size_bytes" \
      --argjson path_prepend "$path_prepend_json" \
      --argjson closure_store_paths "$closure_json" \
      --arg busybox_path "$busybox_path" \
      --arg sh_path "$sh_path" \
      --arg env_path "$env_path" \
      --arg ssl_cert_file "$ssl_cert_file" \
      '($seed[0]) + {
        sha256: $sha256,
        size_bytes: $size_bytes,
        path_prepend: $path_prepend,
        closure_count: ($closure_store_paths | length),
        closure_store_paths: $closure_store_paths,
        busybox_path: (if $busybox_path == "" then null else $busybox_path end),
        sh_path: (if $sh_path == "" then null else $sh_path end),
        env_path: (if $env_path == "" then null else $env_path end),
        ssl_cert_file: (if $ssl_cert_file == "" then null else $ssl_cert_file end)
      }' > "$out/manifest.json"
  ''
