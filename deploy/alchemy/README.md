# Kata Topology B — Alchemy Stack (Cloudflare Edge + NixOS Metal)

This directory contains kata's **Alchemy** (`alchemy.run`) Infrastructure-as-Effects stack for **Topology B** ([ADR 0005](../../docs/spec/0005-two-topology-protocols.md) + [ADR 0006](../../docs/spec/0006-microvm-execution-provider.md)).

## Architectural Boundary

- **Nix** builds all immutable machine and capsule artifacts (`kata-*`, patched `youki`, pinned `firecracker` + `vmlinux`, and deterministic `env.erofs` toolchain images via `nix/mk-erofs-env.nix`).
- **Alchemy** provisions the Cloudflare edge (`R2` Content Plane bucket + `cloudflare/gateway/` Model Gateway Worker & SQLite `GatewayDO`) and wires URLs, bindings, and secrets.
- **Kata** stays 100% Rust/Starlark with zero Alchemy dependency on the runtime path.

## Quickstart

```bash
cd deploy/alchemy
npm install
npm run typecheck
```

Ensure Cloudflare credentials and secrets are available in the repo-root `.env` (or exported in your shell — see [`.env.example`](../../.env.example)):

- `CLOUDFLARE_API_TOKEN` (scoped Cloudflare API token; if your `.env` uses `CLOUDFLARE_API_KEY` for `deploy.mjs`, export `CLOUDFLARE_API_TOKEN="$CLOUDFLARE_API_KEY"` and unset `CLOUDFLARE_API_KEY`)
- `CLOUDFLARE_ACCOUNT_ID`
- `KATA_GATEWAY_CONTROL_TOKEN` (32+ random hex chars; bound as a Cloudflare secret)
- `ANTHROPIC_API_KEY` and/or `OPENAI_API_KEY` (optional; bound as Cloudflare secrets)
- Optional: `CF_WORKER_NAME`, `R2_BUCKET`, `KATA_GATEWAY_DOMAIN`, `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`

### Plan & Deploy

```bash
# Preview changes without mutating Cloudflare:
npm run plan

# Provision R2 bucket + Model Gateway Worker/DO:
npm run deploy

# Adopt an existing kata-gateway Worker / R2 bucket created previously by deploy.mjs:
KATA_ADOPT_EXISTING=1 npx alchemy deploy --adopt
```

### Local Emulation

```bash
npm run dev
```

Spins up local `workerd` + local R2 simulation via Alchemy without touching Cloudflare production resources.

### Render NixOS Topology B Module Config

Once deployed, generate a ready-to-import NixOS snippet for your KVM Linux node(s) (with zero secrets written into `/nix/store`):

```bash
node render-nixos-topology.mjs \
  --gateway-url https://kata-gateway.<subdomain>.workers.dev \
  --r2-endpoint https://<account_id>.r2.cloudflarestorage.com \
  --r2-bucket kata-cas \
  --control-url wss://kata-control.tailnet.ts.net:8440 \
  --isolation microvm \
  --out ./kata-topology-b.nix
```

## Firecracker EROFS Toolchain Images on R2

Build a deterministic Nix toolchain EROFS image once and publish it idempotently to the provisioned R2 bucket by SHA-256:

```bash
OUT=$(nix build --no-link --print-out-paths -f ../../nix/erofs-envs.nix python)
kata-worker env inspect "$OUT"
kata-worker env publish "$OUT" --r2-endpoint "https://$CLOUDFLARE_ACCOUNT_ID.r2.cloudflarestorage.com" --r2-bucket kata-cas
```

Pre-warm any Linux KVM node's local NVMe cache (or pass `--firecracker-env-manifest` to `kata-worker connect`):

```bash
kata-worker env pull "$OUT/manifest.json" \
  --cache-dir /mnt/nvme/kata-cache \
  --r2-endpoint "https://$CLOUDFLARE_ACCOUNT_ID.r2.cloudflarestorage.com" \
  --r2-bucket kata-cas
```

Any NixOS/Linux KVM `kata-node` fetches and SHA-256-verifies `<sha256>.erofs` into its local `NodeContentCache` and mounts it read-only as `/dev/vdb` (`/nix/store`) inside Firecracker microVMs — zero local Nix eval and zero `mkfs.erofs` on the execution hot path.
