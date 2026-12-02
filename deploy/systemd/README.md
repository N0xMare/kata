# Linux Systemd Deployment (Ubuntu / Arch / Omarchy / Debian)

This directory ships production systemd units and a single bootstrap installer
(`deploy/install-linux.sh`) for running kata on standard Linux distributions
without NixOS. NixOS hosts should use the declarative modules under
[`nix/modules/`](../../nix/modules/) instead.

All four kata daemons speak `sd_notify(3)` natively (`READY=1`, `WATCHDOG=1`,
`STOPPING=1`) and run with `Type=notify` and `KillMode=control-group`.

## Two Deployment Modes

### 1. Single-Workstation User Mode (`--mode user`)

Zero root required. Installs binaries into `~/.local/bin`, config into
`~/.config/kata/`, durable state into `~/.local/share/kata/`, and `systemd --user`
units from [`user/`](user/) into `~/.config/systemd/user/`.

Ideal for dogfooding kata on your workstation (e.g., Omarchy or Ubuntu desktop)
against local repositories:

```bash
# Build release binaries once
cargo build --release --workspace \
  --bin kata --bin kata-control --bin kata-worker \
  --bin kata-effects --bin kata-gateway --bin kata-toolhost

# Stage binaries, config, Ed25519 keys, and systemd --user units
./deploy/install-linux.sh --mode user --role all \
  --repo kata=/path/to/kata

# Optional: add provider API key(s) to ~/.config/kata/gateway.env (chmod 0600)
# Then start the stack:
systemctl --user daemon-reload
systemctl --user enable --now \
  kata-effects.service kata-gateway.service kata-control.service kata-worker.service

# Check status from the kata CLI
kata status
kata workers
```

> Note: User-mode rootless OCI capsules require cgroup v2 delegation on the user
> session (`Delegate=yes` on `user@<uid>.service`, standard on modern systemd
> Linux desktops) and a provisioned pinned `youki` external provider
> (`kata-worker sandbox install-external-provider --name youki <provider-dir>`).

### 2. Multi-Host Headless System Mode (`--mode system`)

For dedicated Ubuntu/Arch/Debian servers running under per-role system accounts
(`kata-control`, `kata-node`, `kata-effects`, `kata-gateway`) with strict
systemd sandboxing (`ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`,
`NoNewPrivileges=yes`, owner-only `0700` state directories, and
`kata-capsules.slice` cgroup v2 delegation with `KillSignal=SIGKILL` /
`WatchdogSignal=SIGKILL` double-fault backstops).

Install per role on each host:

```bash
# Host A — control plane + effects + gateway
sudo ./deploy/install-linux.sh --mode system \
  --role control --role effects --role gateway \
  --repo myapp=/var/lib/kata-effects/repos/myapp

# Host B, C, D — execution nodes (zero inbound ports, zero vendor secrets)
sudo ./deploy/install-linux.sh --mode system \
  --role worker \
  --control-url ws://<control-host>:8440 \
  --content-plane-url http://<control-host>:8450
```

Then enroll each execution node using the single-use `JoinToken` handshake:

```bash
# On control host:
kata-control node token-create --config /etc/kata/kata.toml --name ubuntu-01 --slots 4 --out /tmp/join.json

# On worker host (copy join.json and /var/lib/kata-control/control.ed25519.pub):
sudo -u kata-node kata-worker enroll --token /tmp/join.json --state-dir /var/lib/kata-node

# Back on control host:
kata-control node admit --config /etc/kata/kata.toml --token /tmp/join.json --pubkey <worker-pubkey-hex>
```

### Topology B Hybrid (Cloudflare R2 Content Plane + Cloudflare AI Gateway)

To offload CAS bytes to Cloudflare R2 and model requests through Cloudflare AI
Gateway while keeping Linux execution nodes on Ubuntu/Omarchy/Arch:

1. In `control.env`, configure `KATA_R2_ENDPOINT`, `KATA_R2_BUCKET`,
   `KATA_R2_REGION=auto`, `KATA_R2_ACCESS_KEY_ID`, and
   `KATA_R2_SECRET_ACCESS_KEY` (and point `KATA_GATEWAY_URL` at your Cloudflare
   AI Gateway Worker URL or local `kata-gateway`).
2. In `gateway.env` (if using local `kata-gateway` upstream of Cloudflare AI
   Gateway), set `KATA_ANTHROPIC_BASE_URL` / `KATA_OPENAI_BASE_URL` to your
   Cloudflare AI Gateway endpoint.
3. Execution nodes (`worker.env`) NEVER receive R2 keys, provider API keys, or
   GitHub tokens — only `KATA_CONTROL_URL`, `KATA_CONTROL_PUBKEY`, and
   `KATA_CONTENT_PLANE_URL` / `KATA_CONTENT_PLANE_TOKEN` (when using local CAS).

## Self-Test

Verify the installer, generated env files, permissions, and unit syntax in an
isolated temporary directory without touching your system or `$HOME`:

```bash
./deploy/install-linux.sh --self-test
```
