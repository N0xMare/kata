# Linux Systemd Deployment (Ubuntu / Arch / Omarchy / Debian)

This directory ships production systemd units and a single bootstrap installer
(`deploy/install-linux.sh`) for running kata on standard Linux distributions
without NixOS. NixOS hosts should use the declarative modules under
[`nix/modules/`](../../nix/modules/) instead.

All four kata daemons speak `sd_notify(3)` natively (`READY=1`, `WATCHDOG=1`,
`STOPPING=1`) and run with `Type=notify` and `KillMode=control-group`.
`kata-control` sends `READY=1` only after `nix store verify` has checked its
Nix environment closure (several GiB with toolchain caches), so its units set
`TimeoutStartSec=300` in place of systemd's 90s default start timeout.

## Two Deployment Modes

### 1. Single-Workstation User Mode (`--mode user`)

Zero root required. Installs binaries into `~/.local/bin`, config into
`~/.config/kata/`, durable state into `~/.local/share/kata/`, and `systemd --user`
units from [`user/`](user/) into `~/.config/systemd/user/`.

Ideal for dogfooding kata on your workstation (e.g., Omarchy or Ubuntu desktop)
against local repositories:

```bash
# Build release binaries once, plus the static musl toolhost that runs inside capsules
cargo build --release --locked
cargo build --release --locked --target x86_64-unknown-linux-musl -p kata-toolhost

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
> Linux desktops) and a provisioned pinned `youki` external provider. When
> `kata-provider-youki` and `kata-oci-hook` are in `--bin-dir`, the installer
> provisions them (with the static `toolhost/kata-toolhost`) into
> `<worker-state>/providers` and writes its address to `<worker-state>/provider.env`
> (`0600`); otherwise run `kata-worker sandbox install-external-provider --name youki <provider-dir>`.

### Installer behaviour

- **Binaries.** Copied from `--bin-dir` (default `target/release`, then
  `target/debug`). `kata-toolhost` (and `kata-vm-init` for `--isolation microvm`)
  is taken from `--musl-bin-dir` (default `target/x86_64-unknown-linux-musl/<profile>`)
  first; a dynamically linked one is refused with the musl build command. Each
  binary is installed atomically, so an existing symlink such as
  `~/.local/bin/kata -> target/release/kata` is replaced, never written through.
- **Isolation.** `--isolation oci` (default) sets `KATA_EXTERNAL_PROVIDER_STORE` and
  `KATA_EXTERNAL_EXECUTION_PROVIDER=youki`; `--isolation microvm` sets
  `KATA_ISOLATION_CLASS=microvm` and installs `kata-provider-firecracker`,
  `kata-vm-init` and `kata-toolhost` when built.
- **Paths.** A default install keeps the units' portable specifiers
  (`%h/.local/share/kata`, `%E/kata`, `%h/.local/bin`; or `/var/lib/kata-*`,
  `/etc/kata`, `/usr/local/bin`). `--state-dir`, `--config-dir` and
  `--install-bin-dir` are rewritten into the installed units.
- **PATH.** `control.env`, `effects.env` and `worker.env` carry a deterministic
  `PATH` (install dir, `~/.local/bin` and `~/.nix-profile/bin` in user mode,
  `/nix/var/nix/profiles/default/bin`, the system bin dirs) so `nix`, `jj`, `git`
  and `gh` resolve under systemd.
- **Re-runs & slots.** Tokens are never rotated, and keys you add to the `0600` env files
  (`ANTHROPIC_API_KEY`, `KATA_R2_*`, `KATA_STDLIB_DIR`, `KATA_EFFECTS_COMMIT_*`, ...)
  are preserved; a secret found in `worker.env` is dropped. Existing `KATA_NODE_SLOTS`
  is preserved when `--slots` is omitted; on co-located `control` + `worker` hosts,
  re-running with `--slots N` also syncs the local worker's granted ceiling in
  `admission.db` via `kata-control node set-slots --pubkey`.
- **`--repo NAME=PATH`** is validated (non-empty name and path) before anything is
  written. `--stdlib-dir PATH` sets `KATA_STDLIB_DIR` for `kata-control` (refused
  under `/home` in system mode, which `ProtectHome=yes` hides).
- **Ordering.** Units only order themselves: effects and gateway start before
  control (`After=`), control before workers. In user mode control `Wants=` effects
  and the worker `Wants=` control; no unit `Requires=` another, and none pulls in
  the gateway, which may be remote.
- **`--enable`** runs `systemctl [--user] daemon-reload`, then `enable` and
  `restart` of the installed units in that dependency order. `restart` (not
  `enable --now`, a no-op on an active unit) makes a re-run over a running stack
  an in-place upgrade onto the new binaries, units and env files. With
  `--dry-run` it only logs the `systemctl` commands it would run.

### Gateway topologies

| Roles on this host | `control.env` |
| --- | --- |
| `--role all`, or `control` + `gateway` | `KATA_GATEWAY_URL=http://<gateway-bind>` and the `KATA_GATEWAY_CONTROL_TOKEN` shared with `gateway.env` |
| `--role control`, no `--gateway-url` | no gateway keys: model turns are refused until one is configured |
| `--role control --gateway-url <URL>` (remote / Cloudflare, Topology B) | `KATA_GATEWAY_URL=<URL>`; the token comes from `--gateway-control-token-file`, the existing `control.env`, `$KATA_GATEWAY_CONTROL_TOKEN`, then `<config-dir>/gateway-control.token` — never minted; without one it is omitted with a warning |

`KATA_EFFECTS_SOCKET` is written to `control.env` only with the effects role on
this host or an explicit `--effects-socket PATH`.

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

Then admit each execution node with the single-use `JoinToken` handshake:

```bash
# On the worker host: mint the node identity (prints its public key hex)
sudo -u kata-node kata-worker keygen --out-dir /var/lib/kata-node/identity

# Copy /var/lib/kata-control/identity/control.ed25519.pub from the control host to
# /var/lib/kata-node/control.ed25519.pub on the worker host (KATA_CONTROL_PUBKEY).

# On the control host: create the join token and admit the node's public key
sudo -u kata-control kata-control node token-create --config /etc/kata/kata.toml \
  --name ubuntu-01 --slots 4 --out /tmp/join.json
sudo -u kata-control kata-control node admit --config /etc/kata/kata.toml \
  --token-file /tmp/join.json --pubkey <worker-pubkey-hex>
```

For a Firecracker KVM node pass `--isolation microvm` on the worker host.

### Topology B Hybrid (Cloudflare R2 Content Plane + Cloudflare AI Gateway)

To offload CAS bytes to Cloudflare R2 and model requests through Cloudflare AI
Gateway while keeping Linux execution nodes on Ubuntu/Omarchy/Arch:

1. Pass `--role control --gateway-url <URL> --gateway-control-token-file <PATH>`
   (pass `--gateway-url` on subsequent re-runs as well, since `KATA_GATEWAY_URL`
   is managed by the installer and omitted when neither `--role gateway` nor
   `--gateway-url` is given). Then add `KATA_R2_ENDPOINT`, `KATA_R2_BUCKET`,
   `KATA_R2_REGION=auto`, `KATA_R2_ACCESS_KEY_ID`, and
   `KATA_R2_SECRET_ACCESS_KEY` to `control.env` (these operator-managed keys are
   preserved across re-runs).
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
bash ./deploy/install-linux.sh --self-test
```

It covers custom-path unit rewriting, the gateway topologies, symlink
replacement, `PATH`, re-run preservation, the musl toolhost, `--isolation
microvm`, `--repo` refusal, and `systemd-analyze verify` (including ordering
cycles) when available.
