# Quickstart

Get kata running locally in a few minutes with split-plane daemons (`kata-control`, `kata-effects`, `kata-worker`) and your choice of rootless OCI (`youki`) or Firecracker KVM (`microvm`) isolation.

## 1. Prerequisites

- **Linux x86-64** with systemd user session (delegated cgroup v2) and `git` (`user.name` and `user.email` configured).
- **[Nix](https://nixos.org/download/)** with `experimental-features = nix-command flakes`.
- **[Rust](https://rustup.rs/)** (`rust-toolchain.toml` auto-installs stable + `x86_64-unknown-linux-musl`).
- **For OCI isolation:** unprivileged user namespaces + AppArmor profile for pinned `youki`.
- **For Firecracker microVM isolation:** read/write access to `/dev/kvm`.

## 2. Install or Build the Binaries

### Option A: Install pre-built binaries with Nix (Cachix — fastest)

The flake declares `katacode.cachix.org`, so `--accept-flake-config` substitutes the pre-built binaries and pinned runtimes instead of compiling Rust or the guest kernel locally:

```sh
# Install the kata CLI, split-plane daemons, and static musl guest binaries onto PATH:
nix profile install github:N0xMare/kata --accept-flake-config

# Realize the pinned containment runtime(s) from Cachix:
nix build github:N0xMare/kata#youki --accept-flake-config -o .kata/youki-root
# Optional Firecracker KVM microVM (VMM 1.16.1 + PVH kernel 6.18.53):
nix build github:N0xMare/kata#firecracker --accept-flake-config -o .kata/firecracker-root
nix build github:N0xMare/kata#firecracker-kernel --accept-flake-config -o .kata/firecracker-kernel-root
```

To deploy those Nix-built binaries with `deploy/install-linux.sh` in step 3 without compiling from source, pass `--bin-dir "$(nix build github:N0xMare/kata --accept-flake-config --no-link --print-out-paths)/bin"` (it includes the static musl `kata-toolhost` and `kata-vm-init`). On NixOS, use `nixosModules.{kata-control,kata-gateway,kata-effects,kata-node,kata-server}` directly from the flake.

### Option B: Build from source

```sh
git clone https://github.com/N0xMare/kata && cd kata
cargo build --release --locked
cargo build --release --locked --target x86_64-unknown-linux-musl -p kata-toolhost -p kata-vm-init
```

Build (or substitute from `katacode.cachix.org`) the pinned containment runtime(s) via Nix:

```sh
# Rootless OCI (youki 0.7.0 with seccomp + patches):
nix build --accept-flake-config .#youki -o .kata/youki-root

# Optional Firecracker KVM microVM (VMM 1.16.1 + PVH kernel 6.18.53):
nix build --accept-flake-config .#firecracker -o .kata/firecracker-root
nix build --accept-flake-config .#firecracker-kernel -o .kata/firecracker-kernel-root
```

Verify your worker host before starting daemons:

```sh
./target/release/kata-worker certify --isolation oci
# and/or:
./target/release/kata-worker certify --isolation microvm
```

## 3. Deploy with systemd (Fastest Path)

Install the 4-daemon split-plane stack (`kata-control`, `kata-effects`, `kata-gateway`, `kata-worker`) under your user systemd session:

```sh
./deploy/install-linux.sh --mode user --role all --repo myrepo=/path/to/your/repo
systemctl --user daemon-reload
systemctl --user enable --now \
  kata-effects.service kata-gateway.service kata-control.service kata-worker.service
```

The installer copies the release binaries from `target/release` and the static musl `kata-toolhost` from `target/x86_64-unknown-linux-musl/release` (override with `--bin-dir` / `--musl-bin-dir`); a dynamically linked `kata-toolhost` is refused, so build it with `cargo build --release --locked --target x86_64-unknown-linux-musl -p kata-toolhost` first. With the default `--isolation oci` it provisions the pinned rootless `youki` provider when `kata-provider-youki` and `kata-oci-hook` are built; pass `--isolation microvm` to run the worker as a Firecracker KVM node instead. Re-running the installer is idempotent: tokens and keys you added to the `0600` env files are preserved. See [deploy/systemd/README.md](../deploy/systemd/README.md) for `--mode system` installation, gateway topologies and unit hardening details.

## 4. Manual 4-Terminal Bring-Up (Development)

Generate Ed25519 keys in dedicated owner-only identity directories (`IDENTITY_FORMAT = 1`) and admit a worker node:

```sh
./target/release/kata-control keygen --out-dir ./identity/control
./target/release/kata-worker keygen --out-dir ./identity/worker

./target/release/kata-control node token-create \
  --config kata.toml --identity-dir ./identity/control \
  --name node-1 --slots 2 --out ./identity/node-1.token.json
./target/release/kata-control node admit \
  --config kata.toml --identity-dir ./identity/control \
  --token-file ./identity/node-1.token.json \
  --pubkey "$(cat ./identity/worker/node.ed25519.pub)"
```

Start the isolated services:

```sh
# Terminal 1: VCS/forge effects daemon
./target/release/kata-effects \
  --repo /path/to/your/repo \
  --socket ./data/effects.sock \
  --control-pubkey "$(cat ./identity/control/control.ed25519.pub)"

# Terminal 2: Control plane (add --gateway-url and --r2-* for Topology B)
./target/release/kata-control serve \
  --config kata.toml \
  --identity-dir ./identity/control \
  --effects-socket ./data/effects.sock \
  --content-plane-listen 127.0.0.1:8401 \
  --content-plane-token dev-cp-token \
  --node-session-listen 127.0.0.1:8402

# Terminal 3: Execution worker inside delegated cgroup v2 (`oci` or `microvm`)
systemd-run --user --scope -p Delegate=yes -- \
  ./target/release/kata-worker connect \
  --isolation microvm \
  --control-url ws://127.0.0.1:8402/ws \
  --control-pubkey "$(cat ./identity/control/control.ed25519.pub)" \
  --identity-dir ./identity/worker \
  --state-dir ./data/worker \
  --content-plane-url http://127.0.0.1:8401 \
  --content-plane-token dev-cp-token
```

## 5. Run Your First Workflow

Save a minimal Starlark workflow as `hello-microvm.star`:

```python
fc_rw = sandbox_profile(workspace = "rw", net = "offline", isolation = "microvm")

hello = stage(
    id = "hello",
    agent = "shell",
    sandbox = fc_rw,
    produces_files = ["hello.txt"],
    run = """
printf 'kernel=%s\n' "$(uname -r)" > /work/hello.txt
printf '{"ok":true}\n'
""",
    outputs = {"ok": "boolean"},
)

workflow(
    "hello-microvm",
    description = "Minimal Firecracker microVM workflow",
    worktree_isolated = True,
    root = [hello],
)
```

Check, run, inspect, and promote to your repository's trunk:

```sh
./target/release/kata check ./hello-microvm.star
./target/release/kata run ./hello-microvm.star --watch
./target/release/kata ps
./target/release/kata promote <execution-id>
```

Next: read the [User Guide](user-guide.md) for agent configuration, loops/branches, Cloudflare R2 + Workers Model Gateway (Topology B), and operational management.
