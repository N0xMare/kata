# kata

kata is a durable, hermetic-first execution engine for agentic software workflows.
You author workflows in Starlark; kata statically checks the graph, lowers it to a content-hashed Rust execution IR, and runs every shell stage and coding-agent turn inside an isolated Linux capsule — either a rootless OCI container (pinned **youki**) or a hardware-isolated KVM microVM (pinned **Firecracker**).

**Platform:** Linux x86-64. Pre-1.0 — interfaces and durable schemas change without migration.

---

## Architecture

kata splits authority, side effects, model spend, and untrusted execution across dedicated processes connected by typed, authenticated protocols ([ADR 0003](docs/spec/0003-process-topology.md), [ADR 0005](docs/spec/0005-two-topology-protocols.md), [ADR 0006](docs/spec/0006-microvm-execution-provider.md)):

```mermaid
flowchart LR
    CLI["kata CLI / MCP"] -->|HTTP + SSE| CTRL["kata-control\n(Durable Authority + Scheduler)"]
    CTRL -->|Signed RPC| EFF["kata-effects\n(VCS / jj / Forge Permits)"]
    CTRL -->|Bearer Control API| GW["Model Gateway\n(kata-gateway or Cloudflare DO)"]
    CTRL <-->|mTLS / Ed25519 WS| W1["kata-worker (oci)\nRootless youki + seccomp"]
    CTRL <-->|mTLS / Ed25519 WS| W2["kata-worker (microvm)\nFirecracker KVM + virtio-vsock"]
    W1 & W2 -->|Direct CAS or R2 SigV4| CAS["Content Plane\n(Local CAS or Cloudflare R2)"]
    W1 & W2 -->|Ed25519 Signed Slices| GW
    GW --> LLM["Model Providers\n(Anthropic / OpenAI)"]
```

- **`kata-control`:** Single durable authority (`operational.db`, `stage_cache.db`, `ledger_events.db`). Compiles Starlark, admits programs, schedules stages by isolation class (`oci` or `microvm`, zero weaker fallback), mints short-lived spend slices and presigned R2 URLs, and replays state across restarts.
- **`kata-effects`:** Isolated VCS/forge daemon owning `jj`/git mutations and idempotent `forge_intents` permits — workers never touch the repository or forge credentials.
- **Model Gateway (`kata-gateway` or `cloudflare/gateway/`):** Holds all vendor LLM API keys, enforces per-attempt spend slices, records authoritative marks (adopted back into `operational.db`), and keeps workers credential-free.
- **`kata-worker`:** Stateless execution node running capsules under delegated cgroup v2 (`kata-capsules.slice`). Supports rootless OCI (`youki` + AppArmor + seccomp) and hardware-isolated Firecracker KVM microVMs (zero-NIC offline capsules with `kata-toolhost` over virtio-vsock and read-only Nix `erofs` closures).
- **`kata` CLI:** Thin zero-runtime operator client (`check`, `run`, `ps`, `show`, `promote`, `approve`, `mcp`).

---

## Install & Setup

### Requirements
- Linux x86-64, cgroup v2 with user delegation (`systemd` user/system slice), unprivileged user namespaces (for OCI) and/or `/dev/kvm` (for Firecracker microVMs).
- [Nix](https://nixos.org/download/) (`nix-command flakes`) for pinned containment runtimes and deterministic capsule environments.
- Rust via [rustup](https://rustup.rs/) (`rust-toolchain.toml` pins stable + `x86_64-unknown-linux-musl`).

### Install with Nix (pre-built via Cachix)
```sh
nix profile install github:N0xMare/kata --accept-flake-config
```
Installs all shipped binaries (`kata`, `kata-control`, `kata-gateway`, `kata-effects`, `kata-worker`, `kata-provider-{youki,firecracker}`, `kata-oci-hook`, and static musl `kata-toolhost` / `kata-vm-init`) plus `share/kata/` directly from `katacode.cachix.org` without compiling Rust. The flake also exports pinned runtime packages (`.#youki`, `.#firecracker`, `.#firecracker-kernel`) and declarative NixOS modules under [nix/modules/](nix/modules/).

### Build from source
```sh
git clone https://github.com/N0xMare/kata && cd kata
cargo build --release --locked
cargo build --release --locked --target x86_64-unknown-linux-musl -p kata-toolhost -p kata-vm-init
```

### Linux systemd deployment
Use [deploy/install-linux.sh](deploy/install-linux.sh) (`--mode user|system`, `--role`, `--repo NAME=PATH`, `--isolation oci|microvm`; pass `--bin-dir "$(nix build github:N0xMare/kata --accept-flake-config --no-link --print-out-paths)/bin"` to deploy the Cachix-cached Nix build without compiling) or the NixOS modules under [nix/modules/](nix/modules/). See [docs/quickstart.md](docs/quickstart.md) for a complete 5-minute walkthrough.

---

## Documentation & Repository Map

### Documentation
- [docs/quickstart.md](docs/quickstart.md) — Install, certify a worker (`oci` or `microvm`), and run your first workflow
- [docs/user-guide.md](docs/user-guide.md) — Configuration, Starlark workflows, Topologies A & B (R2 + Cloudflare Gateway), operations, and durable schemas
- [docs/spec/](docs/README.md#specification--architecture) — Architecture ADRs (0001–0006), protected properties, and TLA+ formal models
- [docs/dev/verification.md](docs/dev/verification.md) — L0/L1/L2 verification layers and diff-routing table
- [CONTRIBUTING.md](CONTRIBUTING.md) · [AGENTS.md](AGENTS.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)

### Repository layout
| Path | Contents |
|---|---|
| `bin/` | Shipped binaries: `kata` CLI, `kata-control`, `kata-worker`, `kata-effects`, `kata-gateway`, `kata-provider-{youki,firecracker}`, `kata-toolhost`, `kata-vm-init`, `kata-eval` |
| `crates/` | Workspace Rust libraries and per-crate integration test suites (`361` test files across `crates/` and `bin/`) |
| `cloudflare/` | Zero-dependency Cloudflare Workers + SQLite Durable Object Model Gateway (`cloudflare/gateway/`) |
| `workflows/` | Starlark standard library (`std/`), runnable examples (`examples/`), and smoke workflows (`smoke/`) |
| `deploy/` & `nix/` | Linux `systemd` units + installer (`deploy/install-linux.sh`), NixOS modules, and pinned `youki`/Firecracker/kernel derivations |
| `config/` | Example `kata.toml` and build-time pins (`youki-pin.toml`, `firecracker-pin.toml`) |
| `test/` | Committed eval tasks (`test/eval/`), workflow fixtures (`test/fixtures/`), and machine-checked verification ledger (`test/ledgers/`) |
| `scripts/` | L0/L1/L2 gate runners, diff router (`dev-loop.py`), TLA+ model checker, and secret scanner (`evidence-sanitize.py`) |
| `vendor/` | Upstream-tracked vendored `nanocode-code-mode-engine` + kata patch |

---

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Third-party attributions and modifications are recorded in [NOTICE](NOTICE).
