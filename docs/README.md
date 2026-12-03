# kata Documentation

## Users & Operators

| Document | Purpose |
|---|---|
| [Quickstart](quickstart.md) | Build or install kata, certify an OCI or Firecracker worker, and run a workflow end-to-end. |
| [User Guide](user-guide.md) | Complete guide to Starlark authoring, `kata.toml`, Topologies A & B (local vs Cloudflare R2 + Workers Gateway), operations, and durable schemas. |
| [Workflow Examples](../workflows/examples/README.md) | Runnable Starlark packs demonstrating loops, branches, approvals, and hermetic builds. |

## Specification & Architecture

| Document | Purpose |
|---|---|
| [ADR 0001: Replacement Architecture](spec/0001-replacement-architecture.md) | Core engine design, content-hashed IR, capsules, and trust boundaries. |
| [ADR 0002: Effect Permits](spec/0002-effect-permits.md) | Accepted: idempotent forge intents (`forge_intents`) and Model Gateway mark adoption (`adopted_gateway_marks`). |
| [ADR 0003: Process Topology](spec/0003-process-topology.md) | Split-plane control, effects, gateway, and worker processes plus [TLA+ models](spec/models/0003/README.md). |
| [ADR 0004: MCP Workstation-Local Forms](spec/0004-mcp-workstation-local-forms.md) | Accepted: closed list of local `kata mcp` forms outside the HTTP API. |
| [ADR 0005: Two-Topology Protocols](spec/0005-two-topology-protocols.md) | Backend-neutral SHA-256 Content Plane (local CAS & Cloudflare R2 SigV4), NixOS nodes, and Cloudflare Gateway. |
| [ADR 0006: MicroVM Execution Provider](spec/0006-microvm-execution-provider.md) | Accepted: hardware-isolated Firecracker KVM microVMs, virtio-vsock transport, and zero-fallback `isolation = "microvm"` routing. |
| [Protected Properties](spec/protected-properties.md) | Every security/correctness property and shipped construct, checked against [test/ledgers/protected-properties.toml](../test/ledgers/protected-properties.toml). |

## Contributors

Start with [CONTRIBUTING.md](../CONTRIBUTING.md) and [AGENTS.md](../AGENTS.md).

| Document | Purpose |
|---|---|
| [Verification](dev/verification.md) | L0/L1/L2/L3 gates, `kata-eval`, feasibility probes, and the diff-routing table read by `just verify`. |
| [Nanocode Harness](dev/nanocode.md) | How kata pins nanocode, patches vendored Code Mode (`vendor/`), and verifies byte-for-byte parity. |
