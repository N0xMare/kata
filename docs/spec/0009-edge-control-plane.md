# ADR 0009: Edge Control Plane (`ControlDO`) & Zero-Inbound-Port Outbound WSS Reverse Tunnels

- Status: Accepted
- Date: 2026-12-09
- Scope: zero-inbound-port outbound Ed25519 WSS reverse tunnels for `kata-effects`
  (`/internal/effects-ws`) and `kata-gateway` (`/internal/gateway-ws`); native
  `kata-control` tunnel acceptors and `tunnel://<gateway_id>` routing; shared
  `#![forbid(unsafe_code)]` sans-IO Rust core (`crates/control-core`) compiled to both
  native Linux and `wasm32-wasip1` (`crates/control-wasm`); digest-verified Starlark
  evaluation offload (`CompileBundle` / `BundleCompiled`); and Cloudflare Edge
  `ControlDO` (`cloudflare/control/`) with WebSocket Hibernation and Durable Object
  Alarms.
- Companion to / refines: [ADR 0003](0003-process-topology.md),
  [ADR 0005](0005-two-topology-protocols.md), and
  [ADR 0008](0008-intermittent-nodes.md).

## Context

ADR 0003 and ADR 0005 split `kata` into narrow, single-responsibility processes:
`kata-control` (durable authority + REST/SSE API), `kata-node` (stateless Linux OCI /
Firecracker capsule execution), `kata-effects` (isolated jj/git & forge worker), and
`kata-gateway` (credential-holding Model Gateway). ADR 0005 established outbound
WebSocket dialing for `kata-node` so execution hosts require zero inbound firewall ports,
while leaving two open operational gaps:

1. **Inbound control ports on residential/private Linux hosts:** `kata-effects` and
   residential Linux `kata-gateway` (needed for subscription OAuth modes such as
   `claude_oauth`, `chat_gpt_oauth`, and `google_oauth` that cannot run cleanly on
   shared cloud egress IPs) still expected `kata-control` to dial *inbound* to a Unix
   socket or TCP port. When `kata-control` runs in a different network or at the edge
   (`ControlDO`), exposing inbound ports on a developer workstation or home server
   violates zero-trust posture and requires reverse proxies or NAT pinholes.
2. **Always-on control-plane VM cost and semantic drift:** Hosting a solo-developer or
   team control plane on Cloudflare Workers + Durable Objects (`ControlDO`) with
   WebSocket Hibernation eliminates idle VM cost, but re-implementing kata's Ed25519
   authentication, 4-tier RBAC, ADR 0008 intermittent-node placement, escrow accounting,
   and DAG transitions in TypeScript would risk semantic drift from Rust `kata-control`.

## Decision

### 1. Hybrid Edge + Zero-Inbound-Port Topology

All Linux daemons behind NAT or residential firewalls dial **outbound** over `wss://`
(with optional Cloudflare Access Service Auth headers) to either native Linux
`kata-control` or Cloudflare Edge `ControlDO`:

```text
                      ┌──────────────────────────────────────────┐
   kata CLI / UI ────►│  Control Plane (kata-control OR          │
   REST + SSE         │  Cloudflare Worker + ControlDO + WASM)   │
                      │   ├─ /internal/node-ws     (NodeHello v3)│
                      │   ├─ /internal/effects-ws  (Tunnel v1)   │
                      │   └─ /internal/gateway-ws  (Tunnel v1)   │
                      └──────▲─────────────▲──────────────▲──────┘
                             │ outbound    │ outbound     │ outbound
                             │ WSS         │ WSS          │ WSS
               ┌─────────────┘             │              └──────────────┐
               │                           │                             │
   ┌───────────┴──────────┐    ┌───────────┴──────────┐     ┌────────────┴───────────┐
   │ Linux kata-node      │    │ Linux kata-effects   │     │ Residential Linux      │
   │ (zero inbound ports) │    │ (zero inbound ports) │     │ kata-gateway           │
   │ OCI / Firecracker    │    │ jj/git + gh creds    │     │ (--no-control-listen)  │
   │ + CompileBundle eval │    │                      │     │ /v1/* worker data plane│
   └───────────┬──────────┘    └──────────────────────┘     └────────────▲───────────┘
               │                                                         │
               ├──► Cloudflare R2 (presigned SHA-256 CAS transfers)      │
               └──► Worker model calls (/v1/*, Ed25519 signed, no creds)─┘
```

Operators may freely mix native `kata-control` with tunneled `kata-effects` /
`kata-gateway`, or deploy `ControlDO + R2 + residential Linux kata-gateway + outbound
Linux workers/effects` using the exact same wire contracts.

### 2. Canonical Outbound WSS Reverse Tunnel Wire Contract (v1)

Both `/internal/effects-ws` and `/internal/gateway-ws` share one mutual Ed25519
challenge-response handshake implemented identically by native `kata-control`,
`crates/control-core` (`wasm32-wasip1`), `kata-effects`, and `kata-gateway`.

#### 2.1 Domain Separation & Canonical Signing Bytes

- **Effects tunnel (`/internal/effects-ws`):**
  - `EFFECTS_TUNNEL_DOMAIN = b"kata.effects.tunnel.v1\0"`
  - `protocol_version = 1`, `role = "effects"`
- **Gateway control tunnel (`/internal/gateway-ws`):**
  - `GATEWAY_TUNNEL_DOMAIN = b"kata.gateway.tunnel.v1\0"`
  - `protocol_version = 1`, `role = "gateway"`
- **Canonical signing preimage:** `DOMAIN || label || canonical_json(payload)`, where:
  - `label` is `b"hello\0"` for `TunnelHello` and `b"welcome\0"` for `TunnelWelcome`.
  - `canonical_json(payload)` recursively sorts every JSON object's keys
    lexicographically and serializes compact JSON with zero insignificant whitespace
    (invariant under serializer map ordering).
- **Clock skew bound:** `|now_ms - timestamp_unix_ms| <= 300_000` (5 minutes) on both
  sides.
- **Optional Cloudflare Access Service Auth:** outbound dialers accept
  `--cf-access-client-id-file` / `--cf-access-client-secret-file` (owner-only `0600`
  regular files) or `CF_ACCESS_CLIENT_ID` / `CF_ACCESS_CLIENT_SECRET`, attaching
  `CF-Access-Client-Id` and `CF-Access-Client-Secret` to the HTTP Upgrade request and
  failing closed if only one of the pair is provided.

#### 2.2 Mutual Ed25519 Handshake Frames

1. **Frame 1 — `TunnelHello` (Client → Control, JSON text frame):**
   ```json
   {
     "kind": "tunnel_hello",
     "payload": {
       "gateway_id": "home-gw",
       "nonce_hex": "<64 lowercase hex>",
       "peer_id": "<non-empty peer identifier>",
       "protocol_version": 1,
       "public_key_hex": "<64 lowercase hex>",
       "role": "effects",
       "timestamp_unix_ms": 1733700000000
     },
     "signature_hex": "<128 lowercase hex>"
   }
   ```
   `gateway_id` is omitted (`None`) for `role = "effects"` and MUST be a canonical
   non-empty `[a-z0-9._-]` identifier (`<= 128` chars, no `..`) for `role = "gateway"`.
   `peer_id` MUST be `1..=128` printable non-whitespace characters.
   Control verifies `protocol_version == 1`, expected `role`, `peer_id` and
   `gateway_id` rules, 32-byte `nonce_hex`, 32-byte `public_key_hex` authorized in the
   pinned key set — and for `role = "gateway"`, pinned **per `gateway_id`** so a peer
   key authorized for `gw-a` cannot authenticate as or supersede `gw-b` (fail-closed if
   empty) — clock skew `<= 300_000` ms, and the Ed25519 signature. On refusal Control
   sends:
   ```json
   {"kind":"tunnel_refuse","code":"<snake_case>","reason":"..."}
   ```
   and closes the socket.

2. **Frame 2 — `TunnelWelcome` (Control → Client, JSON text frame):**
   ```json
   {
     "kind": "tunnel_welcome",
     "payload": {
       "control_nonce_hex": "<64 lowercase hex>",
       "control_public_key_hex": "<64 lowercase hex>",
       "peer_nonce_hex": "<echoed 64 hex>",
       "protocol_version": 1,
       "role": "effects",
       "timestamp_unix_ms": 1733700000050
     },
     "signature_hex": "<128 lowercase hex>"
   }
   ```
   The client verifies `protocol_version == 1`, expected `role`, exact match of
   `control_public_key_hex` against pinned `--control-public-key`, exact match of
   `peer_nonce_hex` against its freshly generated nonce, clock skew `<= 300_000` ms,
   and the Ed25519 signature before accepting any control frames.

#### 2.3 Multiplexed Post-Welcome Frames

- **Heartbeat (both tunnels):** `{"kind":"ping","ts_ms":<u64>}` ↔
  `{"kind":"pong","ts_ms":<u64>}`.
- **Effects tunnel (`/internal/effects-ws`):**
  - Control → Effects: `{"kind":"effects_rpc_request","stream_id":"<ulid>","envelope":<SignedRequestEnvelope>}`
  - Effects → Control: `{"kind":"effects_rpc_response","stream_id":"<ulid>","envelope":<SignedResponseEnvelope>}`
  - Closure-bearing VCS callbacks on the same `stream_id`:
    `{"kind":"effects_rpc_callback","stream_id":"<ulid>","callback":<CallbackRequest>}` ↔
    `{"kind":"effects_rpc_callback_reply","stream_id":"<ulid>","reply":<CallbackResponse>}`.
  - Bounds: max frame size `16 MiB`, max `64` concurrent in-flight streams, exponential
    reconnect backoff, clean superseding of stale connections on reconnect, and graceful
    `SIGTERM` shutdown.
  - `kata-effects --control-url` is mutually exclusive with `--socket` and `--listen`
    and binds **zero** inbound TCP or Unix domain sockets.
- **Gateway control tunnel (`/internal/gateway-ws`):**
  - Control → Gateway:
    `{"kind":"gateway_http_request","request_id":"<ulid>","method":"GET"|"POST"|"DELETE","path_and_query":"/control/v1/...","headers":[["k","v"],...],"body_b64":"<base64>"}`
  - Gateway → Control:
    `{"kind":"gateway_http_response","request_id":"<ulid>","status":200,"headers":[["k","v"],...],"body_b64":"<base64>"}`
  - **Fail-closed control surface boundary:** `kata-gateway`'s tunnel dispatcher MUST
    enforce BEFORE calling `tower::ServiceExt::oneshot`:
    1. Method strictly in `{"GET", "POST", "DELETE"}`.
    2. Both raw and percent-decoded path strictly starts with `"/control/v1/"` (non-empty
       suffix), with zero `..` / `.` segments, zero `//`, zero backslashes, zero
       control/NUL characters, and zero `#` fragments — refusing everything else (including
       `/v1/*` and `/healthz`) with `403 Forbidden`.
    3. Decoded request and response bodies bounded to `<= 4 MiB` (WS frame cap `8 MiB`),
       concurrent in-flight requests bounded to `<= 64`, and all hop-by-hop + Cloudflare
       Access headers stripped.
    4. Dispatched exclusively against `gateway_control_router` (containing only
       `/control/v1/*` routes, including `/control/v1/healthz`).
  - `kata-gateway --no-control-listen` strips `/control/v1/*` from its TCP listener so
    inbound TCP exposes only worker `/v1/*` data-plane proxy routes and `/healthz`,
    while all control calls arrive exclusively over the outbound WSS tunnel.
  - Native `kata-control` mounts `/internal/effects-ws` and `/internal/gateway-ws` on
    its `--node-session-listen` port (authorized by `--effects-tunnel-public-key <pubkey>`
    and per-gateway `--gateway-tunnel-public-key <gateway_id>=<pubkey>`) and supports
    `tunnel://<gateway_id>` control routes in `GatewayRouteTable`. Every
    `tunnel://<gateway_id>` route MUST also declare its worker-reachable HTTP(S)
    data-plane URL via `--gateway-tunnel-data-url <gateway_id>=<http(s)://...>` so
    `GatewaySliceGrant.gateway_url` handed to `kata-worker` is always a valid HTTP(S)
    data-plane URL while `operational.db` keys slices, generations, and adopted marks
    under control-plane `gateway_id = "tunnel://<gateway_id>"`. Tunneled gateways
    trigger admission-mirror and `gateway_generation` reconciliation automatically on
    connect.

### 3. Dual-Target Native + Rust→WASM `ControlDO` Architecture (Full Option A DAG Runner)

To eliminate semantic drift between native Linux `kata-control` and Cloudflare Edge
`ControlDO`, all pure IR, template rendering, cron evaluation, capsule assembly, and
12-construct DAG stepping logic lives in two `#![forbid(unsafe_code)]`, WASM-clean
crates compiled identically to `x86_64-unknown-linux-gnu` and `wasm32-wasip1`:

- **`crates/program-ir` (`kata-program-ir`):** Zero-`starlark`, zero-filesystem
  `ExecutionProgram` IR, canonical deterministic `kahns_sort` (`BTreeMap`/`IndexMap`),
  and fuel-bounded `minijinja` template rendering shared by `kata-program` and
  `kata-control-core`.
- **`crates/control-core` (`kata-control-core`):** Reuses `kata-types`, `kata-crypto`,
  `kata-program-ir`, and `ulid` directly with zero ambient clock, RNG, env, or I/O.
  Exposes a single deterministic entry point `dispatch(ControlCoreCommand) ->
  ControlCoreResponse` parameterized by explicit `now_ms`, `now_boottime_ns`, and
  `rng_hex`, covering:
  - Canonical `CONTROL_DO_SCHEMA_VERSION = 2` (`control-v2`) SQLite DDL with fail-closed
    `v1` refusal (`executions` with `stepper_snapshot_json`, `execution_transitions`,
    `execution_approvals`, `execution_steering`, `execution_stepper_events`,
    `execution_timers`, `execution_input_waits`, `execution_children`, `cas_objects`,
    `triggers`, `webhook_deliveries`, `nodes`, `node_leases`, `gateway_slices`,
    `adopted_gateway_marks`, `gateway_budget_scopes`, `api_audit_log`,
    `compile_requests`).
  - Complete 12-construct sans-IO DAG stepper (`crates/control-core/src/stepper/`:
    `init_dag`, `step_dag`, `replay_dag`, `verify_compiled_program`, `next_cron_fire`)
    supporting parallel fan-out/fan-in, conditionals, approval gates with guidance,
    timers, human input waits, loops with `max_iterations`/quorum/`OnMaxAction`/rollover,
    `OwnedPaths`, subworkflows, budget halts, and byte-exact deterministic replay.
  - Pure sans-IO canonical capsule & wire frame builder
    (`crates/control-core/src/capsule.rs::assemble_capsule_dispatch`) producing
    canonical `Capsule` bytes, empty `TreeManifest` bytes, real ULIDs, and exact
    `ControlToNodeFrame::Dispatch(DispatchFrame::Capsule(CapsuleAssignment))`
    (`#[serde(deny_unknown_fields)]`) verified against real Rust wire decoders.
  - Shared 5-field UTC cron engine (`crates/control-core/src/cron.rs`, also delegated
    to by native `crates/api/src/webhooks/{cron,trigger}.rs`).
  - `kata.v2.api.token` Ed25519 verification and 4-tier RBAC (`Viewer < Submitter <
    Operator < Admin`) + repo/workflow allowlists + per-principal spend caps.
  - `NodeHello` v3 verification (`kata.node.session.v3\0`), ADR 0008 availability &
    suspend-window fencing, `ControlWelcome` signing, intake settlement, and ADR 0009
    `TunnelHello` / `TunnelWelcome` verification & signing (including signed
    `member_transfer_mode = "presigned_r2"` for zero-RAM effects callbacks).
- **`crates/control-wasm` (`wasm32-wasip1`, `[profile.wasm-release]` + optional `wasm-opt -Oz`):**
  Thin `#![forbid(unsafe_code)]` WASI Preview 1 binary reading bounded JSON commands
  from `stdin` (16 MiB cap) and writing responses to `stdout`. Its compiled import table
  is verified in CI (`crates/control-wasm/tests/wasm_contract.rs`) to contain ONLY the
  closed allowlist `fd_read`, `fd_write`, `environ_get`, `environ_sizes_get`,
  `proc_exit`, and `random_get` (from `libstd` SipHash `RandomState` initialization;
  stubbed in `wasm-bridge.ts` with a fixed deterministic `0x5a` fill — NEVER
  `crypto.getRandomValues` — with zero `clock_time_get`, `poll_oneoff`, `path_*`, or
  `sock_*`).
- **`cloudflare/control/` (`ControlDO` + Worker, modularized ESM):**
  - Clean ESM modules (`types.ts`, `crypto-utils.ts`, `r2-presign.ts`, `wasm-bridge.ts`,
    `control-do.ts`, `worker.ts`) plus bundled `crates/api/web-dist/` Cockpit UI assets
    served from the Worker edge behind `verifyEdgeAccess` (`public, no-cache` + strong
    SHA-256 `ETag` → `304`, strict CSP, `nosniff`, zero DO wakeups; `deploy.mjs` fails
    closed on non-`--dry-run` deploys if `web-dist` is absent).
  - Single-transaction atomic stepper/gate/timer/effect persistence across DO
    hibernation, durable `dispatch_retry` alarm wakes, fail-closed `410` on
    `/content/v1/blobs/*` & `/objects/*`, dual-auth `/content/v1/presign/*`
    (`KATA_CONTENT_PLANE_TOKEN` or Ed25519 `kata.v2.api.token`), Ed25519-signed
    `EffectsRpcRequest`/`ServerFrame` interop with zero-RAM presigned R2 callbacks,
    Hibernatable `/api/v1/events/ws` (auth frame, zero query-string tokens, monotonic
    `rowid` global replay), GitHub HMAC-SHA256 webhooks (`github:<delivery_id>`, `503`
    retry release) + durable cron DO Alarms, and atomic `POST /api/v1/admin/backup`
    exporting non-secret SQLite tables to R2 (`manifest.json` last, zero private keys).

### 4. Digest-Verified & Ed25519-Signed Starlark Evaluation Offload

Because Cloudflare Workers disallow spawning `kata-eval-child` (and Starlark execution
in untrusted bundles belongs inside a Linux seccomp sandbox), `ControlDO` offloads
bundle compilation to a connected `kata-node` over `/internal/node-ws`:

- `ControlToNodeFrame::CompileBundle { request_id, bundle_digest_hex, source_files, entry_file, inputs_json, subworkflows, expected_program_hash, deployment_facts_json }`
- `NodeToControlFrame::BundleCompiled { request_id, bundle_digest_hex, program_digest_hex, program_json, error, signature_hex }` (bounded at `MAX_WS_COMPILE_BUNDLE_RESULT_BYTES = 900 KiB`)
- `kata-node` recomputes the canonical sorted BLAKE3 `bundle_digest_hex` fail-closed
  before touching `kata-eval-child`, enforces bounded source size (`<= 4 MiB`) and clean
  relative paths (zero `..`, absolute paths, or NUL bytes), runs sandboxed
  `kata-eval-child`, and signs `BundleCompiled` with its Ed25519 node key under domain
  `COMPILE_BUNDLE_RESULT_SIGNING_DOMAIN = b"kata-compile-bundle-result-v1\0"`.
- `ControlDO` runs WASM `verify_compiled_program` (verifying the node Ed25519 signature
  against `nodes.public_key_hex`, `EXECUTION_PROGRAM_SCHEMA_VERSION`, carried
  seven-axis execution classes, and re-derived `program_hash`) **before** writing
  `compile_requests.status = 'compiled'`, preventing compile-cache poisoning.

## Consequences

- **Zero inbound ports for private hosts:** `kata-effects`, `kata-node`, and the control
  plane of residential Linux `kata-gateway` all dial outbound over mutually
  authenticated Ed25519 WSS, eliminating NAT pinholes and inbound control listeners.
- **Single source of truth for control semantics:** Native Linux `kata-control` and
  Cloudflare `ControlDO` share one Rust crypto/policy/protocol core and one outbound WSS
  wire contract, verified by native-vs-WASM byte-for-byte differential tests and real
  spawned-daemon end-to-end tests.
- **Operational trade-off:** `kata-control` with `tunnel://<gateway_id>` endpoints waits
  for tunneled gateways to dial in before running per-gateway admission-mirror
  reconciliation (while preserving immediate boot-time reconciliation for direct
  `http://`/`https://` gateways and holding post-restore node `Hello` until mirror
  adoption completes).

## Verification

- Unit and transport tests for canonical sorted-key signing, mutual Ed25519 handshake
  refusals, bounded concurrency, reconnect superseding, and strict `/control/v1/*` path
  enforcement in `crates/effects-rpc` and `crates/gateway`.
- Real spawned-daemon E2E proof in `bin/kata-control/tests/outbound_wss_tunnels_e2e.rs`
  spawning real `kata-control`, `kata-effects --control-url`, and `kata-gateway
  --control-url --no-control-listen` processes, independently asserting zero listening
  sockets on `kata-effects` via `/proc`, real VCS workspace RPCs on disk/git, real
  slice mint/settle + admission mirror reconciliation via second read-only SQLite
  handles on `gateway.db` and `admission_mirror.db`, fail-closed `403` path traversal
  refusal, reconnect recovery, and clean `SIGTERM` exit.
- Declarative NixOS module option and env-var parity tests in
  `bin/kata-control/tests/nixos_module_contract.rs`.
- Seeded deterministic simulation in `crates/control-core/tests/simulation.rs`, WASI
  import-table sans-IO guard in `crates/control-wasm/tests/wasm_contract.rs`,
  digest-verified `CompileBundle` tests in `crates/node-session` / `crates/worker`, and
  native-vs-WASM differential + `ControlDO` tests in `cloudflare/control/src/control.test.ts`.
