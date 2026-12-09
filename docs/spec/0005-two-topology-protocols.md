# ADR 0005: Two-topology protocols, SHA-256 content plane, NixOS nodes, and Cloudflare edge

- Status: Accepted
- Date: 2026-11-26 (accepted 2026-12-01)
- Scope: the protocol seams that let one `kata` engine deploy across **All-Linux Native**,
  **Linux + R2**, and **Cloudflare-Hybrid** topologies; the `sha2::Sha256` content-store
  digest; NixOS-first node packaging; Nix-only repository environments; and the bounded
  TypeScript runtime under `cloudflare/`.
- Companion to / refines: ADR 0001 and ADR 0003 ("What this refines").

## Context

ADR 0001 fixes `kata`'s trust boundaries and single rootless-OCI execution engine
(`youki`), and ADR 0003 separates the runtime into distinct roles: a thin CLI (`kata`),
the control plane (`kata-control`), the model gateway (`kata-gateway`), the VCS/forge
effects worker (`kata-effects`), and stateless execution nodes (`kata-node`).

That separation naturally divides `kata` into two clean layers:

1. **kata toolchain & client** (`kata` CLI, `kata-program`,
   `kata-client`, `kata mcp`): pure, zero-runtime-dependency authoring, static checking,
   fixture testing, and canonical Source Bundle packaging that runs natively on macOS
   and Linux.
2. **control plane & node/worker subsystems**: the durable control plane (`kata-control`),
   immutable content store (CAS), credential-holding model gateway (`kata-gateway` or
   `cloudflare/gateway/`), isolated VCS/forge effects worker (`kata-effects`), and Linux
   capsule execution nodes (`kata-node`).

Two operational needs remain open in ADR 0003:

- **Deployment flexibility without forked semantics.** Single-tenant solo developers and
  teams want either a 100% self-hosted **All-Linux Native** stack (zero cloud
  dependencies) or a **Cloudflare-backed** stack leveraging **Cloudflare R2** (zero-egress
  artifact & Nix binary cache storage) and **Cloudflare Workers / Durable Objects**
  (keeping LLM credentials, OAuth refresh serialization, pre-first-byte marks, and AI
  Gateway / Workers AI routing off Linux hosts—with an optional path to Durable Object
  control-plane hosting later).
- **Host and environment ergonomics.** Targeting Ubuntu 24 imperatively via `kata host
  setup` and `sudo kata host apparmor-install` creates operational drift (AppArmor
  path-pinning, cgroup delegation, `umask`, core-dump handlers), and real repositories
  require project toolchains beyond `kata`'s minimal `busybox` + `git` floor without
  turning `kata` into an unbounded maintainer of curated language environments.

## Decision

### 1. One engine, three backend-neutral protocol seams

`kata` maintains one set of workflow semantics, checked IR contracts, and conformance
tests. Topologies vary only behind three narrow, versioned contracts:

| Seam | Contract | All-Linux Native | Cloudflare-Backed |
|---|---|---|---|
| **Content Plane (CAS)** | `kata-content-contract` (bytes-before-reference `DurableObject` receipts, per-attempt byte/entry bounds) | Authenticated h2 Content Protocol on `kata-control` backed by local `cas.db` / `cas/` | **Cloudflare R2** accessed directly from Rust via S3 SigV4 + short-lived, exact-length, exact-SHA-256 presigned PUT/GET URLs (zero Worker code required) |
| **Model Gateway** | `kata-gateway-contract` (`SliceGrant`, `SliceRefill`, `SliceRevoke`, `SliceClosed`, revocation mirror, mark batching, node relay) | Rust `bin/kata-gateway` daemon + local SQLite `gateway.db` | **`cloudflare/gateway/`**: TypeScript Worker + SQLite-backed `GatewayDO` (+ optional Cloudflare AI Gateway / Workers AI) |
| **Control ↔ Node / Effects** | `kata-transport` + `kata-effects-contract` (`AttemptFence`, leases, intake journal, `ExecutionWorkspaceProvider`, `Forge`) | mTLS over Unix socket / TCP (Ed25519 raw public keys, RFC 7250) | Outbound WSS / HTTPS + Ed25519 peer auth (Linux nodes require zero inbound ports); optional Layer-6 `ControlDO` speaks the same API and node protocols |

Because the three seams are independent, operators mix and match per-seam backends freely
without changing workflows, CLI/MCP clients, or Linux binaries (for example: All-Linux
`kata-control` + `kata-node` paired with Cloudflare R2 for CAS, or Linux `kata-gateway`
forwarding through Cloudflare AI Gateway, or `cloudflare/gateway/` paired with local Linux
CAS):

1. **All-Linux Native:** Linux `kata-control` + local h2 CAS + Linux `kata-gateway` +
   Linux `kata-node` + Linux `kata-effects`.
2. **Linux + R2 Only (100% Rust, zero Workers/DOs):** Same Linux services with the
   Content Plane pointed at Cloudflare R2 (portable artifacts + private R2 Nix binary
   cache across nodes).
3. **Cloudflare-Hybrid:** Adds `cloudflare/gateway/` (`GatewayDO` + Worker proxy) so
   Linux nodes hold zero LLM credentials and route OpenAI, Anthropic, OpenRouter, and
   Workers AI through Cloudflare's edge (with optional `ControlDO` later).

Note that kata's **Model Gateway** (whether `bin/kata-gateway` on Linux or
`cloudflare/gateway/` on Cloudflare Workers + Durable Objects) is kata's own stateful
security and durability boundary (Ed25519 node auth, spend slices, pre-first-byte `OPEN`
marks, immediate revocation mirror, and single-refresher OAuth lock). **Cloudflare AI
Gateway** is an *optional upstream URL* that either `bin/kata-gateway` or
`cloudflare/gateway/` can forward through for provider logging, caching, and fallback — it
does not replace kata's Model Gateway invariants.

Every backend implementation behind a seam MUST pass the same shared conformance test
suite reading outcomes from external observers (R2/CAS bytes, mock LLM wire logs,
read-only SQLite handles, `/proc`, and `cgroup.procs`).

### 2. SHA-256 (`sha2::Sha256`) for the Content Plane

`CasStore` (`crates/core/src/store/cas.rs`, `CasDigestFunction`) migrates from BLAKE3 to
standard **SHA-256 (SHA-2)** via `sha2::Sha256` (already in the workspace manifest; never
SHA3-256). Per `AGENTS.md`, the durable schema version bumps and older BLAKE3 data
directories are refused by version with the fresh-data-directory recourse.

Why SHA-256 for CAS:

- **Native storage-layer integrity in Cloudflare R2:** Both R2 S3 presigned PUT URLs
  (`x-amz-content-sha256` + `Content-Length`) and R2 Worker bindings (`put(..., { sha256 })`)
  verify content integrity inside Cloudflare's storage layer at zero Worker CPU cost and
  zero third-party runtime dependencies.
- **Native Web Crypto & ecosystem parity:** Aligns directly with `crypto.subtle`
  (`SHA-256`), Nix NAR hashes, OCI digests, REAPI (Bazel/Buck2), `sha256sum`, and
  `kata`'s existing `youki-pin.toml` / `provider_store` digests.
- **Zero-Worker R2 CAS:** Exact-length, exact-SHA-256 presigned URLs let Rust
  `kata-control` authorize scoped uploads/downloads for untrusted `kata-node` hosts
  without exposing bucket credentials and without deploying a custom CAS Worker.

Internal non-CAS domain hashes (`ExecutionProgram`, `OccurrenceId`, `CapsuleId`) may
remain BLAKE3 or standardize on SHA-256 in a single schema bump; `CasAddress` carries
its digest label explicitly so the two planes never alias.

### 3. Bounded TypeScript edge runtime under `cloudflare/`

Code that runs on Linux and calls Cloudflare (such as R2 S3 SigV4 presigning and
uploads) stays **100% Rust**. Code that executes *inside* Cloudflare's `workerd` (V8)
edge runtime (Workers and Durable Objects) lives in one flat top-level directory,
`cloudflare/`, written in **TypeScript**:

```text
cloudflare/
  package.json          # dev/test tooling only (wrangler, typescript, vitest, @cloudflare/vitest-pool-workers)
  generated/            # Rust-exported JSON schemas (schemars) + generated TS contract types
  gateway/              # GatewayDO (SQLite marks/slices/revocations/OAuth lock) + streaming Worker + wrangler.jsonc
```

Constraints on `cloudflare/`:

- **Runtime dependencies:** Zero Cloudflare REST management SDKs (`cloudflare-typescript`
  is not used) and minimal/zero third-party runtime npm packages—relying on built-in
  `cloudflare:workers`, Web APIs (`fetch`, `ReadableStream`, `WebSocket`, `crypto.subtle`
  Ed25519 + SHA-256), and native DO SQLite / Alarms / AI Gateway bindings.
- **Single source of truth for wire contracts:** Rust contract crates
  (`kata-gateway-contract`, `kata-op-contract`) own every wire schema via `schemars`.
  `cloudflare/generated/` is checked against Rust's emitted schemas in L0/L1 so wire
  drift fails the build immediately.
- **Isolation from Rust builds:** `Cargo.toml` excludes `cloudflare/`. All-Linux builds
  require neither Node nor TypeScript.
- **Gateway durability invariants on DOs:** Stateless Workers handle long-lived SSE/WS
  model streams while invoking fast transactional RPCs (`openMark`, `closeMark`,
  `revokeSlice`) on `GatewayDO`'s co-located SQLite; `GatewayDO` holds rotating OAuth
  refresh tokens (single refresher) and uses a Durable Object `alarm()` to settle
  orphaned `OPEN` marks as `Unknown{delivered = true}` after stream/isolate loss.

### 4. Remote-forge-first VCS isolation

`kata` targets **remote git repositories** (`trunk`, `pr:<N>`, pushed refs) as its
primary workflow model. `kata-effects` runs on Linux under its own host UID with host
git/forge credentials, fetches the target ref, publishes immutable `/work` and
`/git-history` trees to the Content Plane (local CAS or R2), pulls stage `TreeDelta`s
back to apply/merge in `jj`, and performs `commit`, `park`, `promote`, `git push`, and
`gh pr create` behind ADR 0003 E1 `forge_intents`. Neither Cloudflare nor untrusted
`kata-node` hosts ever touch the `jj` repository or forge credentials.

### 5. NixOS-first Linux nodes and Nix-only stage environments

- **Single-tenant NixOS-first packaging:** The root `flake.nix` exports declarative
  NixOS modules (`nixosModules.kata-node`, `nixosModules.kata-effects`,
  `nixosModules.kata-server`) wiring dedicated UIDs, systemd cgroup delegation
  (`Delegate=yes`, `KillMode=control-group`, `WatchdogSignal=SIGKILL`), pinned patched
  `youki`, kernel sysctls, and R2/Cachix Nix substituters atomically—eliminating
  imperative `kata host setup` and Ubuntu AppArmor path-drift on NixOS hosts.
  Non-NixOS Linux (e.g. Ubuntu 24) remains supported through the existing documented
  setup / `system-manager` path, not as the primary target.
- **Patched `youki` stays the v1 container engine.** Replacing `youki` with a direct
  Linux kernel launcher (`clone3`/`pivot_root`/cBPF/`pidfd`) is deferred post-v1 behind
  `kata-provider-protocol`, and untrusted multi-tenant isolation remains microVM work
  (ADR 0001).
- **Nix-only repository environments:** Beyond `kata`'s minimal built-in substrate
  (`nix/node-environment.nix`: `busybox`, `getent`, `gitMinimal`, `cacert` for generic
  non-build packs), `kata` maintains **no curated catalog of language environments**.
  Target repositories declare their own pinned Nix closures.
- **Substitution-only on-demand realization:** `kata-node` auto-realizes declared
  closures on demand strictly via **signed binary substitution**
  (`nix-store --realise --max-jobs 0`) from configured trusted caches (`cache.nixos.org`,
  team R2/Cachix binary caches), never evaluating or building untrusted PR flakes on the
  execution node's `nix-daemon`. Unused GC roots are reclaimed by bounded LRU eviction
  without evicting any live attempt's closure.

## Implementation stages

1. **Layer 1 (Toolchain & client split — landed):**
   - **1A (`DeploymentFacts`):** self-verifying `DeploymentFacts` / `DeploymentFactsDocument`
     (`crates/types/src/deployment_facts.rs`), pure `*_with_facts` compiler & preflight
     doors (`crates/program`), `GET /api/v1/deployment/facts`, `KataClient::deployment_facts()`,
     and `kata check --against <url|file>`.
   - **1B (`SourceBundle` + confined evaluation child):** canonical self-verifying
     `SourceBundle` (`crates/types/src/bundle.rs`), `InMemoryFileLoader`, bundler,
     in-memory `SubworkflowBinder::with_bundle`, and `minijinja` fuel (`crates/program`);
     seccomp-confined one-shot `kata-eval-child` (`crates/eval-child`) wired into
     `POST /api/v1/executions` (`source_bundle`) and `KataClient::run_source_bundle*`.
   - **1C (Binary split + `cargo tree` guards):** thin macOS/Linux toolchain & client CLI
     (`bin/kata-cli`, guarded against all control-plane/runtime/DB/VCS/worker/agent crates)
     with saved deployment contexts (`~/.config/kata/config.toml`), live SSE `run --watch`,
     `ps`/`logs`/`promote`/`park`/`workspace`, and thin OPERATE-only stdio `mcp`;
     and dedicated Linux control plane (`bin/kata-control`, guarded against
     worker/agent/nanocode/Code-Mode/VCS crates; ADR 0003 A2–A4, S1) wiring `kata-effects`,
     Model Gateway slice grants/caps and live revocation mirroring (`node revoke --gateway-url`),
     outbound `kata-node` WebSocket sessions, and optional Topology B Cloudflare R2 presign
     brokering (`--r2-endpoint`/`--r2-bucket` -> direct credential-free worker <-> R2 transfers).
     Cloudflare Gateway deployment is committed in `cloudflare/gateway/deploy.mjs`
     (`just cloudflare-gateway-deploy`), and Linux kernels without the AppArmor LSM enabled
     run rootless `youki` fail-closed without requiring AppArmor profile setup.
2. **Layer 2 (Portable Content Plane — landed):**
   - **2A (`CasStore` standard SHA-256):** `CasDigestFunction::Sha256` (`code = 2`,
     `label = "sha256"`, raw `sha2::Sha256(bytes)` matching R2 `x-amz-content-sha256`
     and `sha256sum`) in `crates/types/src/cache.rs`, `CAS_SCHEMA_VERSION = 1` in
     `crates/core/src/store/cas.rs` refusing retired v0 BLAKE3 stores with the
     fresh-empty-data-directory recourse.
   - **2B (`kata-content-contract` + `kata-content-plane`):** backend-neutral
     `ContentPlane` trait, `ContentReceipt` (bytes-before-reference),
     `AttemptContentBudget`, `AttemptReadSet`, `AttemptPolicyRegistry`, and
     `PresignedTransfer` (`crates/content-contract`); Topology A
     `LocalCasContentPlane` + authenticated HTTP server (`local_content_router`) +
     `HttpLocalContentPlane` (`crates/content-plane/src/local.rs`); Topology B
     100%-Rust `R2ContentPlane` + pure-Rust RFC 2104 / AWS S3 SigV4 presigner
     (`crates/content-plane/src/r2_sigv4.rs`, `r2.rs`); bounded `NodeContentCache`
     with SHA-256 verification, LRU eviction, and live-attempt pins
     (`crates/content-plane/src/node_cache.rs`); and a shared conformance suite
     (`crates/content-plane/tests/content_plane_conformance.rs`, ADR 0003 C1).
3. **Layer 3 (Remote Node Session & NixOS Modules — landed):**
   - **3A (`kata-node-session`):** `CLOCK_BOOTTIME` monotonic clock & lease/settlement
     arithmetic (`NodeLeaseWindow`, `ControlLeaseTracker` in
     `crates/node-session/src/clock.rs`), single-use BLAKE3-hashed Ed25519 join tokens
     + durable admission & immediate revocation with gateway-mirror tracking
     (`NodeRegistry` in `crates/node-session/src/enrollment.rs`), fsync-durable
     `Accepted`/`Started` intake journal & TLA+-checked `settle_open_attempt` verdicts
     (`NodeIntakeJournal` in `crates/node-session/src/intake.rs`), `schemars`-backed
     mutual Ed25519 `NodeHello`/`ControlWelcome`/`ControlRefuse` wire contract
     (`crates/node-session/src/protocol.rs`), and outbound WebSocket
     `RemoteNodeClient` / `RemoteNodeSessionServer` implementing
     `WorkerSideTransport` / `WorkerTransport` with live `CLOCK_BOOTTIME` renewal
     broadcasting (`crates/node-session/src/ws_transport.rs`).
   - **3B (Provider-side `CLOCK_BOOTTIME` lease enforcement):** bumped
     `kata-provider-protocol` to v10 adding `AssignStage::lease_until_boottime_ns` and
     `SupervisorFrame::LeaseUntil`; `bin/kata-provider-youki` refuses pre-expired
     assignments before `youki run` and kills live containers via `cgroup.kill` on
     `CLOCK_BOOTTIME` lease expiry inside its 50 ms watch loop, advancing its deadline
     monotonically on every `LeaseUntil` (`bin/kata-provider-firecracker` likewise, by
     `fetch_max`). **Wired end-to-end (ADR 0003 §4):** `remote_node_loop` opens the
     node's `intake_journal.db`, reports its snapshot in `NodeHello`, and only after a
     verified `ControlWelcome` for a fresh `Hello` calls
     `NodeIntakeJournal::prune_before(generation, incarnation)` (never on `Resume`,
     never on an attempt's completion mid-incarnation), then binds a
     `node_intake::NodeIntakeContext` and the client's live lease watch
     (`subscribe_lease_deadlines`) onto the `CapsuleRoute`. `worker_loop::admit`
     journals each attempt ACCEPTED (fail-closed, a negative `lease_epoch` refused)
     after the start-deadline, queued-Stop and slot checks and strictly before the
     start checkpoint. Every stage driver (`OciStageDriver::run`,
     `InteractiveCapsule::launch`, the Firecracker driver) runs one pre-assignment
     gate: bind the lease watch, refuse `lease_expired` if `CLOCK_BOOTTIME` is past the
     current deadline, journal STARTED (`AttemptIntake::record_started`, refusing
     `intake_refused`), then assign — so a pre-container refusal leaves the entry
     ACCEPTED. `ProviderSupervisor::bind_lease_deadlines` stamps the current deadline
     on `Assign`; after the `Assign` frame is flushed a lease pump forwards each
     strictly later deadline as `LeaseUntil` over the provider's shared stdin
     (bounded 5 s writes), and `shutdown` aborts and joins it before closing stdin.
     Firecracker clamps initial and forwarded deadlines to the stage's wall-clock bound. A
     container the provider killed at the last deadline flushed to that provider (no exit
     code, no capture overrun, a confirmed teardown) is `lease_expired_in_flight`, never a
     partial completion.
     `ProviderSupervisor` also keeps `set_lease_until_boottime_ns` and
     `send_lease_until`. The protocol is
     now v12: `OciBundlePlan::rootfs_mountpoints` carries typed `RootfsMountpoint`s
     (`directory` | `regular_file`), and `OciBundlePlan::hooks` carries a required
     `OciHookPlan { mode: LoopbackOnly | LoopbackAndEgress, program: PinnedRuntime }`
     so every capsule raises guest loopback (`lo`) via pure-Rust `NETLINK_ROUTE`
     `kata-oci-hook loopback-up` while `kata-provider-youki` strictly refuses
     `hand-listener` on `LoopbackOnly` plans.
   - **3C (NixOS flake modules):** declarative `nixosModules.{kata-node,kata-control,kata-server}`
     under `nix/modules/` exported from `flake.nix`, wiring dedicated system UIDs,
     `Delegate=yes`, `KillMode=control-group`, `KillSignal=SIGKILL`, `WatchdogSec=10s`,
     `WatchdogSignal=SIGKILL`, `NotifyAccess=main`, subuid/subgid ranges, and signed
     Nix substituters (ADR 0003 S2).
4. **Layer 4 (Model Gateway Seam — landed):**
   - **4A (`kata-gateway-contract`):** pure `schemars`-backed wire contract
     (`crates/gateway-contract/src/lib.rs`) defining `SliceGrant`, `SliceRefill`,
     `SliceRevoke`, `SliceClosed`, `MarkRecord` (`Open`/`Closed`/`Unknown`), ADR 0003 §5
     refusal codes, M0 F2 cross-slice bounded scope ceilings, immediate node revocation
     mirror (`RevokeNodeRequest`), `ModelProtocol::GoogleAntigravity` (`/v1/antigravity`),
     `LoginMode::{ApiKey, ChatGptOAuth, ClaudeOAuth, GoogleOAuth}`,
     single-refresher OAuth types (`OAuthRefreshClaim`, `OAuthCredentialUpsertRequest`,
     `OAuthCredentialStatus`), signed WebSocket upgrade envelope (`WsAuthEnvelope` /
     `kata-ws-v1.`), canonical Ed25519 request-signing preimage, and
     `export_gateway_schemas()` (27 schemas).
   - **4B (All-Linux `kata-gateway` + `bin/kata-gateway`):** 100%-Rust Model Gateway
     (`crates/gateway/src/{journal,mirror,oauth,sse,ws,server,client}.rs`) with durable
     SQLite `gateway.db` (`PRAGMA user_version = 2`, WAL, `SYNCHRONOUS = FULL`,
     crash-restart `gateway_lost` settlement of orphaned `OPEN` marks) and
     `admission_mirror.db` (`PRAGMA user_version = 1`), owner-only (`0700`/`0600`)
     single-flight `GatewayOAuthStore` (per-provider async mutex + OS `flock` + disk
     re-read double-check + atomic `revision + 1` commit-before-use),
     `kata-gateway login {status,import,openai,anthropic,google}` / `logout` and
     `/control/v1/oauth/credentials`, Claude subscription OAuth (`oauth-2025-04-20` +
     `?beta=true`) and ChatGPT subscription OAuth (`ChatGPT-Account-ID`) routing with
     reactive 401 refresh under a new mark, authenticated WebSocket Responses upgrade
     proxying (`GET /v1/responses`, per-`response.create` marks, unknown-message
     termination, live `SliceRevoke` WS close with `should_retry: false`),
     `GoogleAntigravity` (`/v1/antigravity`, `ApiKey` + `GoogleOAuth`) proxying, strict
     header allowlist stripping client credentials, M0 F3 `x-should-retry: false`, direct
     upstream or Cloudflare AI Gateway URL forwarding, `GatewayControlClient`,
     `--print-schemas` CLI flag, `cargo tree` dependency closure guard
     (`bin/kata-gateway/tests/dependency_closure_guard.rs`), live end-to-end conformance
     suites (`crates/gateway/tests/{gateway_conformance,s3_oauth_ws_antigravity}.rs`),
     and NixOS module `nix/modules/kata-gateway.nix` (`nixosModules.kata-gateway`).
   - **4C (`cloudflare/gateway/`):** bounded zero-runtime-dependency TypeScript edge
     Model Gateway (`cloudflare/gateway/src/{crypto,sse,gateway-do,worker,gateway.test}.ts`,
     `wrangler.jsonc`, `deploy.mjs`) with `cloudflare/generated/gateway-schemas.json`
     checked byte-for-byte against Rust `schemars` export (27 schemas), SQLite
     `GatewayDO` marks/slices/revocations + `alarm()` orphan settlement +
     `oauth_credentials` single-flight coalesced refresh parity, Claude/ChatGPT/Google
     OAuth + `/v1/antigravity` parity, Web Crypto Ed25519 verification, and streaming
     relay tested natively via `just cloudflare-gateway-test`.
   - **4D (Credential-free `agent-nanocode` + zero-credential `kata-worker`):**
     `GatewayAuthConfig`, `HarnessAuth::Gateway`, `PlaceholderClaudeGatewayAuth`,
     `GatewayWsAuthSource`, and `AntigravityAuth::Gateway` in
     `crates/agent-nanocode/src/adapter/{mod,session,wire}.rs` strip placeholder provider
     auth headers, decompress `gzip`/`zstd`/`deflate` request bodies before signing, and
     attach Ed25519 `x-kata-node-*` headers or `kata-ws-v1.` WebSocket upgrade envelopes
     across all three backends (`NanocodeAnthropic`, `NanocodeOpenai` HTTPS + WebSocket
     Responses, `NanocodeAntigravity`); `crates/worker/src/agent_credential.rs` strictly
     refuses local login files and provider credential env vars fail-closed whenever
     `--gateway-url` / `KATA_GATEWAY_URL` is configured so `kata-node` holds zero LLM
     provider credentials (ADR 0003 S3).
5. **Layer 5 (Isolated `kata-effects` & Repo Nix Environments — landed):**
   - **5A (VCS decoupling of control plane):** pure VCS contract constants, bounded
     revset types (`RevsetQueryResult`), and `.gitattributes` checkout-conversion
     scanning moved into `crates/effects-contract/src/vcs_constants.rs`;
     `ExecutionWorkspaceProvider::query_revset` added so `WorkspaceReads` calls
     the provider trait instead of `kata-vcs`; `observe_trunk_at` moved to
     `kata_vcs::trunk`; `kata-api` and shipped `kata-workflow` dropped `kata-vcs`
     from `[dependencies]`; and `bin/kata-control/tests/dependency_closure_guard.rs`
     enforces zero `kata-vcs`, `jj-lib`, `gix`, or `gix-pack` in `kata-control`.
   - **5B (`kata-effects-rpc` + standalone `bin/kata-effects`):** Ed25519-authenticated
     length-prefixed JSON RPC transport (`crates/effects-rpc/src/{protocol,server,client}.rs`)
     serving 100% of `ExecutionWorkspaceProvider` and `Forge` (including bidirectional
     callbacks for `committed_base_tree`, `committed_base_git_history`,
     `apply_work_delta`, `reap_terminal_workspaces`, and `sweep_target_pins`) over
     Unix domain sockets or TCP with optional idle-timeout exit. Each RPC is one
     attempt bounded by a per-RPC socket I/O timeout (`DEFAULT_EFFECTS_IO_TIMEOUT_SECS`
     = 330, `kata-control serve --effects-io-timeout-secs` / `KATA_EFFECTS_IO_TIMEOUT_SECS`,
     zero refused): a timeout is `KataError::Timeout` naming the method, endpoint, and
     phase — ambiguous once the request was sent, since the effect may still complete on
     `kata-effects` — and a disconnect is `KataError::Network`; the client never
     retries either, leaving reconciliation to the workflow/API layer (ADR 0002), and
     the server logs a warning when an effect finishes after its client disconnects.
     Includes standalone `bin/kata-effects` daemon with `cargo tree` guard forbidding
     authority/worker/agent/gateway/SQLite crates; live Unix-socket conformance suite
     verified by an independent `git` process (`crates/effects-rpc/tests/effects_rpc_e2e.rs`);
     and declarative NixOS module `nix/modules/kata-effects.nix` (`nixosModules.kata-effects`).
   - **5C (Substitution-only on-demand Nix realization & LRU cache):**
     `realise_substitute_only` / `build_substitute_only_argv` in
     `crates/core/src/environment/nix.rs` enforcing `nix-store --realise --max-jobs 0
     --option fallback false --option builders ""`, paired with bounded LRU GC-root
     cache `SubstitutionEnvCache` in `crates/core/src/environment/cache.rs` pinning
     live attempts against eviction (`nix_env_cache_pinned_capacity_exceeded`).
   - **5D (Configurable per-profile resource ceilings):** `ProfileResourceCeiling`
     under `[node.profile_ceilings.<name>]` in `crates/types/src/{config,node_profile,
     deployment_facts}.rs`, wired through `DeploymentFacts::effective_budget_ceilings`
     and `crates/program/src/execution_program/compile.rs` admission checks (ADR 0003 X1).
6. **Layer 6 (In-kernel CoW & Post-v1):**
   - **6A (In-kernel rootless `overlayfs` CoW `/work` & O(changes) `TreeDelta` — landed):**
     Content-addressed immutable `lowerdir` cache (`<worker_state>/work-lowers/<artifact_hex>`,
     populated once via atomic sibling staging + `rename` in `crates/worker/src/overlay_work.rs`),
     per-attempt OCI `overlay` mount with `userxattr` (`lowerdir`/`upperdir`/`workdir` in
     `crates/worker/src/oci_bundle.rs` & `materialize.rs` for non-empty unconfined `/work`),
     and O(changes) `upperdir` `TreeDelta` capture (`publish_work_delta_from_overlay_upper`
     in `crates/worker/src/work_delta.rs` + `TreeDelta::from_verified_changes` in
     `crates/types/src/tree_delta.rs`) handling `0:0` char-dev whiteouts,
     `user.overlay.opaque` / `trusted.overlay.opaque` xattrs, copy-up no-op filtering,
     file↔directory replacements (paired with `delta_nodes_match` in
     `crates/vcs/src/jj/apply.rs`), and `.gitignore` inheritance from unmodified `lowerdir`.
   - **Track 1 (Landed):** Hermetic packaging & multi-repo execution plane: compile-time
     embedded Starlark stdlib in `kata-program` (`embedded_stdlib.rs`) with atomic cache
     materialization (eliminating `current_exe()` checkout coupling); explicit
     `CommitIdentity` injection in `JjBackend::with_configured_identity` and `kata-effects`
     (`--commit-name`/`--commit-email`, bypassing host `~/.gitconfig`); and multi-repo
     `EFFECTS_RPC_PROTOCOL_VERSION = 2` binding target `repo` into the Ed25519 signing
     preimage (`kata-effects --named-repo NAME=PATH`, `kata-control --effects-repo`,
     and `nix/modules/kata-effects.nix`).
   - **Track 2 (Landed):** Retired the legacy single-host `bin/kata` monolith and promoted
     the thin, zero-runtime, macOS/Linux-portable client CLI (`bin/kata`, binary `kata`,
     enforced by `bin/kata/tests/dependency_closure_guard.rs`). Durable authority admin
     (`config check`, `backup`, `restore`, `upgrade`, `repair-nucleus`,
     `node environment release`, kernel `flock` on `<data_dir>/main.lock`) moved to
     `kata-control`; rootless-OCI containment posture (`execution-provider`, `__syscall-probe`,
     `login`/`logout`) moved to `kata-worker`; and `kata-gateway` gained file-based API key
     loading (`--openai-api-key-file` / `--anthropic-api-key-file`). Shipped binaries in
     `flake.nix` are now strictly the 5 split-plane binaries: `kata`, `kata-control`,
     `kata-gateway`, `kata-effects`, `kata-worker`.
   - **6B (Build-cache proxy, ADR 0003 S4, and ADR 0009 `ControlDO` landed):** Scoped hermetic capsule
     build-cache proxy (`crates/build-cache-proxy`, `crates/content-plane/src/build_cache.rs`,
     `crates/worker/src/build_cache_bridge.rs` — `sccache` WebDAV + Bazel/REAPI `/cas` & `/ac`
     + `/kv` over Local CAS and R2 SigV4 with per-stage permits and OCI `SCM_RIGHTS` handoff;
     see [`docs/spec/0007-capsule-build-cache-proxy.md`](0007-capsule-build-cache-proxy.md)),
     in-capsule `kata-harness` (ADR 0003 S4: `bin/kata-harness`, `kata-toolhost` v3,
     `kata-harness-protocol` v2, host-side `HarnessModelRelay` + cancel-safe
     `CapsuleHarnessAdapter`, and zero-nanocode `kata-worker`), and full Option A
     Cloudflare Edge `ControlDO` (`crates/program-ir`, `crates/control-core` + `crates/control-wasm`,
     `cloudflare/control/`, signed `TunnelWelcome.member_transfer_mode = "presigned_r2"`
     for zero-RAM `PresignedR2CallbackMemberStore` callbacks, dual-auth `/content/v1/presign/*`
     accepting `KATA_CONTENT_PLANE_TOKEN` or Ed25519 `kata.v2.api.token`, Ed25519-signed
     `CompileBundle`/`BundleCompiled`, and embedded Cockpit UI in both native
     `crates/api/src/web_assets.rs` and `cloudflare/control/src/worker.ts`; see
     [`docs/spec/0009-edge-control-plane.md`](0009-edge-control-plane.md)) have landed.

## Alternatives considered

- **Full-runtime `workers-rs` (Rust → WASM) for I/O in Cloudflare Workers/DOs.** Rejected.
  `workers-rs` cannot link `tokio`, `rusqlite`, `axum`, or `reqwest`, lags native
  Cloudflare DO SQLite / WebSocket Hibernation / streaming APIs, and copies streamed
  LLM/blob chunks across the JS↔WASM boundary. Instead, `cloudflare/gateway/` stays thin
  TypeScript over streaming I/O, while `cloudflare/control/` combines a thin TypeScript
  I/O shell (`DO SQLite`, Hibernatable WS, Alarms, WebCrypto SigV4 R2 presigning) with
  one shared pure-Rust sans-IO `kata-control-wasm` (`wasm32-wasip1`) decision core
  compiled from `crates/program-ir` + `crates/control-core` (see ADR 0009).
- **Keep BLAKE3 for CAS and run a Cloudflare CAS Worker.** Rejected. Hashing every
  uploaded blob in Worker JS/WASM CPU adds a Worker to deploy, burns CPU quota, and adds
  a third-party hash dependency; `sha2::Sha256` unlocks native R2 storage-layer
  verification and zero-Worker presigned uploads.
- **Maintain a kata-owned catalog of Python/Node/Rust/Go environments.** Rejected.
  Violates `kata`'s no-guessing principle, creates an unbounded maintenance matrix, and
  reintroduces dev/CI/agent skew.
- **Userspace FUSE / distributed VFS (e.g. `ovnfs`, `tvix-store`) for v1 Linux nodes.**
  Rejected for v1. Persistent NixOS nodes keep `/nix/store` warm on local NVMe at native
  kernel speed, and Layer 6's in-kernel `overlayfs` solves `/work` CoW and O(changes)
  diffing with zero FUSE overhead or extra host daemon attack surface.
- **Adopt Bazel or Buck2 to build `kata` itself.** Rejected. `kata` is predominantly a
  single-language Rust workspace with Cargo-specific tooling (`nextest`, `mutants`,
  `deny`, musl cross-builds, git patches); Cargo + Nix remains far simpler, while users'
  Bazel/Buck2 repos can run inside Nix-provided capsules (paired with a scoped remote
  build cache in Layer 6).

## What this refines

- **ADR 0003 §3, §5, §7, §10:** Generalizes the single-topology self-hosted server
  assumption into the three backend-neutral protocol seams; replaces local-only CAS
  assumption with `sha2::Sha256` Content Plane (h2 CAS or Rust R2 presigned URLs);
  resolves ADR 0003 §5's deferred Cloudflare decision via `cloudflare/gateway/`; orders
  Remote Node Session (Layer 3) ahead of Model Gateway (Layer 4) so gateway auth and
  revocation mirror build directly on real node identities; and elevates NixOS flake
  modules as the primary Linux deployment path.
- **ADR 0001 trust boundary 5 & initial profiles:** Clarifies Nix-only repository
  environments with substitution-only (`--max-jobs 0`) realization on `kata-node`.
