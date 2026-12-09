# ADR 0007: Scoped Hermetic Capsule Build-Cache Proxy (ADR 0005 Layer 6B)

- Status: Implemented
- Date: 2026-12-08
- Scope: per-stage build-cache permits (`BuildCachePolicy`), backend-neutral
  `BuildCacheStore` over local CAS and Cloudflare R2 (SigV4), the scoped
  HTTP/1.1 compiler-cache proxy (`kata-build-cache-proxy`), and the worker
  bridge (`kata_worker::build_cache_bridge`) delivering fast offline rebuilds
  with zero arbitrary internet egress.
- Companion to: [ADR 0001](0001-replacement-architecture.md) and
  [ADR 0005](0005-two-topology-protocols.md) (Layer 6B).

## Context

Hermetic build capsules in `kata` run inside empty rootless-OCI network
namespaces (`CapsuleNetwork::Offline`) with fresh per-attempt `/work` and `/out`
roots so stages cannot exfiltrate source trees, read host credentials, or depend
on mutable host state. Without a build cache, however, every attempt pays cold
compilation cost (Rust/C++/Bazel/Nix-wrapped toolchains) even across nearly
identical iterations.

Exposing raw Cloudflare R2 credentials, a shared writable host directory, or
unrestricted HTTP egress into capsules would violate ADR 0001's trust
boundaries:

1. **Zero host credentials inside capsules:** R2 S3 keys and local storage paths
   must remain strictly in the worker process.
2. **Zero arbitrary internet egress:** Offline build capsules must keep their
   empty network namespace with no `HTTP_PROXY` / `CONNECT` path to external
   hosts.
3. **Per-stage read/write permits:** Untrusted PR/verification stages may need
   `ReadOnly` cache acceleration without being able to poison shared caches,
   while trusted main-branch or warmup stages may carry `ReadWrite` bounded by
   strict object and cumulative per-attempt write budgets.
4. **Content integrity:** Content-addressed cache entries must never accept
   mismatched digests on write or serve corrupted backend blobs on read.

## Decision

### 1. Authoring, Contract & Permit Model (`kata_program`, `kata_types::execution_contract`)

Workflows opt in per deterministic shell stage in Starlark via the native
`build_cache(scope, mode="read_only", max_object_bytes=None, max_write_bytes=None)`
helper passed to `stage(..., build_cache=...)` (and forwarded by
`workflows/std/kata/std.star` shell helpers). `kata check` (`validate_build_cache`)
and capsule assembly (`assemble_capsule`) allow both `isolation = "oci"` and
`isolation = "microvm"` offline shell stages, and refuse non-shell stages
(`build_cache_requires_shell`), egress or host-sandbox stages
(`build_cache_egress_unsupported`), and invalid scopes/modes/limits fail-closed.

`Capsule` carries an optional `build_cache: Option<BuildCachePolicy>` field
serialized with `#[serde(default, skip_serializing_if = "Option::is_none")]`:

```rust
pub enum BuildCacheMode {
    ReadOnly,
    ReadWrite,
}

pub struct BuildCachePolicy {
    scope: String,          // [a-z0-9][a-z0-9._-]{0,63}, no slashes or `..`
    mode: BuildCacheMode,   // read_only | read_write
    max_object_bytes: u64,  // default 64 MiB, hard max 256 MiB
    max_write_bytes: u64,   // default 512 MiB, hard max 4 GiB
}
```

Invariants:

- **Zero churn when absent:** When `build_cache` is `None`, neither serialized
  JSON nor `CapsuleId` / `CapsuleReuseKey` hashes include any build-cache bytes,
  preserving 100% byte-identity with existing execution contracts and OCI bundle
  goldens.
- **Deterministic identity when present:** When `Some(policy)`, `BuildCachePolicy`
  is validated on both construction and `Deserialize`, and all four fields fold
  deterministically into both `CapsuleId` and `CapsuleReuseKey`. Any wire
  tampering fails `Capsule::deserialize`'s body-hash verification.

### 2. Backend Storage (`kata_content_plane::build_cache`)

`BuildCacheStore` exposes three backend-neutral async operations (`head`, `get`,
`put`) keyed by a validated `BuildCacheKey(scope, namespace, key)`:

| Backend | Implementation | Storage layout | Integrity & safety |
|---|---|---|---|
| **Local NVMe** | `LocalBuildCacheStore` | `<cache_root>/build-cache/<scope>/<namespace>/<aa>/<encoded>.blob` | Atomic sibling `.tmp.<pid>.<seq>` + `sync_data` + `rename`; hex-only filenames make traversal and file-vs-dir collisions structurally impossible; byte limits checked before read/write |
| **Cloudflare R2** | `R2BuildCacheStore` | `build-cache/<scope>/<namespace>/<key>` in R2 bucket | Pure-Rust AWS S3 SigV4 presigned `HEAD`/`GET`/`PUT` reusing `r2_sigv4`; exact `Content-Length` + `x-amz-content-sha256` signed on every `PUT`; streaming `GET` byte limit |

### 3. Scoped HTTP/1.1 Build-Cache Proxy (`kata-build-cache-proxy`)

`BuildCacheProxy` serves three standard compiler-cache protocols over one
per-attempt listener (ephemeral `127.0.0.1:0`, inherited `SCM_RIGHTS`
guest-namespace `TcpListener`, or Unix domain socket):

| Route | Protocol | Methods | Key & Integrity Rules |
|---|---|---|---|
| `/cas/{sha256_hex}` | Bazel / REAPI HTTP CAS | `GET`, `HEAD`, `PUT` | Exact 64-char lowercase hex; `PUT` computes streaming SHA-256 and refuses mismatch with `400`; `GET` re-verifies SHA-256 and refuses corrupt backend blobs with `502` |
| `/ac/{sha256_hex}` | Bazel HTTP Action Cache | `GET`, `HEAD`, `PUT` | Exact 64-char lowercase hex |
| `/webdav/{rel_path}` | WebDAV / `sccache` (OpenDAL) | `GET`, `HEAD`, `PUT`, `MKCOL`, `PROPFIND`, `OPTIONS` | Strict key sanitization (`1..=256` bytes, no leading/trailing `/`, no `..`, no `.`, no `//`, no `\`, no NUL/control bytes, no encoded `%2e`/`%2f`/`%5c`/`%00`); `MKCOL` is a permitted-write no-op (`201`); `PROPFIND` returns RFC 4918 `207 Multi-Status` with `<D:getlastmodified>` for `sccache`/OpenDAL compatibility |
| `/kv/{key}` | Generic KV cache | `GET`, `HEAD`, `PUT` | Same strict relative-key sanitization as `/webdav/` |

Security & quota enforcement:

- **Raw URI inspection:** Every request enters a single fallback handler reading
  `req.uri().path()` verbatim before any normalization, refusing traversal
  (`..`, `%2e%2e`, `//`), NUL/control bytes, `CONNECT` tunneling (`405`), and
  absolute-form forward-proxy URLs (`400`).
- **Per-stage permit enforcement:** `ReadOnly` rejects `PUT` and `MKCOL` with
  `403 Forbidden` before reading body bytes or touching backing storage.
- **Bounded memory & atomic write budget:** `PUT` rejects oversized
  `Content-Length` immediately (`413`) and streams chunked bodies enforcing both
  `max_object_bytes` and a lock-free atomic `WriteBudget` (`max_write_bytes`)
  shared across concurrent connections. An RAII `WriteReservation` refunds
  partial reservations on disconnect, digest mismatch, or backend error, and
  permanently commits quota only after `store.put` succeeds.
- **Metrics:** `BuildCacheMetrics` tracks `hits`, `misses`, `puts`,
  `bytes_read`, `bytes_written`, `refused_writes`, `corrupt_reads`, and
  `bad_requests`.

### 4. Worker Bridge & Guest Plumbing (`kata_worker::build_cache_bridge`)

`BuildCacheBridge` wires `BuildCacheProxy` into the worker attempt lifecycle
beside `egress_handoff` and `oci_bundle`:

- When `capsule.build_cache()` is `None`: returns `BuildCacheBridge::disabled()`
  — zero listeners bound, zero sockets created, zero environment variables set.
- When `capsule.build_cache()` is `Some(policy)`:
  - Fails closed (`build_cache_store_unconfigured`) if no `BuildCacheStore` is
    configured on the worker.
  - Spawns one scoped `BuildCacheProxy` bound to loopback, an inherited
    guest-namespace listener (`egress_handoff::bind_build_cache_handoff` +
    `BuildCacheBridge::for_capsule_on_handoff`), or a Unix socket.
  - Exposes ONLY three guest environment variables via `BuildCachePlumbing`:
    - `KATA_BUILD_CACHE_URL=http://127.0.0.1:<port>`
    - `SCCACHE_WEBDAV_ENDPOINT=http://127.0.0.1:<port>/webdav`
    - `SCCACHE_WEBDAV_RW_MODE=READ_ONLY` | `READ_WRITE`
  - `OciStageDriver::drive_capsule_with_build_cache` (via `CapsuleExecution` ->
    `execute_capsule_frame_with_build_cache`) calls `oci_driver::build_cache_attempt`,
    attaches `BuildCachePlumbing::loopback_handoff(<attempt_root>/build-cache/handoff.sock, 19201, mode)`
    to `BundleMounts::with_build_cache`, binds `egress_handoff::bind_build_cache_handoff`,
    adopts the guest-namespace listener fd via
    `BuildCacheBridge::for_capsule_on_handoff_with_socket`, and shuts down the
    proxy cleanly after container teardown.
  - `oci_bundle::spec_for_as` enforces exact two-halves agreement between
    `Capsule::build_cache()` and `BundleMounts::build_cache()` (including
    matching `BuildCacheMode` and requiring `handoff_socket` + `guest_port`),
    emits `OciHookMode::LoopbackAndEgress` with `hooks.createContainer =
    [loopback-up, hand-listener --port 19201 --to <attempt_root>/build-cache/handoff.sock]`
    matching `kata-provider-youki` v12 verbatim, keeps the container's network
    namespace strictly `Offline` (zero internet egress proxy env), and fails
    closed if a capsule attempts to combine `CapsuleNetwork::Egress` with
    `build_cache: Some(_)` (which would require two `hand-listener` hooks).

  - **Firecracker microVM `virtio-vsock` path (`FirecrackerStageDriver`):**
    `FirecrackerStageDriver::drive_capsule_with_build_cache` refuses
    `CapsuleNetwork::Egress` (`build_cache_egress_unsupported`) and
    interactive agent turns (`build_cache_requires_shell`), spawns
    `BuildCacheBridge::for_capsule_unix` inside `kata-worker` at
    `<state_root>/build-cache.sock` (`O_PATH`-safe against `SUN_LEN`), injects
    `BuildCachePlumbing::loopback(19201, mode)?.guest_env_pairs()` into
    `shell_env`, sets `FirecrackerVmPlan::build_cache_socket`, and shuts down
    the bridge on every completion, refusal, and cancel path.
    `kata-provider-firecracker` binds `<vsock_base>_5003`
    (`VSOCK_PORT_BUILD_CACHE = 5003`) on both cold boot and warm restore,
    relaying bytes to the worker UDS with zero R2 credentials or cache storage
    in the provider or guest; `kata-vm-init` binds guest `127.0.0.1:19201`
    only when `HostVsockFrame::Configure { build_cache_enabled: true, .. }`
    arrives (post-restore too, keeping warm snapshots zero-leakage).

- **Operator CLI, Node Capabilities & NixOS opt-in (`kata-worker connect`, disabled by default):**
  - `--build-cache-dir <path>` (`KATA_BUILD_CACHE_DIR`): attaches a
    `LocalBuildCacheStore` to either `OciStageDriver::with_build_cache_store`
    (`--isolation oci`) or `FirecrackerStageDriver::with_build_cache_store`
    (`--isolation microvm`).
  - `--build-cache-r2` (`KATA_BUILD_CACHE_R2=1`): attaches an
    `R2BuildCacheStore` reusing `--r2-endpoint` (`R2_ENDPOINT`), `--r2-bucket`
    (`R2_BUCKET`), `--r2-region` (`R2_REGION`), and
    `R2_ACCESS_KEY_ID` / `R2_SECRET_ACCESS_KEY` on either `--isolation oci` or
    `--isolation microvm` nodes.
  - **Signed capability advertisement & placement:** Execution nodes with
    `--build-cache-dir` or `--build-cache-r2` set
    `NodeHelloPayload::build_cache_available = true` inside their signed
    `NodeHello` (mapped to `BUILD_CACHE_CAPABILITY = "build_cache"` on the
    enrolled worker registry). `Dispatcher::select_capsule_worker_for_policy`
    routes `isolation = "microvm"` + `build_cache(...)` stages to
    `isolation:microvm` workers honoring `"build_cache"` capability gating
    (refusing `build_cache_worker_unavailable` when remote workers exist for
    the required isolation class but none advertises `"build_cache"`).
  - Both flags are mutually exclusive and fail closed when R2
    configuration/region/credentials are incomplete.
  - On NixOS, configure declaratively via
    `services.kata.node.buildCache.{enable,backend,dir,r2.{endpoint,bucket,region}}`
    in `nix/modules/kata-node.nix` for both `isolationClass = "oci"` and
    `isolationClass = "microvm"` (disabled by default; R2 keys are supplied
    strictly via `services.kata.node.environmentFile`).

## Verification

Pinned by unit and integration tests across `kata-types`, `kata-content-plane`,
`kata-build-cache-proxy`, and `crates/worker/tests/build_cache_proxy.rs`:

- Contract validation, deterministic hashing, and zero-churn goldens when
  `build_cache` is `None`.
- Local atomic storage and live HTTP SigV4 R2 roundtrips against an independent
  SigV4-verifying mock R2 server.
- Adversarial proofs: `ReadOnly` `403` with zero on-disk writes; `/cas` `PUT`
  mismatch `400` and externally corrupted blob `GET` `502`; raw-wire path
  traversal (`../../`, `%2e%2e`, `%00`, `CONNECT`, absolute URI); chunked
  oversized `PUT` `413`; concurrent 8-way atomic `max_write_bytes` race;
  cross-scope isolation; `SCM_RIGHTS` listener handoff; unpermitted capsule
  isolation and OCI bundle agreement.
- Real offline end-to-end rebuild speedup proofs over both `sccache` WebDAV
  (`/webdav`) and REAPI (`/cas` + `/ac`) verifying 100% cache hit rate on
  `ReadOnly` clean rebuilds, zero misses, byte-identical `.rlib` outputs, and
  measured wall-clock speedup.
- Live Firecracker KVM microVM `virtio-vsock` proof
  (`crates/worker/tests/firecracker_provider_live.rs::firecracker_build_cache_vsock_live`)
  and `crates/workflow/tests/build_cache_placement.rs` verifying Starlark
  `isolation = "microvm"` + `build_cache(...)` placement, `read_write` /
  `read_only` enforcement, warm-snapshot post-restore relay, and `build_cache = None`
  refusal of guest port `19201` inside zero-NIC microVMs.
