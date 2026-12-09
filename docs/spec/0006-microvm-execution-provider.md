# ADR 0006: Hardware-isolated Firecracker microVM execution provider

- Status: Accepted
- Date: 2026-12-02
- Scope: adding an optional KVM hardware-isolated execution provider
  (`kata-provider-firecracker`) behind `kata-provider-protocol`, alongside the
  existing rootless-OCI provider (`kata-provider-youki`), with strict per-stage
  isolation routing (`IsolationClass::MicroVm`) and zero weaker fallback.
- Companion to / refines: ADR 0001 ("Initial profiles" and trust boundary 5),
  ADR 0003 (§4 execution nodes), and ADR 0005 (Nix-pinned node substrates).

## Context

ADR 0001 ships one rootless-OCI execution engine (`youki`) on Linux user
namespaces, delegated cgroups v2, seccomp-BPF, and AppArmor. That boundary is
fast (~20 ms cold start) and runs everywhere rootless user namespaces exist,
including hosts without KVM.

Untrusted third-party repositories, adversarial code-execution stages, and
multi-tenant execution nodes benefit from a **hardware-virtualized kernel
boundary** (KVM) so a guest Linux kernel bug or syscall escape cannot reach the
host kernel. At the same time, kata's architecture already isolates runtime
execution behind an unlinked external provider wire boundary
(`crates/provider-protocol`), content-addressed provider store
(`KATA_EXTERNAL_EXECUTION_PROVIDER` + `KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS`),
static musl guest init (`kata-toolhost`), and out-of-capsule CAS/VCS/gateway
planes.

Two design alternatives were evaluated and rejected for kata's hot path:

- **`microvm.nix` as per-stage runtime provider:** Rejected. `microvm.nix` is a
  NixOS machine packaging & systemd lifecycle layer (initrd + NixOS activation +
  guest systemd + 1–3 s boot + flake evaluation). Booting a full NixOS appliance
  per stage bloats the guest TCB and couples stage execution to Nix evaluation.
  Instead, kata adopts `microvm.nix`'s **image-building pattern** (packing a
  declared Nix closure into a deterministic read-only EROFS disk image cached
  per `environment_id`), while keeping `microvm.nix` orthogonal for host-level
  service appliances.
- **`microsandbox` (`libkrun` / `krunfw`) as primary provider:** Deferred.
  `microsandbox` centers on OCI image registries and its own daemon/session
  layer (duplicating kata's worker, CAS, and session plane) and relies on
  `virtiofs` + TSI rather than zero-NIC offline hardware isolation.

## Decision

### 1. Firecracker (`--no-api --config-file`) as the microVM VMM

`bin/kata-provider-firecracker` is an unlinked, by-hash external provider
speaking `kata-provider-protocol`, driving a Nix-pinned `firecracker` binary
(with built-in seccomp v2 enabled; `--no-seccomp` is never passed) in
single-shot `--no-api --config-file <vm.json>` mode.

- **No HTTP API socket on v1 hot path:** Ephemeral per-attempt runs need no
  hotplug or pause/resume API. Eliminating the local HTTP API socket removes
  readiness polling, HTTP client glue, and multi-call boot sequencing.
- **Unprivileged first, optional `jailer` hardening for `--mode system`:**
  - **Default (`--mode user` and unjailed `--mode system`):** Direct unprivileged
    Firecracker (`--no-api --config-file <vm.json>`, running in group `kvm`,
    inside kata's delegated sweep cgroup with built-in seccomp v2) works with
    zero root or capabilities.
  - **Optional `jailer` confinement (`--mode system` KVM nodes):** Operators
    may opt in via `kata-worker connect --firecracker-jailer-bin <path>
    --firecracker-jailer-uid <uid> --firecracker-jailer-gid <gid>
    --firecracker-jailer-chroot-base <dir>` (or NixOS
    `services.kata.node.firecracker.jailer.enable = true`, default disabled).
    - **Fail-closed validation:** `FirecrackerJailerConfig` refuses `uid == 0`,
      `gid == 0`, relative or `..`-containing paths (`jailer_bin`,
      `chroot_base_dir`, `netns`), `vm_id` outside 1..=64 ASCII `[A-Za-z0-9-]`,
      unsupported cgroup versions, host `AF_UNIX` socket paths that would
      overflow Linux `SUN_LEN`, and enabling `jailer` under `--mode user`
      (without root or the full required capability set: `CAP_CHOWN`,
      `CAP_MKNOD`, `CAP_SETGID`, `CAP_SETUID`, `CAP_SYS_ADMIN`,
      `CAP_SYS_CHROOT`).
    - **Chroot, UID/GID drop, and PID-namespace boundary:** Before execing the
      VMM, `kata-provider-firecracker` prepares
      `<chroot_base_dir>/<exec_basename>/<vm_id>/root/`, hard-links only
      immutable world-readable (`mode & 0222 == 0 && mode & 0004 != 0`),
      non-jail-owned non-symlink images into `root/` (copying writable,
      `0600`/`UMask=0077`, jail-owned, symlink, or cross-mount images to an
      isolated `0444` inode), keeps `run/` and `scratch/` owned by the provider
      UID with group `gid` (`0770`) so non-root `kata-node` operates without
      `CAP_DAC_OVERRIDE`, binds the host vsock listeners inside
      `<chroot_root>/run/vsock.sock_*`, translates `vm.json` paths to
      chroot-relative coordinates (`/vmlinux`, `/rootfs.erofs`, `/env.erofs`,
      `/run/vsock.sock`), and launches `jailer` with `--id`, `--exec-file`,
      `--uid`, `--gid`, `--chroot-base-dir`, optional `--netns`, `--new-pid-ns`
      (default on), optional `--cgroup-version`, `--`,
      `--api-sock /run/firecracker.sock`, `--config-file /run/vm.json`,
      `--log-path /run/firecracker.log`, `--level Warning` (built-in seccomp v2
      stays enabled; `--no-seccomp` is never passed).
    - **Host API socket & deterministic teardown:** The host connects to
      `<chroot_root>/run/firecracker.sock` to verify the jailed VMM came up
      inside its chroot, runs the identical `virtio-vsock` guest protocol over
      `<chroot_root>/run/vsock.sock_*`, reaps the VMM on exit/cancel, and
      deterministically deletes `<chroot_base_dir>/<exec_basename>/<vm_id>`
      via an RAII chroot guard.
- **Double-fault cgroup teardown:** `firecracker` runs inside kata's owned
  `cgroup_parent` sweep subtree. A `SIGKILL` on `kata-provider-firecracker`
  still allows `ProviderSupervisor` to reap the VMM process, vCPU threads, and
  KVM FDs atomically via `cgroup.kill`.

### 2. Host certification: `/dev/kvm` only (never `/dev/vhost-vsock`)

Firecracker emulates `virtio-vsock` entirely in userspace inside the VMM and
multiplexes guest `AF_VSOCK` ports onto a host `AF_UNIX` socket (`uds_path`,
using `CONNECT <port>\n` for host→guest and `<uds_path>_<port>` for
guest→host). Firecracker **does not open `/dev/vhost-vsock`**.

Therefore `certify_firecracker`:

1. Probes **`/dev/kvm` only** (ioctl `KVM_GET_API_VERSION` and a minimal VM
   creation/close check) — never `/dev/vhost-vsock`, which would cause false
   refusals on hosts without `vhost_vsock` loaded or accessible to non-root.
2. Verifies the pinned `firecracker` binary and minimal `vmlinux` kernel
   (`CONFIG_VIRTIO_VSOCKETS=y`, `CONFIG_VIRTIO_BLK=y`, `CONFIG_EROFS_FS=y`,
   `CONFIG_TMPFS=y`, zero USB/PCI/sound/NIC drivers) against
   `config/firecracker-pin.toml` by SHA-256.
3. Emits `FirecrackerMeasuredBasis` containing **all** execution-relevant
   digests:
   - `firecracker_sha256` (pinned VMM binary)
   - `kernel_sha256` (pinned `vmlinux`)
   - `guest_init_sha256` (static musl `kata-vm-init` guest PID 1 binary)
   - `boot_args_sha256` (canonical kernel command line)
   - `cpu_template` (optional CPU template label, or `none`)
4. Folds `FirecrackerMeasuredBasis` into the worker's executor term and capsule
   reuse key, guaranteeing a stage cached under `youki` can never alias a
   `firecracker` execution (and two different kernels or guest inits never alias
   each other).

### 3. Split-drive Nix closure EROFS + zero-host-FS-parser `/work` sync

- **Split-drive read-only EROFS layout (`FIRECRACKER_PROTOCOL_VERSION = 3`):**
  - **Drive 0 (`/dev/vda`, `rootfs`):** Tiny (~3 MiB) read-only runtime EROFS
    containing ONLY `/.kata/kata-vm-init`, optional `/.kata/kata-toolhost` and
    `/.kata/kata-harness`, `/etc/{passwd,group,hosts}`, and empty mountpoints
    (`/proc`, `/sys`, `/dev`, `/dev/pts`, `/tmp`, `/work`, `/out`, `/bin`,
    `/usr/bin`, `/nix/store`). Keyed strictly by `erofs-runtime-rootfs-v4` over
    `(guest_init_sha256, toolhost_sha256, harness_sha256)` so every Nix
    environment shares one runtime rootfs.
  - **Drive 1 (`/dev/vdb`, `nixstore`):** Read-only LZ4HC-compressed EROFS
    image mounted by `kata-vm-init` at `/nix/store` (`MS_RDONLY | MS_NOATIME`),
    containing the complete transitive Nix store closure (`<hash>-<name>/...`).
    The host `/nix/store` is never shared over `virtiofs`.
    - **Prebuilt / R2-cached path (preferred for real toolchains):**
      `nix/mk-erofs-env.nix` (and ready-to-build `nix/erofs-envs.nix`: `base`,
      `python`, `node`, `rust`) packs any Nix package set's full transitive
      `closureInfo` deterministically (`-T 0 --all-time --all-root -x -1 -U 0...
      -z lz4hc,9`) into `$out/env.erofs` + `$out/manifest.json`
      (`ErofsEnvManifest`). `FirecrackerEnvErofs::ContentPlane` fetches
      `<sha256>.erofs` on demand from the Content Plane (Local CAS or Cloudflare
      R2), verifies SHA-256 into `NodeContentCache`, pins it for the live
      attempt, and `kata-provider-firecracker` re-verifies SHA-256 fail-closed
      before launching Firecracker — zero local Nix eval and zero `mkfs.erofs`
      on the node's execution hot path.
    - **On-node fallback & cross-node R2 index:** When `env_erofs_path` is
      omitted, `kata-provider-firecracker` packs `closure_store_paths` into a
      cached read-only `env-<hash>.erofs` under `env_cache_dir`. When
      `--firecracker-r2-sync` is active, `R2ErofsEnvIndex`
      (`fc-envs/v1/<environment_id>.json` pointing at CAS blob
      `cas/<aa>/<sha256>.sha256`) hydrates and shares deterministic `env.erofs`
      images across Firecracker nodes so a fresh node avoids rebuilding closures
      locally before warm-snapshot lookup.
  - **Guest shims:** After mounting `/dev/vdb` on `/nix/store`, `kata-vm-init`
    mounts tiny 1 MiB `tmpfs` overlays on `/bin` and `/usr/bin` to wire
    `/bin/sh`, `/bin/busybox`, and `/usr/bin/env` (so `#!/usr/bin/env python3`
    / `node` / `bash` shebangs work out of the box), and exports default
    `SSL_CERT_FILE` / `NIX_SSL_CERT_FILE` when the closure carries a CA bundle.
- **Untouched `kata-toolhost` + in-capsule `kata-harness` inside agent microVMs:**
  Guest PID 1 is a small, dedicated static musl binary (`bin/kata-vm-init`). For
  shell stages it executes the stage directly; for agent turns it spawns the
  exact same static musl `/.kata/kata-toolhost` with stdin/stdout pipes bridged
  byte-for-byte over `virtio-vsock`, which in turn spawns `/.kata/kata-harness`
  over a `CLOEXEC` socketpair (ADR 0003 Stage S4), leaving `kata-toolhost` and
  `youki`'s `TOOLHOST_SOURCE_DIGEST` / `HARNESS_SOURCE_DIGEST` identical across
  both isolation backends.
- **Zero host-side ext4 parsing for `/work`:** The host never mounts or runs
  `e2fsprogs`/`debugfs` over guest-controlled filesystem images (avoiding both
  root mount requirements and C filesystem parser attack surface on untrusted
  bytes).
  - Inside the guest, `/work` is a size-bounded `tmpfs` (or guest-formatted
    ephemeral `virtio-blk` scratch disk).
  - Before executing the stage/agent, the host streams materialized `/work`
    files over `virtio-vsock` using strict length-prefixed binary frames.
  - On normal exit, guest PID 1 (`kata-vm-init`) kills and reaps all child
    processes so `/work` is quiescent, then streams the post-run `/work` files
    back over `virtio-vsock` before calling `reboot(LINUX_REBOOT_CMD_RESTART)`
    (which under `reboot=k` triggers Firecracker's i8042 reset and exits the
    VMM cleanly with `exit_code=0`).
  - The host validates every relative path (`TreePath`), refuses path traversal
    and non-regular/escaping symlinks, enforces `work_tree_max_bytes` and
    `work_tree_max_entries`, and feeds kata's existing `TreeDelta` + CAS
    pipeline unchanged.
  - On crash, timeout, or `SIGKILL`, the attempt settles `Failed`/`Ambiguous`
    and its partial `/work` mutations are discarded per ADR 0001; no post-mortem
    guest disk parser is needed.

### 4. Networking & L7 egress scope

- **`NetPolicy::Offline` (default):** Zero `virtio-net` device attached to the
  microVM — hardware-level zero NIC.
- **`NetPolicy::Egress`:** Still zero `virtio-net` device. The provider runs a
  host-side allowlist proxy bound to a dedicated `vsock` port enforcing kata's
  declared `egress_allow` `host:port` rules; guest PID 1 runs a minimal
  loopback proxy (`127.0.0.1:<port>`) and exports `HTTP_PROXY`/`HTTPS_PROXY`
  (plus `NO_PROXY`) to the stage process.
  - **Stated scope (L7 cooperative):** Because the microVM has no NIC, nothing
    can bypass the proxy. Tools that ignore `HTTP_PROXY`/`HTTPS_PROXY` or open
    raw non-HTTP TCP sockets **fail closed** (`ENETUNREACH`), rather than
    silently routing. Transparent rootless L3/L4 TCP egress (`tun` + userspace
    `smoltcp`/slirp tunneled over the same `vsock` port) is the clean upgrade
    path if raw-socket egress is ever required without `CAP_NET_ADMIN`.

- **`build_cache` over `virtio-vsock` (ADR 0007, `NetPolicy::Offline` only):**
  Offline shell microVMs declaring `build_cache(...)` keep zero `virtio-net`
  NICs and zero arbitrary egress (combining `NetPolicy::Egress` with
  `build_cache` fails closed with `build_cache_egress_unsupported`).
  `kata-worker` runs `BuildCacheProxy` strictly inside the worker process on a
  per-attempt Unix domain socket (`BuildCacheBridge::for_capsule_unix`,
  `O_PATH`-safe against Linux's 108-byte `SUN_LEN`), sets
  `FirecrackerVmPlan::build_cache_socket`, and injects only the three loopback
  build-cache env vars (`KATA_BUILD_CACHE_URL`, `SCCACHE_WEBDAV_ENDPOINT`,
  `SCCACHE_WEBDAV_RW_MODE`). `kata-provider-firecracker` binds
  `<vsock_base>_5003` (`VSOCK_PORT_BUILD_CACHE = 5003`, chowning/chmodding
  `0o660` for `jailer` when enabled) on both cold boot and warm restore,
  relaying bytes bidirectionally to the worker UDS — zero R2 credentials or
  cache storage ever enter `kata-provider-firecracker` or the guest. Inside the
  guest, `kata-vm-init` binds `127.0.0.1:19201` (`GUEST_BUILD_CACHE_LISTEN`)
  and bridges each TCP connection to `(VMADDR_CID_HOST, 5003)` ONLY when
  `HostVsockFrame::Configure { build_cache_enabled: true, .. }` arrives (after
  warm snapshot restore too, keeping warm snapshots zero-leakage).

### 5. Single-provider-per-node routing with strict `IsolationClass`

- Execution nodes advertise `IsolationClass` (`oci` or `microvm`) in signed
  `NodeHello` capabilities (one provider per `kata-worker` process; a single
  workstation may run both a `youki` node and a `firecracker` node side by side).
- Starlark stages may declare `isolation = "microvm"` (defaulting to any
  certified containment backend, or `"oci"`).
- `kata-control` routes `isolation = "microvm"` strictly to enrolled nodes
  advertising `IsolationClass::MicroVm` and refuses admission/placement by name
  (`isolation_class_unavailable`) if none is available — **zero weaker fallback**
  to `youki`.

### 6. Protocol & certificate versioning

- The microVM wire contract lives in a dedicated leaf crate,
  `crates/firecracker-protocol` (`FIRECRACKER_PROTOCOL_VERSION = 3`,
  `FIRECRACKER_CERTIFICATE_VERSION = 1`), keeping `crates/provider-protocol`
  (rootless OCI `youki`) and `TOOLHOST_SOURCE_DIGEST` independently versioned
  with zero cross-coupling.
- `crates/firecracker-protocol` defines both the host↔provider frames
  (`VmSupervisorFrame` / `VmProviderFrame` / `FirecrackerMeasuredBasis` /
  `FirecrackerVmPlan` with optional `build_cache_socket` / optional
  `VmSnapshotPlan`) and the host↔guest `virtio-vsock` frames (`HostVsockFrame`
  including `Configure::build_cache_enabled`, `GuestVsockFrame`, and
  `VSOCK_PORT_BUILD_CACHE = 5003` alongside control/toolhost/egress ports for
  `/work` upload, warm-snapshot preparation, stage/toolhost execution, capture
  streaming, and post-run `/work` delta collection).
- Every decode enforces `#[serde(deny_unknown_fields)]` and exhaustive
  destructuring.

### 7. Digest-pinned warm snapshots per `env.erofs` (sub-15 ms KVM clone restore)

To eliminate repeated ~700–1000 ms cold Linux kernel boots across stages
sharing a pinned `env.erofs`, `kata-worker` (`crates/worker/src/firecracker_snapshot.rs`)
and `kata-provider-firecracker` (`bin/kata-provider-firecracker/src/snapshot.rs`)
support optional digest-pinned warm snapshots (direct unprivileged Firecracker
mode; `jailer` mode stays on cold boot fail-closed):

- **Strict portable `WarmSnapshotKey` derivation (`schema = 2`):** A
  domain-separated BLAKE3 digest (`"kata.firecracker.warm-snapshot-key.v2\0"`)
  with length-prefixed labeled fields over ALL execution-relevant inputs:
  - Firecracker `ExecutorTerm` digest (including the ADR 0003 S4 `harness` term)
  - `EnvironmentId` and pinned `/dev/vdb` `env.erofs` SHA-256
  - Pinned `vmlinux` SHA-256 and canonical `boot_args` SHA-256
  - Pinned `/dev/vda` runtime `rootfs.erofs` SHA-256 (`erofs-runtime-rootfs-v4`,
    incorporating `kata-vm-init`, optional `kata-toolhost`, and optional `kata-harness`)
    and `kata-vm-init` SHA-256
  - Pinned `firecracker` binary SHA-256
  - Guest `vcpu_count`, `mem_size_mib`, host `ARCH`, `cpu_template`,
    `host_cpu_compat`, `kvm_api_version`
    - **`host_cpu_compat` CPU compatibility gate:** When `cpu_template` is
      pinned (`Some(tmpl)`), `host_cpu_compat = "<vendor>:template:<tmpl>"`,
      making warm snapshots portable across same-vendor KVM nodes. When
      unpinned (`None`), `host_cpu_compat = "<vendor>:host:<blake3>"` hashes
      `/proc/cpuinfo` vendor, family, model, stepping, and sorted feature flags
      so incompatible bare-metal CPUs fail closed without loading foreign
      vCPU register state.
  - Guest shim paths (`sh_path`, `busybox_path`, `env_path`, `ssl_cert_file`)
    resolved identically by `resolve_canonical_guest_shims` on both driver
    lookup and provider capture/commit so local-closure and prebuilt-EROFS
    lookup keys always match committed manifest keys.
  Moving ANY axis by 1 bit misses the store and never aliases a stale snapshot.
- **Host-path-independent `vmstate.bin` (CWD-relative portable drives):**
  Firecracker `PUT /snapshot/load` opens the exact `path_on_host` strings
  embedded in `vmstate.bin` during capture. To keep snapshots portable across
  nodes and different `--state-dir`s with zero root or mount-namespace tricks,
  `kata-provider-firecracker` stages `<state_root>/drives/{rootfs.erofs,env.erofs}`
  via hardlinks (falling back to read-only symlinks across filesystems) pointing
  at the SHA-256-verified local `rootfs.erofs` and `env.erofs`, launches
  Firecracker with `.current_dir(&drives_dir)`, and writes relative
  `"path_on_host": "rootfs.erofs"` / `"env.erofs"` into `vm.json` on capture.
  Restore verifies both drives strictly by SHA-256 digest (never host path
  string equality).
- **Cross-node Cloudflare R2 warm snapshot & EROFS sync (`crates/content-plane/src/firecracker_r2.rs`):**
  - `R2WarmSnapshotSync` stores portable snapshots under
    `fc-snapshots/v2/<key_hex>/{vmstate.bin,mem.bin.zst,manifest.json}`
    (`FC_SNAPSHOTS_PREFIX = "fc-snapshots/v2"`, `WARM_SNAPSHOT_MANIFEST_SCHEMA = 3`)
    using streaming zstd compression (`zstd`, bounded RSS, dual compressed +
    uncompressed SHA-256 verification, and a fail-closed decompression-bomb cap
    refusing any stream where `written > expected_mem_bytes`), with `manifest.json`
    written **LAST** as the atomic commit point and idempotent `HEAD manifest.json`
    deduplication.
  - `R2ErofsEnvIndex` stores deterministic environment indexes at
    `fc-envs/v1/<environment_id>.json` (`ErofsEnvManifest`) referencing CAS
    blobs at `cas/<aa>/<sha256>.sha256`.
  - Lookup order in `FirecrackerStageDriver::resolve_warm_snapshot_for_plan`:
    1. Ensure deterministic local `runtime.erofs` & `env.erofs` exist (fetching
       `env.erofs` via `R2ErofsEnvIndex` when configured),
    2. Local `WarmSnapshotStore` hit (SHA-256 + `host_cpu_compat` verified),
    3. R2 `R2WarmSnapshotSync::fetch_to_store` hit (verifies `schema == 3`,
       `key_hex`, `WarmSnapshotKeyInputs` including `host_cpu_compat` BEFORE
       downloading `mem.bin.zst`, streams zstd decompression with
       `written <= expected_mem_bytes` + dual compressed/uncompressed SHA-256
       verification into `StagedSnapshotDir`, commits atomically `0444`/`0600`),
    4. Cold capture (stripped of `build_cache_socket` and `egress_allow`) +
       asynchronous background R2 publish (`env.erofs` + `vmstate.bin` ->
       `mem.bin.zst` -> `manifest.json` last).
- **Atomic on-disk store & pinned LRU (`<state_dir>/fc-snapshots/<key_hex>/`, or `<worker_state>/fc-snapshots/<key_hex>/` via `with_default_warm_snapshots`):**
  - Root and entry directories are owner-only (`0700`); `WarmSnapshotStore::open`
    fails closed if an existing root path is a symlink, non-directory, wrong UID,
    or group/world-accessible (`mode & 0o077 != 0`), never silently `chmod`ing a
    loose directory. Captures stage into `.stage-*` (`0700`, swept on restart).
  - `vmstate.bin` and `mem.bin` are sealed strictly read-only (`0444`, zero
    write bits), then `manifest.json` (`0600`, `#[serde(deny_unknown_fields)]`,
    carrying SHA-256 + byte lengths of both files and full `WarmSnapshotKeyInputs`)
    is written and fsynced **LAST** before atomic directory rename.
  - Every active clone holds a `PinnedWarmSnapshot` RAII pin; bounded LRU
    eviction (`max_entries`, `max_total_bytes`) skips all actively pinned
    entries and triggers deferred eviction when the last pin drops.
- **Clean pre-assignment capture phase (`VmSnapshotPlan::Capture`):**
  - Launches Firecracker with `--api-sock` + `--config-file` (built-in seccomp
    v2 enabled; `"entropy": {}` `virtio-rng` attached; zero `virtio-net` NIC).
  - Sends `HostVsockFrame::PrepareSnapshot`: guest PID 1 (`kata-vm-init`)
    mounts read-only `/nix/store` (`/dev/vdb`), installs `/bin` and `/usr/bin`
    shims, brings `lo` UP, binds `VsockListener` on `VSOCK_PORT_CONTROL` (`5000`),
    emits `GuestVsockFrame::SnapshotReady`, closes the capture stream, and blocks
    in kernel `accept()` with **ZERO `/work`, `/tmp`, or stage state**.
  - Provider calls `PATCH /vm {"state": "Paused"}` and `PUT /snapshot/create`
    (`snapshot_type: "Full"`) over Firecracker's local HTTP/1.1 API socket, then
    terminates the capture VMM.
- **Per-clone isolated restore phase (`VmSnapshotPlan::Restore`):**
  - **Fail-closed pre-flight & drive verification:** Both
    `WarmSnapshotStore::acquire_verified_for_drives` and
    `kata-provider-firecracker` verify non-symlink regular snapshot backing
    files, strictly read-only permissions (`(mode & 0o222) == 0`), exact sizes,
    exact SHA-256 of `vmstate.bin`, `mem.bin`, AND the `/dev/vda`
    `rootfs.erofs` and `/dev/vdb` `env.erofs` backing drives staged into
    `<state_root>/drives/`, plus exact `WarmSnapshotKeyInputs` (including
    `host_cpu_compat`) match.
  - **Pre-`Accepted` restore & cold-boot fallback:** The provider emits
    `VmProviderFrame::Accepted` ONLY after `PUT /snapshot/load`, the
    post-restore vsock handshake, guest CRNG reseeding, guest `CLOCK_REALTIME`
    sync, and `GuestVsockFrame::Configured` have all succeeded. Any failure
    returns `VmProviderFrame::Refused` before `Accepted`; `FirecrackerStageDriver`
    drops the pin, invalidates and purges the broken snapshot key from disk so
    it cannot poison later stages, and falls back cleanly to a cold boot.
  - **Private CoW RAM & fresh per-attempt vsock:** Provider launches Firecracker
    with `--api-sock <attempt_api_sock>` (built-in seccomp v2 active) and sends
    `PUT /snapshot/load` using `mem_backend: { backend_type: "File", backend_path }`
    (Firecracker opens `mem.bin` `O_RDONLY` and maps `MAP_PRIVATE` CoW so
    concurrent clones NEVER observe each other's RAM or `/tmp` mutations and
    never modify `mem.bin` on disk), `vsock_override: { uds_path }` (giving each
    clone its own private control/toolhost/egress Unix socket paths), and
    `resume_vm: true`. Note that `snapshot_load_us` measures the Firecracker
    `PUT /snapshot/load` + resume RPC, `vmm_ready_us` measures VMM spawn through
    `GuestVsockFrame::Configured`, and pre-spawn SHA-256 verification runs
    before `restore_start`.
  - **Cryptographic per-clone entropy & wall-clock sync:** Provider dials
    host→guest `CONNECT 5000\n` on the clone's private vsock UDS, generates a
    fresh 32-byte host CSPRNG seed from `/dev/urandom`, reads current host
    `CLOCK_REALTIME` (`host_realtime_unix_ns`), and sends
    `HostVsockFrame::Configure`. Guest PID 1 drains 512 bytes from `/dev/hwrng`
    (flushing Linux's 64-byte pre-snapshot `virtio-rng` buffer cache), writes
    host seed + fresh `hwrng` bytes into `/dev/urandom`, invokes
    `ioctl(/dev/urandom, RNDRESEEDCRNG)` (`0x5207`) to force an immediate
    kernel ChaCha20 CRNG reseed, steps guest `CLOCK_REALTIME` via safe
    `clock_settime(CLOCK_REALTIME)` (so `date`, TLS certificate validity, file
    mtimes, and commit timestamps match a cold-booted microVM), refuses
    fail-closed if either reseeding or clock sync fails, and mounts a fresh
    per-attempt `/work` `tmpfs`.

- **Operator CLI & NixOS opt-in (`kata-worker connect`, disabled by default):**
  - `--firecracker-warm-snapshots` (`KATA_FIRECRACKER_WARM_SNAPSHOTS=1`): enables
    `WarmSnapshotStore` with `capture_on_miss = true` on `--isolation microvm`
    nodes (refused fail-closed under `--isolation oci` or when combined with
    `--firecracker-jailer-*`).
  - `--firecracker-snapshot-dir <path>` (`KATA_FIRECRACKER_SNAPSHOT_DIR`):
    optional directory override storing `<key_hex>/` warm snapshots (defaults to
    `<state_dir>/fc-snapshots`; requires `--firecracker-warm-snapshots`; must be
    a dedicated owner-only `0700` non-symlink directory distinct from
    `--state-dir`, `--identity-dir`, `--firecracker-cache-dir`,
    `--main-data-dir`, and `<state_dir>/oci-worker-state`).
  - `--firecracker-snapshot-max-entries <N>`
    (`KATA_FIRECRACKER_SNAPSHOT_MAX_ENTRIES`): optional bounded-LRU entry cap
    (default `8`, must be `>= 1`; requires `--firecracker-warm-snapshots`).
  - `--firecracker-r2-sync` (`KATA_FIRECRACKER_R2_SYNC=1`): attaches
    `R2WarmSnapshotSync` and `R2ErofsEnvIndex` to `FirecrackerStageDriver`
    reusing `--r2-endpoint` (`R2_ENDPOINT`), `--r2-bucket` (`R2_BUCKET`),
    `--r2-region` (`R2_REGION`), and `R2_ACCESS_KEY_ID` /
    `R2_SECRET_ACCESS_KEY` (refused fail-closed under `--isolation oci` or when
    R2 configuration/credentials are incomplete).
  - On NixOS, configure declaratively via
    `services.kata.node.firecracker.warmSnapshots.{enable,dir,maxEntries}` and
    `services.kata.node.firecracker.r2Sync.{enable,endpoint,bucket,region}` in
    `nix/modules/kata-node.nix` (disabled by default; R2 keys are supplied
    strictly via `services.kata.node.environmentFile`).

## Acceptance criteria

- Host-free tests pin `config/firecracker-pin.toml` parsing/refusals,
  `ProtocolVersion(11)` / `CertificateVersion(5)` framing & certificate
  mismatch refusals, executor-term separation (`youki` vs `firecracker`),
  zero-fallback routing when `isolation = "microvm"` has no Firecracker node,
  warm-snapshot key sensitivity on every input axis, atomic commit permissions
  (`0700`/`0600`/`0444`), tamper/symlink/writable-backing/key-mismatch refusals,
  pinned LRU eviction, and Firecracker `jailer` hardening (fail-closed refusal
  of `uid=0`/`gid=0`, relative/`..` paths, `vm_id` outside `[A-Za-z0-9-]`,
  `SUN_LEN` overflow, and `--mode user` without root or the full required
  capability set; deterministic `jailer` argv and chroot-relative path
  translation; safe read-only hard-link staging with isolated `0444` copy
  fallback; host API socket probe with child-exit fast-fail; and deterministic
  per-VM chroot cleanup on teardown).
- Live `/dev/kvm` tests prove:
  1. Shell stage execution + `/work` create/modify/delete round-trip over
     `vsock` into CAS `TreeDelta`.
  2. Interactive `kata-toolhost` agent session over `vsock`.
  3. `NetPolicy::Offline` zero-NIC enforcement & `NetPolicy::Egress` L7
     allowlist enforcement (allowlisted host succeeds; non-allowlisted host and
     raw sockets refused).
  4. Abrupt `SIGKILL` of `kata-provider-firecracker` → `cgroup.kill` empties
     the VMM and vCPU threads cleanly.
  5. Warm snapshot capture & concurrent clone restore (`firecracker_snapshot_live`):
     sub-15 ms KVM restore (`PUT /snapshot/load` + configured guest vsock,
     >50x faster than cold boot), zero cross-clone RAM/`/tmp`/`/work`/`/out`
     leakage, byte-unchanged read-only `mem.bin`, distinct per-clone
     `/dev/urandom` & `/dev/hwrng` entropy, synchronized guest `CLOCK_REALTIME`
     after a capture-to-restore delay, driver lookup key == committed key for
     local-closure environments, fail-closed refusal on mutated `ExecutorTerm`
     or 1-byte `vmstate.bin` / `env.erofs` tampering, and key invalidation +
     clean cold-boot fallback on poisoned `PUT /snapshot/load` failure.
  6. `build_cache` over `virtio-vsock` (`firecracker_build_cache_vsock_live`):
     real Firecracker KVM `Offline` microVMs (zero NIC) prove `read_write` CAS
     and WebDAV population + SHA-256 mismatch `400`, `read_only` byte-exact
     hits (`hits == 2`) + `PUT`/`MKCOL` `403` refusals (`refused_writes >= 2`)
     on warm-snapshot restore, and `build_cache = None` refusing `127.0.0.1:19201`
     on the exact same zero-leakage warm snapshot.
  7. Cross-node portable R2 warm snapshots
     (`firecracker_cross_node_r2_warm_snapshot_live`): real Firecracker KVM +
     real Cloudflare R2 proves Node A captures a CWD-relative portable warm
     snapshot and publishes `vmstate.bin`, `mem.bin`, `manifest.json` (last),
     and `fc-envs/v1/` to R2, Node B on a completely different host path with
     an empty local snapshot & EROFS cache hydrates from R2 on turn 1 with
     `restored_from_snapshot=true` and `< 30 ms` VMM ready, mismatched
     `host_cpu_compat` fails closed, and teardown leaves `0` leaked R2 objects.
- Protected properties and live cells are recorded in
  `docs/architecture/protected-properties.{md,toml}` and verified in L1 gates.
