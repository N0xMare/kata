//! Leaf wire protocol for `kata-provider-firecracker` (host ↔ provider) and
//! `kata-vm-init` (host ↔ guest over `virtio-vsock`, ADR 0006).
//!
//! Kept intentionally separate from `kata-provider-protocol` (rootless OCI
//! `youki`) so microVM frame evolution never couples to OCI `OciBundlePlan` or
//! perturbs `youki`'s `TOOLHOST_SOURCE_DIGEST`.
//!
//! Framing matches `kata-provider-protocol`:
//! `[u32 big-endian length][UTF-8 JSON body]`, refusing zero-length and
//! over-ceiling frames (`MAX_FRAME_BYTES = 8 MiB`). Every wire struct enforces
//! `#[serde(deny_unknown_fields)]`.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

/// Current host ↔ `kata-provider-firecracker` wire protocol version.
///
/// v3 introduces `VSOCK_PORT_BUILD_CACHE` (`5003`),
/// `FirecrackerVmPlan::build_cache_socket`, and
/// `HostVsockFrame::Configure::build_cache_enabled` for worker-owned
/// per-capsule build cache proxying over `virtio-vsock` (ADR 0006 + ADR 0007).
pub const FIRECRACKER_PROTOCOL_VERSION: u16 = 3;

/// Current `FirecrackerMeasuredBasis` certificate vocabulary version.
pub const FIRECRACKER_CERTIFICATE_VERSION: u16 = 1;

/// Dedicated guest `AF_VSOCK` port for control, `/work` input/output sync,
/// and shell stdout/stderr capture streaming.
pub const VSOCK_PORT_CONTROL: u32 = 5000;

/// Dedicated guest `AF_VSOCK` port for raw byte-stream bridging of
/// `kata-toolhost` stdin/stdout pipes on `AgentToolhost` stages.
pub const VSOCK_PORT_TOOLHOST: u32 = 5001;

/// Dedicated guest `AF_VSOCK` port for the host-side L7 HTTP/HTTPS CONNECT
/// `egress_allow` allowlist proxy (active only when `egress_allow` is non-empty).
pub const VSOCK_PORT_EGRESS: u32 = 5002;

/// Dedicated guest `AF_VSOCK` port for the worker-owned per-capsule build cache
/// proxy (`127.0.0.1:19201`, active only when `build_cache_socket` is `Some`,
/// ADR 0006 + ADR 0007).
pub const VSOCK_PORT_BUILD_CACHE: u32 = 5003;

/// Guest CID assigned to each single-VM Firecracker instance (CID 2 is host).
pub const FIRECRACKER_GUEST_CID: u32 = 3;

/// Maximum JSON frame size on both host↔provider and host↔guest control streams.
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Maximum raw file chunk payload per `WorkFileChunk` / `WorkDeltaChunk` (256 KiB).
pub const MAX_WORK_CHUNK_BYTES: usize = 256 * 1024;

/// Framing and decode errors.
#[derive(Debug, thiserror::Error)]
pub enum VmFrameError {
    #[error("firecracker protocol: peer sent zero-byte frame body")]
    EmptyBody,
    #[error("firecracker protocol: frame body {declared} exceeds ceiling {ceiling}")]
    BodyTooLarge { declared: usize, ceiling: usize },
    #[error("firecracker protocol: peer closed stream")]
    PeerClosed,
    #[error("firecracker protocol: malformed JSON frame: {0}")]
    Malformed(String),
    #[error("firecracker protocol: I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Encode one length-prefixed JSON frame.
pub fn encode_frame<T: Serialize>(frame: &T) -> Result<Vec<u8>, VmFrameError> {
    let body = serde_json::to_vec(frame).map_err(|e| VmFrameError::Malformed(e.to_string()))?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(VmFrameError::BodyTooLarge {
            declared: body.len(),
            ceiling: MAX_FRAME_BYTES,
        });
    }
    let len = u32::try_from(body.len()).map_err(|_| VmFrameError::BodyTooLarge {
        declared: body.len(),
        ceiling: MAX_FRAME_BYTES,
    })?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Write one length-prefixed JSON frame synchronously and flush.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, frame: &T) -> Result<(), VmFrameError> {
    let bytes = encode_frame(frame)?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// Read and decode one length-prefixed JSON frame synchronously.
pub fn read_frame<R: Read, T: serde::de::DeserializeOwned>(
    reader: &mut R,
) -> Result<T, VmFrameError> {
    let mut hdr = [0u8; 4];
    match reader.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(VmFrameError::PeerClosed),
        Err(e) => return Err(VmFrameError::Io(e)),
    }
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 {
        return Err(VmFrameError::EmptyBody);
    }
    if len > MAX_FRAME_BYTES {
        return Err(VmFrameError::BodyTooLarge {
            declared: len,
            ceiling: MAX_FRAME_BYTES,
        });
    }
    let mut buf = vec![0u8; len];
    match reader.read_exact(&mut buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(VmFrameError::PeerClosed),
        Err(e) => return Err(VmFrameError::Io(e)),
    }
    serde_json::from_slice(&buf).map_err(|e| VmFrameError::Malformed(e.to_string()))
}

// ---------------------------------------------------------------------------
// Host-measured Firecracker basis & provider certificate (ADR 0006 §2)
// ---------------------------------------------------------------------------

/// A pinned Nix store artifact by exact path and SHA-256 hex digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedArtifact {
    pub store_path: String,
    pub sha256: String,
}

/// Complete host-measured Firecracker basis folded into both provider
/// certificate verification and the microVM executor term / capsule reuse key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerMeasuredBasis {
    /// Pinned `firecracker` binary path & SHA-256.
    pub firecracker: PinnedArtifact,
    /// Pinned `mkfs.erofs` binary path & SHA-256.
    pub mkfs_erofs: PinnedArtifact,
    /// Pinned minimal guest `vmlinux` kernel path & SHA-256.
    pub kernel: PinnedArtifact,
    /// SHA-256 of the static musl `kata-vm-init` guest PID 1 binary.
    pub guest_init_sha256: String,
    /// SHA-256 of the canonical kernel boot command line.
    pub boot_args_sha256: String,
    /// Optional Firecracker CPU template (`"T2"`, `"C3"`, etc.) or `None`.
    pub cpu_template: Option<String>,
    /// Verified KVM API version returned by `KVM_GET_API_VERSION` (must be `12`).
    pub kvm_api_version: u32,
}

/// Provider certificate echoed by `kata-provider-firecracker` in its opening
/// `Hello` frame and checked byte-for-byte against the host's measurement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmProviderCertificate {
    /// Provider name (`"firecracker"`).
    pub provider: String,
    /// Echoed host-measured basis.
    pub measured_basis: FirecrackerMeasuredBasis,
}

/// Provider opening `Hello` frame.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmProviderHello {
    pub protocol_version: u16,
    pub certificate_version: u16,
    pub certificate: VmProviderCertificate,
}

/// Why a provider `Hello` was refused at admission.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VmCertificateRefusal {
    #[error("firecracker provider protocol version {got} != expected {expected}")]
    ProtocolMismatch { got: u16, expected: u16 },
    #[error("firecracker certificate version {got} != expected {expected}")]
    CertificateVersionMismatch { got: u16, expected: u16 },
    #[error("firecracker provider name `{got}` != declared `{expected}`")]
    ProviderNameMismatch { got: String, expected: String },
    #[error("firecracker provider echoed measured_basis disagrees with host certification")]
    MeasuredBasisMismatch,
}

/// Admit a `VmProviderHello` strictly against host measurement.
pub fn admit_firecracker_hello(
    hello: &VmProviderHello,
    expected_provider: &str,
    expected_basis: &FirecrackerMeasuredBasis,
) -> Result<(), VmCertificateRefusal> {
    if hello.protocol_version != FIRECRACKER_PROTOCOL_VERSION {
        return Err(VmCertificateRefusal::ProtocolMismatch {
            got: hello.protocol_version,
            expected: FIRECRACKER_PROTOCOL_VERSION,
        });
    }
    if hello.certificate_version != FIRECRACKER_CERTIFICATE_VERSION {
        return Err(VmCertificateRefusal::CertificateVersionMismatch {
            got: hello.certificate_version,
            expected: FIRECRACKER_CERTIFICATE_VERSION,
        });
    }
    if hello.certificate.provider != expected_provider {
        return Err(VmCertificateRefusal::ProviderNameMismatch {
            got: hello.certificate.provider.clone(),
            expected: expected_provider.to_owned(),
        });
    }
    if &hello.certificate.measured_basis != expected_basis {
        return Err(VmCertificateRefusal::MeasuredBasisMismatch);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Host ↔ Provider assignment frames (`kata-worker` ↔ `kata-provider-firecracker`)
// ---------------------------------------------------------------------------

/// Capture spool specification (matches `kata-provider-protocol::CaptureSpec`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmCaptureSpec {
    pub spool_dir: String,
    pub limit_bytes: u64,
}

/// Stage execution mode inside the Firecracker microVM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VmStageMode {
    /// One-shot shell/command stage executed by `kata-vm-init` with captured stdio.
    Shell {
        argv: Vec<String>,
        env: Vec<(String, String)>,
        cwd: String,
    },
    /// Interactive `kata-toolhost` agent session bridged over `vsock` port 5001
    /// to the worker-owned FIFOs.
    AgentToolhost {
        env: Vec<(String, String)>,
        cwd: String,
        stdin_fifo: String,
        stdout_fifo: String,
        stderr_fifo: String,
    },
}

/// Deterministic EROFS Nix-closure environment manifest produced by
/// `nix/mk-erofs-env.nix` (`$out/manifest.json`, ADR 0006 v2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErofsEnvManifest {
    pub schema: u16,
    pub label: String,
    pub system: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub roots: Vec<String>,
    pub path_prepend: Vec<String>,
    pub closure_count: usize,
    pub closure_store_paths: Vec<String>,
    #[serde(default)]
    pub busybox_path: Option<String>,
    #[serde(default)]
    pub sh_path: Option<String>,
    #[serde(default)]
    pub env_path: Option<String>,
    #[serde(default)]
    pub ssl_cert_file: Option<String>,
}

impl ErofsEnvManifest {
    /// Parse and validate a `manifest.json` file emitted by `nix/mk-erofs-env.nix`.
    pub fn from_file(path: &std::path::Path) -> Result<Self, String> {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("read EROFS manifest {}: {e}", path.display()))?;
        Self::from_json_bytes(&bytes)
    }

    /// Parse and validate JSON manifest bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, String> {
        let manifest: Self =
            serde_json::from_slice(bytes).map_err(|e| format!("parse EROFS manifest JSON: {e}"))?;
        if manifest.schema != 1 {
            return Err(format!(
                "unsupported EROFS manifest schema {} (expected 1)",
                manifest.schema
            ));
        }
        if manifest.sha256.len() != 64 || !manifest.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid EROFS manifest sha256 `{}` (expected 64 hex chars)",
                manifest.sha256
            ));
        }
        Ok(manifest)
    }
}

/// Warm snapshot execution directive attached to [`FirecrackerVmPlan`] (ADR 0006 §7).
///
/// Optional (`None` = standard cold boot). When present:
/// - `Capture`: boot a clean pre-assignment idle guest (pinned kernel + runtime
///   rootfs + read-only `/nix/store` EROFS + shims + loopback UP, ZERO `/work`
///   or stage state), pause via Firecracker's HTTP API, dump `vmstate.bin` and
///   `mem.bin` into `output_dir`, and exit cleanly.
/// - `Restore`: launch Firecracker with `--api-sock`, re-verify `vmstate.bin`,
///   `mem.bin`, `rootfs_erofs_path`, and `env_erofs_path` digests fail-closed
///   (plus read-only permissions on snapshot backing files), invoke
///   `PUT /snapshot/load` with `MAP_PRIVATE` read-only `mem.bin` and fresh
///   per-attempt `vsock_override`, deliver a fresh per-attempt 32-byte host
///   CSPRNG entropy seed and current host `CLOCK_REALTIME` over the fresh vsock
///   channel, emit `Accepted` once configured, and execute the stage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum VmSnapshotPlan {
    Capture {
        /// Staging directory where the provider writes `vmstate.bin`, `mem.bin`,
        /// and `capture-meta.json`.
        output_dir: String,
    },
    Restore {
        /// Absolute path to immutable read-only `vmstate.bin`.
        vmstate_path: String,
        /// Expected SHA-256 hex digest of `vmstate.bin` (re-verified fail-closed).
        vmstate_sha256: String,
        /// Absolute path to immutable read-only `mem.bin` (mapped `MAP_PRIVATE`).
        mem_path: String,
        /// Expected SHA-256 hex digest of `mem.bin` (re-verified fail-closed).
        mem_sha256: String,
        /// Absolute path to the pinned `/dev/vda` runtime `rootfs.erofs` opened by Firecracker.
        rootfs_erofs_path: String,
        /// Expected SHA-256 hex digest of `rootfs_erofs_path` (re-verified fail-closed).
        rootfs_erofs_sha256: String,
        /// Absolute path to the pinned `/dev/vdb` `/nix/store` `env.erofs` opened by Firecracker.
        env_erofs_path: String,
        /// Expected SHA-256 hex digest of `env_erofs_path` (re-verified fail-closed).
        env_erofs_sha256: String,
        /// Deterministic `WarmSnapshotKey` hex digest recorded for auditability.
        snapshot_key: String,
    },
}

/// Canonical guest `/bin` and `SSL_CERT_FILE` shim paths derived identically by
/// `kata-provider-firecracker` (at EROFS preparation / warm-snapshot capture)
/// and `kata-worker` (at warm-snapshot key derivation / lookup) so driver
/// lookup keys always equal committed manifest keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedGuestShims {
    pub sh_path: Option<String>,
    pub busybox_path: Option<String>,
    pub env_path: Option<String>,
    pub ssl_cert_file: Option<String>,
}

/// Resolve canonical guest shim paths from `plan`.
///
/// - When `plan.env_erofs_path` is `None` (local closure), discovers missing
///   `bin/busybox`, `bin/sh`, `bin/env`, and `etc/ssl/certs/ca-bundle.crt` by
///   probing `plan.closure_store_paths` in order.
/// - In both prebuilt-EROFS and local-closure modes, defaults missing
///   `sh_path` and `env_path` to `busybox_path`.
#[must_use]
pub fn resolve_canonical_guest_shims(plan: &FirecrackerVmPlan) -> ResolvedGuestShims {
    let mut busybox_path = plan.busybox_path.clone();
    let mut sh_path = plan.sh_path.clone();
    let mut env_path = plan.env_path.clone();
    let mut ssl_cert_file = plan.ssl_cert_file.clone();

    if plan.env_erofs_path.is_none() {
        for sp in &plan.closure_store_paths {
            let src = std::path::Path::new(sp);
            if busybox_path.is_none() && src.join("bin/busybox").is_file() {
                busybox_path = Some(format!("{sp}/bin/busybox"));
            }
            if sh_path.is_none() && src.join("bin/sh").is_file() {
                sh_path = Some(format!("{sp}/bin/sh"));
            }
            if env_path.is_none() && src.join("bin/env").is_file() {
                env_path = Some(format!("{sp}/bin/env"));
            }
            if ssl_cert_file.is_none() && src.join("etc/ssl/certs/ca-bundle.crt").is_file() {
                ssl_cert_file = Some(format!("{sp}/etc/ssl/certs/ca-bundle.crt"));
            }
        }
    }

    if sh_path.is_none() {
        sh_path.clone_from(&busybox_path);
    }
    if env_path.is_none() {
        env_path.clone_from(&busybox_path);
    }

    ResolvedGuestShims {
        sh_path,
        busybox_path,
        env_path,
        ssl_cert_file,
    }
}

/// Full Firecracker microVM execution plan handed from `kata-worker` to
/// `kata-provider-firecracker`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerVmPlan {
    /// Unique VM identifier for this attempt.
    pub vm_id: String,
    /// Number of vCPUs allocated to the microVM (>= 1).
    pub vcpu_count: u8,
    /// Guest RAM in MiB (>= 64).
    pub mem_size_mib: u32,
    /// Guest `/work` tmpfs size bound in MiB (>= 16).
    pub work_tmpfs_mib: u32,
    /// Declared Nix environment identifier (cache key for read-only EROFS image).
    pub environment_id: String,
    /// Declared immutable `/nix/store/...` closure paths (used when `env_erofs_path` is `None`).
    pub closure_store_paths: Vec<String>,
    /// Optional prebuilt (or R2/CAS-fetched) read-only `/nix/store` EROFS image
    /// attached directly as `/dev/vdb` (skipping host `mkfs.erofs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_erofs_path: Option<String>,
    /// Required SHA-256 hex digest whenever `env_erofs_path` is `Some` (fail-closed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_erofs_sha256: Option<String>,
    /// Optional guest `/bin/sh` target inside `/nix/store` (auto-detected if `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sh_path: Option<String>,
    /// Optional guest `/bin/busybox` target inside `/nix/store` (auto-detected if `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busybox_path: Option<String>,
    /// Optional guest `/usr/bin/env` target inside `/nix/store` (auto-detected if `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_path: Option<String>,
    /// Optional CA bundle path inside `/nix/store` (`SSL_CERT_FILE` default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssl_cert_file: Option<String>,
    /// PATH prefix entries inside the guest (e.g., `/nix/store/.../bin`).
    pub path_prepend: Vec<String>,
    /// Absolute path to the static musl `kata-vm-init` binary on the host.
    pub guest_init_path: String,
    /// Optional absolute path to the static musl `kata-toolhost` binary on the host.
    pub toolhost_path: Option<String>,
    /// Optional absolute path to the static musl `kata-harness` binary on the host
    /// (staged as `/.kata/kata-harness` alongside `/.kata/kata-toolhost`, ADR 0003 S4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_path: Option<String>,
    /// Host directory caching deterministic runtime rootfs and `<environment_id>.erofs` images.
    pub env_cache_dir: String,
    /// Attempt-local host `/work` directory (materialized before launch, updated on clean exit).
    pub work_dir: String,
    /// Optional attempt-local host `/out` directory; when set, files written to guest `/out`
    /// are streamed back over vsock and applied here before clean shutdown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_dir: Option<String>,
    /// Maximum aggregate bytes accepted back from guest `/work` delta.
    pub work_max_bytes: u64,
    /// Maximum file/dir entries accepted back from guest `/work` delta.
    pub work_max_entries: u64,
    /// Attempt-local scratch directory owned by this provider invocation (`vm.json`, `v.sock`, logs).
    pub state_root: String,
    /// Kata-owned delegated parent cgroup (`cgroup.kill` double-fault sweep subtree).
    pub cgroup_parent: Option<String>,
    /// Kernel boot command line (must match `measured_basis.boot_args_sha256`).
    pub boot_args: String,
    /// L7 `host:port` allowlist for cooperative `vsock` HTTP/HTTPS CONNECT proxy
    /// (`empty` = strictly `NetPolicy::Offline`, zero egress proxy bound).
    pub egress_allow: Vec<String>,
    /// Optional host-side Unix socket path bound by `kata-worker`'s per-capsule
    /// `BuildCacheProxy` (`None` = no build cache attached). Relayed over
    /// `VSOCK_PORT_BUILD_CACHE` (`5003`) to guest `127.0.0.1:19201`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_cache_socket: Option<String>,
    /// Measured basis verified by the provider before launching Firecracker.
    pub measured_basis: FirecrackerMeasuredBasis,
    /// Optional warm snapshot capture or restore directive (ADR 0006 §7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<VmSnapshotPlan>,
    /// Shell vs. interactive `kata-toolhost` mode.
    pub mode: VmStageMode,
}

/// Frames sent from `kata-worker` supervisor to `kata-provider-firecracker`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "frame", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum VmSupervisorFrame {
    Assign {
        protocol_version: u16,
        assignment_id: String,
        plan: FirecrackerVmPlan,
        capture: VmCaptureSpec,
        lease_until_boottime_ns: Option<u64>,
    },
    LeaseUntil {
        lease_until_boottime_ns: u64,
    },
}

/// Frames sent from `kata-provider-firecracker` back to `kata-worker`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "frame", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum VmProviderFrame {
    Hello(VmProviderHello),
    Accepted {
        assignment_id: String,
        vmm_pid: u32,
    },
    Completed {
        assignment_id: String,
        exit_code: Option<i32>,
        signal: Option<i32>,
        stdout_bytes: u64,
        stderr_bytes: u64,
        capture_exceeded: bool,
        work_files_synced: u64,
        work_bytes_synced: u64,
        /// Optional provider-measured Firecracker boot or snapshot-load latency
        /// (microseconds until the guest control channel is configured).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vmm_ready_us: Option<u64>,
        /// Optional pure Firecracker `PUT /snapshot/load` + resume RPC latency
        /// in microseconds (present on warm snapshot restores).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snapshot_load_us: Option<u64>,
        /// Whether this attempt restored from a warm snapshot (`None` or `Some(false)` = cold boot).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        restored_from_snapshot: Option<bool>,
    },
    Refused {
        assignment_id: String,
        code: String,
        reason: String,
    },
}

// ---------------------------------------------------------------------------
// Host ↔ Guest `virtio-vsock` control protocol (port 5000, ADR 0006 §3)
// ---------------------------------------------------------------------------

/// Frames sent from `kata-provider-firecracker` (host) to `kata-vm-init` (guest)
/// over `virtio-vsock` port 5000.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "frame", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum HostVsockFrame {
    /// Configure guest `/nix/store` (`/dev/vdb`) mount, `/bin` & `/usr/bin` shims,
    /// `/work` tmpfs size, optional CA bundle default, optional per-attempt CSPRNG
    /// entropy seed (mandatory after warm snapshot restore), optional L7 egress
    /// loopback proxy, and optional per-capsule build cache loopback relay.
    Configure {
        work_tmpfs_mib: u32,
        egress_enabled: bool,
        /// Start the guest loopback-to-vsock build cache relay (`127.0.0.1:19201`
        /// -> host vsock port `VSOCK_PORT_BUILD_CACHE`). Executes after warm
        /// snapshot restore as well so warm snapshots hold zero cache state.
        #[serde(default)]
        build_cache_enabled: bool,
        #[serde(default)]
        mount_nix_store_vdb: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sh_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        busybox_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        env_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ssl_cert_file: Option<String>,
        /// Fresh per-attempt 32-byte host CSPRNG entropy seed encoded as 64 hex chars.
        /// Written to `/dev/urandom` followed by `RNDRESEEDCRNG` so every clone
        /// restored from the same warm snapshot gets an independent guest CRNG.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entropy_seed_hex: Option<String>,
        /// Current host `CLOCK_REALTIME` in nanoseconds since UNIX epoch.
        /// Mandatory after warm snapshot restore so guest wall time (`date`, TLS
        /// certificate checks, file mtimes) is stepped via `clock_settime` from
        /// capture time to current host wall time before `Configured`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_realtime_unix_ns: Option<u64>,
    },
    /// Prepare a clean pre-assignment idle guest for warm snapshot capture
    /// (ADR 0006 §7): mount read-only `/nix/store`, install `/bin` & `/usr/bin`
    /// shims, bring `lo` UP, bind the post-restore control vsock listener on
    /// `VSOCK_PORT_CONTROL`, emit `GuestVsockFrame::SnapshotReady`, close the
    /// capture stream, and block in `accept()` with ZERO `/work` or stage state.
    PrepareSnapshot {
        #[serde(default)]
        mount_nix_store_vdb: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sh_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        busybox_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        env_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ssl_cert_file: Option<String>,
    },
    /// Create a directory inside `/work` (relative path, e.g. `"src/api"`).
    WorkDir { path: String },
    /// Begin streaming a regular file into `/work`.
    WorkFileBegin { path: String, mode: u32, size: u64 },
    /// Raw file bytes (base64-free byte array kept small <= `MAX_WORK_CHUNK_BYTES`).
    WorkFileChunk { bytes: Vec<u8> },
    /// Create a relative symlink inside `/work`.
    WorkSymlink { path: String, target: String },
    /// All `/work` input files have been uploaded; launch the stage now.
    RunShell {
        argv: Vec<String>,
        env: Vec<(String, String)>,
        cwd: String,
        capture_limit_bytes: u64,
    },
    /// All `/work` input files have been uploaded; launch `/.kata/kata-toolhost`
    /// bridging stdin/stdout to `vsock` port `VSOCK_PORT_TOOLHOST`.
    RunToolhost {
        env: Vec<(String, String)>,
        cwd: String,
    },
    /// Host confirms post-run `/work` delta has been validated and persisted;
    /// guest may now invoke `reboot(LINUX_REBOOT_CMD_RESTART)`.
    AckShutdown,
}

/// Frames sent from `kata-vm-init` (guest) to `kata-provider-firecracker` (host)
/// over `virtio-vsock` port 5000.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "frame", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum GuestVsockFrame {
    /// Guest PID 1 booted, mounted `/proc`/`/sys`/`/dev`, ready for `Configure`
    /// or `PrepareSnapshot`.
    Ready { kernel_release: String },
    /// Guest finished `PrepareSnapshot`, bound its post-restore vsock listener,
    /// and is parked cleanly for `PATCH /vm {"state": "Paused"}` + `PUT /snapshot/create`.
    SnapshotReady,
    /// Guest confirmed `Configure` and mounted `/work` tmpfs.
    Configured,
    /// Captured stdout bytes from a `RunShell` stage.
    Stdout { bytes: Vec<u8> },
    /// Captured stderr bytes from a `RunShell` stage.
    Stderr { bytes: Vec<u8> },
    /// Stage process finished and all guest descendants have been killed & reaped.
    StageExited {
        exit_code: Option<i32>,
        signal: Option<i32>,
        capture_exceeded: bool,
    },
    /// One directory present in post-run `/work`.
    WorkDeltaDir { path: String },
    /// Begin one regular file present in post-run `/work`.
    WorkDeltaFileBegin { path: String, mode: u32, size: u64 },
    /// Chunk of the active post-run `/work` file.
    WorkDeltaFileChunk { bytes: Vec<u8> },
    /// One relative symlink present in post-run `/work`.
    WorkDeltaSymlink { path: String, target: String },
    /// Entire post-run `/work` tree has been streamed; awaiting `AckShutdown`.
    WorkDeltaDone {
        total_entries: u64,
        total_bytes: u64,
    },
    /// Guest-side fatal init error (refused before stage or during setup).
    Error { message: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_basis() -> FirecrackerMeasuredBasis {
        FirecrackerMeasuredBasis {
            firecracker: PinnedArtifact {
                store_path: "/nix/store/aaa-firecracker/bin/firecracker".into(),
                sha256: "0".repeat(64),
            },
            mkfs_erofs: PinnedArtifact {
                store_path: "/nix/store/bbb-erofs/bin/mkfs.erofs".into(),
                sha256: "1".repeat(64),
            },
            kernel: PinnedArtifact {
                store_path: "/nix/store/ccc-vmlinux/vmlinux".into(),
                sha256: "2".repeat(64),
            },
            guest_init_sha256: "3".repeat(64),
            boot_args_sha256: "4".repeat(64),
            cpu_template: None,
            kvm_api_version: 12,
        }
    }

    #[test]
    fn frame_codec_round_trips_and_refuses_zero_or_unknown_fields() {
        let frame = GuestVsockFrame::Ready {
            kernel_release: "6.18.53".into(),
        };
        let encoded = encode_frame(&frame).unwrap();
        let mut cursor = std::io::Cursor::new(encoded);
        let decoded: GuestVsockFrame = read_frame(&mut cursor).unwrap();
        assert_eq!(decoded, frame);

        let mut empty = std::io::Cursor::new(0u32.to_be_bytes());
        assert!(matches!(
            read_frame::<_, GuestVsockFrame>(&mut empty),
            Err(VmFrameError::EmptyBody)
        ));

        let bad_json = br#"{"kind":"ready","frame":{"kernel_release":"6.18.53","extra":1}}"#;
        let mut framed = Vec::new();
        framed.extend_from_slice(&u32::try_from(bad_json.len()).unwrap().to_be_bytes());
        framed.extend_from_slice(bad_json);
        assert!(matches!(
            read_frame::<_, GuestVsockFrame>(&mut std::io::Cursor::new(framed)),
            Err(VmFrameError::Malformed(_))
        ));
    }

    #[test]
    fn certificate_admission_requires_exact_basis_and_versions() {
        let basis = sample_basis();
        let hello = VmProviderHello {
            protocol_version: FIRECRACKER_PROTOCOL_VERSION,
            certificate_version: FIRECRACKER_CERTIFICATE_VERSION,
            certificate: VmProviderCertificate {
                provider: "firecracker".into(),
                measured_basis: basis.clone(),
            },
        };
        assert!(admit_firecracker_hello(&hello, "firecracker", &basis).is_ok());

        let mut wrong_init = basis.clone();
        wrong_init.guest_init_sha256 = "f".repeat(64);
        assert_eq!(
            admit_firecracker_hello(&hello, "firecracker", &wrong_init),
            Err(VmCertificateRefusal::MeasuredBasisMismatch)
        );

        let mut wrong_proto = hello.clone();
        wrong_proto.protocol_version = 99;
        assert_eq!(
            admit_firecracker_hello(&wrong_proto, "firecracker", &basis),
            Err(VmCertificateRefusal::ProtocolMismatch {
                got: 99,
                expected: FIRECRACKER_PROTOCOL_VERSION
            })
        );
    }

    #[test]
    fn erofs_env_manifest_parses_and_rejects_bad_schema_or_sha() {
        let valid = serde_json::json!({
            "schema": 1,
            "label": "kata-python",
            "system": "x86_64-linux",
            "sha256": "a".repeat(64),
            "size_bytes": 1024,
            "roots": ["/nix/store/aaa-busybox"],
            "path_prepend": ["/nix/store/aaa-busybox/bin"],
            "closure_count": 1,
            "closure_store_paths": ["/nix/store/aaa-busybox"],
            "busybox_path": "/nix/store/aaa-busybox/bin/busybox",
            "sh_path": "/nix/store/aaa-busybox/bin/sh",
            "env_path": "/nix/store/aaa-busybox/bin/env",
            "ssl_cert_file": "/nix/store/bbb-cacert/etc/ssl/certs/ca-bundle.crt"
        });
        let parsed = ErofsEnvManifest::from_json_bytes(&serde_json::to_vec(&valid).unwrap())
            .expect("valid manifest");
        assert_eq!(parsed.label, "kata-python");
        assert_eq!(
            parsed.env_path.as_deref(),
            Some("/nix/store/aaa-busybox/bin/env")
        );

        let mut bad_sha = valid.clone();
        bad_sha["sha256"] = serde_json::json!("not-hex");
        assert!(ErofsEnvManifest::from_json_bytes(&serde_json::to_vec(&bad_sha).unwrap()).is_err());

        let mut bad_schema = valid;
        bad_schema["schema"] = serde_json::json!(2);
        assert!(
            ErofsEnvManifest::from_json_bytes(&serde_json::to_vec(&bad_schema).unwrap()).is_err()
        );
    }

    #[test]
    fn snapshot_protocol_frames_round_trip_and_support_build_cache_flag() {
        // Configure without optional fields defaults them cleanly.
        let minimal_cfg = br#"{"kind":"configure","frame":{"work_tmpfs_mib":32,"egress_enabled":false,"mount_nix_store_vdb":true}}"#;
        let decoded_cfg: HostVsockFrame = serde_json::from_slice(minimal_cfg).expect("minimal cfg");
        assert!(matches!(
            decoded_cfg,
            HostVsockFrame::Configure {
                work_tmpfs_mib: 32,
                egress_enabled: false,
                build_cache_enabled: false,
                mount_nix_store_vdb: true,
                entropy_seed_hex: None,
                host_realtime_unix_ns: None,
                ..
            }
        ));

        // Post-restore Configure carrying entropy seed, host realtime clock, and build_cache_enabled round-trips cleanly.
        let post_restore_cfg = HostVsockFrame::Configure {
            work_tmpfs_mib: 64,
            egress_enabled: false,
            build_cache_enabled: true,
            mount_nix_store_vdb: false,
            sh_path: None,
            busybox_path: None,
            env_path: None,
            ssl_cert_file: None,
            entropy_seed_hex: Some("ab".repeat(32)),
            host_realtime_unix_ns: Some(1_760_000_000_123_456_789),
        };
        let cfg_enc = encode_frame(&post_restore_cfg).expect("encode post-restore Configure");
        let cfg_back: HostVsockFrame =
            read_frame(&mut std::io::Cursor::new(cfg_enc)).expect("decode post-restore Configure");
        assert_eq!(cfg_back, post_restore_cfg);

        // PrepareSnapshot and SnapshotReady round-trip cleanly.
        let prep = HostVsockFrame::PrepareSnapshot {
            mount_nix_store_vdb: true,
            sh_path: Some("/nix/store/a/bin/sh".into()),
            busybox_path: Some("/nix/store/a/bin/busybox".into()),
            env_path: Some("/nix/store/a/bin/env".into()),
            ssl_cert_file: None,
        };
        let encoded = encode_frame(&prep).expect("encode PrepareSnapshot");
        let back: HostVsockFrame =
            read_frame(&mut std::io::Cursor::new(encoded)).expect("decode PrepareSnapshot");
        assert_eq!(back, prep);

        let ready_enc = encode_frame(&GuestVsockFrame::SnapshotReady).expect("encode ready");
        let ready_back: GuestVsockFrame =
            read_frame(&mut std::io::Cursor::new(ready_enc)).expect("decode ready");
        assert_eq!(ready_back, GuestVsockFrame::SnapshotReady);

        // VmSnapshotPlan round-trips and refuses unknown fields.
        let restore = VmSnapshotPlan::Restore {
            vmstate_path: "/var/lib/kata/fc-snapshots/k/vmstate.bin".into(),
            vmstate_sha256: "a".repeat(64),
            mem_path: "/var/lib/kata/fc-snapshots/k/mem.bin".into(),
            mem_sha256: "b".repeat(64),
            rootfs_erofs_path: "/var/lib/kata/cache/runtime-aaa.erofs".into(),
            rootfs_erofs_sha256: "d".repeat(64),
            env_erofs_path: "/var/lib/kata/cache/env-bbb.erofs".into(),
            env_erofs_sha256: "e".repeat(64),
            snapshot_key: "c".repeat(64),
        };
        let json = serde_json::to_string(&restore).expect("serialize restore");
        let parsed: VmSnapshotPlan = serde_json::from_str(&json).expect("deserialize restore");
        assert_eq!(parsed, restore);

        let bad_snap = br#"{"action":"capture","output_dir":"/tmp/x","bogus":1}"#;
        assert!(serde_json::from_slice::<VmSnapshotPlan>(bad_snap).is_err());

        // Legacy Completed frame without timing fields decodes cleanly.
        let legacy_done = br#"{"kind":"completed","frame":{"assignment_id":"a1","exit_code":0,"signal":null,"stdout_bytes":10,"stderr_bytes":0,"capture_exceeded":false,"work_files_synced":1,"work_bytes_synced":5}}"#;
        let done: VmProviderFrame = serde_json::from_slice(legacy_done).expect("legacy completed");
        assert!(matches!(
            done,
            VmProviderFrame::Completed {
                vmm_ready_us: None,
                snapshot_load_us: None,
                restored_from_snapshot: None,
                ..
            }
        ));
    }

    #[test]
    fn resolve_canonical_guest_shims_matches_prebuilt_and_local_closure() {
        let base_plan = FirecrackerVmPlan {
            vm_id: "fc-shim-test".into(),
            vcpu_count: 1,
            mem_size_mib: 128,
            work_tmpfs_mib: 32,
            environment_id: "env".into(),
            closure_store_paths: Vec::new(),
            env_erofs_path: Some("/tmp/env.erofs".into()),
            env_erofs_sha256: Some("a".repeat(64)),
            sh_path: None,
            busybox_path: Some("/nix/store/bb/bin/busybox".into()),
            env_path: None,
            ssl_cert_file: Some("/nix/store/ca/etc/ssl/certs/ca-bundle.crt".into()),
            path_prepend: Vec::new(),
            guest_init_path: "/tmp/init".into(),
            toolhost_path: None,
            harness_path: None,
            env_cache_dir: "/tmp/cache".into(),
            work_dir: "/tmp/work".into(),
            out_dir: None,
            work_max_bytes: 1024,
            work_max_entries: 64,
            state_root: "/tmp/state".into(),
            cgroup_parent: None,
            boot_args: "console=ttyS0".into(),
            egress_allow: Vec::new(),
            build_cache_socket: None,
            measured_basis: sample_basis(),
            snapshot: None,
            mode: VmStageMode::Shell {
                argv: vec!["/bin/sh".into()],
                env: Vec::new(),
                cwd: "/work".into(),
            },
        };

        // Prebuilt EROFS mode: missing sh_path & env_path default to busybox_path.
        let prebuilt = resolve_canonical_guest_shims(&base_plan);
        assert_eq!(
            prebuilt,
            ResolvedGuestShims {
                sh_path: Some("/nix/store/bb/bin/busybox".into()),
                busybox_path: Some("/nix/store/bb/bin/busybox".into()),
                env_path: Some("/nix/store/bb/bin/busybox".into()),
                ssl_cert_file: Some("/nix/store/ca/etc/ssl/certs/ca-bundle.crt".into()),
            }
        );

        // Local closure mode: discovers shims from closure paths when all plan shims are None.
        let mut harness_plan = base_plan.clone();
        harness_plan.harness_path = Some("/tmp/kata-harness".into());
        harness_plan.build_cache_socket = Some("/tmp/build-cache.sock".into());
        let harness_json = serde_json::to_string(&harness_plan).expect("serialize harness plan");
        assert!(harness_json.contains("\"harness_path\":\"/tmp/kata-harness\""));
        assert!(harness_json.contains("\"build_cache_socket\":\"/tmp/build-cache.sock\""));
        let harness_back: FirecrackerVmPlan =
            serde_json::from_str(&harness_json).expect("deserialize harness plan");
        assert_eq!(
            harness_back.harness_path.as_deref(),
            Some("/tmp/kata-harness")
        );
        assert_eq!(
            harness_back.build_cache_socket.as_deref(),
            Some("/tmp/build-cache.sock")
        );

        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let tmp =
            std::env::temp_dir().join(format!("kata-fc-shims-test-{}-{uniq}", std::process::id()));
        let closure_bb = tmp.join("bb");
        let closure_ca = tmp.join("ca");
        std::fs::create_dir_all(closure_bb.join("bin")).unwrap();
        std::fs::create_dir_all(closure_ca.join("etc/ssl/certs")).unwrap();
        std::fs::write(closure_bb.join("bin/busybox"), b"bb").unwrap();
        std::fs::write(closure_ca.join("etc/ssl/certs/ca-bundle.crt"), b"ca").unwrap();

        let mut local_plan = base_plan;
        local_plan.env_erofs_path = None;
        local_plan.env_erofs_sha256 = None;
        local_plan.busybox_path = None;
        local_plan.ssl_cert_file = None;
        local_plan.closure_store_paths = vec![
            closure_bb.to_string_lossy().into_owned(),
            closure_ca.to_string_lossy().into_owned(),
        ];

        let local = resolve_canonical_guest_shims(&local_plan);
        let bb_str = format!("{}/bin/busybox", closure_bb.display());
        let ca_str = format!("{}/etc/ssl/certs/ca-bundle.crt", closure_ca.display());
        assert_eq!(
            local,
            ResolvedGuestShims {
                sh_path: Some(bb_str.clone()),
                busybox_path: Some(bb_str.clone()),
                env_path: Some(bb_str),
                ssl_cert_file: Some(ca_str),
            }
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
