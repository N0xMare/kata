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
pub const FIRECRACKER_PROTOCOL_VERSION: u16 = 1;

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
    /// Declared immutable `/nix/store/...` closure paths to include in the EROFS image.
    pub closure_store_paths: Vec<String>,
    /// PATH prefix entries inside the guest (e.g., `/nix/store/.../bin`).
    pub path_prepend: Vec<String>,
    /// Absolute path to the static musl `kata-vm-init` binary on the host.
    pub guest_init_path: String,
    /// Optional absolute path to the static musl `kata-toolhost` binary on the host.
    pub toolhost_path: Option<String>,
    /// Host directory caching deterministic `<environment_id>.erofs` rootfs images.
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
    /// Measured basis verified by the provider before launching Firecracker.
    pub measured_basis: FirecrackerMeasuredBasis,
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
    /// Configure guest `/work` tmpfs size and optional L7 egress loopback proxy port.
    Configure {
        work_tmpfs_mib: u32,
        egress_enabled: bool,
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
    /// Guest PID 1 booted, mounted `/proc`/`/sys`/`/dev`, ready for `Configure`.
    Ready { kernel_release: String },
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
}
