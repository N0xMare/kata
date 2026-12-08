//! Firecracker microVM host certification, executor-term derivation, and
//! out-of-process provider supervision (ADR 0006).
//!
//! Key invariants enforced here:
//! - **Probes `/dev/kvm` ONLY (never `/dev/vhost-vsock`)**: Firecracker
//!   emulates `virtio-vsock` entirely in userspace over a host `AF_UNIX`
//!   socket (`uds_path`) and never opens `/dev/vhost-vsock`.
//! - **Fail-closed artifact verification**: every pinned Nix store path in
//!   [`FirecrackerPin`] (`firecracker`, `mkfs.erofs`, `vmlinux`) plus the
//!   static musl `kata-vm-init` guest PID 1 binary is SHA-256 verified before
//!   constructing [`FirecrackerMeasuredBasis`].
//! - **Executor-term isolation**: [`firecracker_executor_term`] folds every
//!   field of [`FirecrackerMeasuredBasis`] plus `tool_host` and `agent_harness`,
//!   so a Firecracker microVM attempt can never alias a `youki` OCI cache key
//!   nor alias two different kernels, guest inits, or boot-arg sets.

#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};

use kata_firecracker_protocol::{
    FIRECRACKER_PROTOCOL_VERSION, FirecrackerMeasuredBasis, FirecrackerVmPlan, PinnedArtifact,
    VmCaptureSpec, VmProviderFrame, VmSupervisorFrame, admit_firecracker_hello, read_frame,
    write_frame,
};
use kata_toolhost_protocol::{TOOLHOST_PROTOCOL_VERSION, TOOLHOST_SOURCE_DIGEST};
use kata_types::config::FirecrackerJailerConfig;
use kata_types::error::{KataError, KataResult};
use kata_types::execution_platform::ExecutorTerm;
use kata_types::firecracker_pin::FirecrackerPin;
use sha2::{Digest as _, Sha256};

/// Linux misc char device major/minor for `/dev/kvm` (`10:232`).
const KVM_CHAR_MAJOR: u64 = 10;
const KVM_CHAR_MINOR: u64 = 232;
/// Standard Linux KVM API version (`KVM_API_VERSION = 12`).
const KVM_API_VERSION: u32 = 12;

/// Certify that this host can run pinned Firecracker microVMs (ADR 0006 §2).
///
/// Checks:
/// 1. `/dev/kvm` exists, is character device `10:232`, and opens read+write by
///    the current unprivileged UID (never probes `/dev/vhost-vsock`).
/// 2. Pinned `firecracker`, `mkfs.erofs`, and `vmlinux` exist on disk and match
///    the exact SHA-256 digests embedded in `config/firecracker-pin.toml`.
/// 3. `guest_init_path` (`kata-vm-init`) is readable and hashed into
///    `guest_init_sha256`.
/// 4. Canonical `boot_args` from `config/firecracker-pin.toml` is hashed into
///    `boot_args_sha256`.
pub fn certify_firecracker(
    guest_init_path: &Path,
    cpu_template: Option<&str>,
) -> KataResult<FirecrackerMeasuredBasis> {
    probe_kvm_device(Path::new("/dev/kvm"))?;
    let pin = FirecrackerPin::embedded_result()?;
    certify_firecracker_with_pin(pin, guest_init_path, cpu_template)
}

/// Pure artifact-verification half of [`certify_firecracker`] against an
/// explicit [`FirecrackerPin`].
pub fn certify_firecracker_with_pin(
    pin: FirecrackerPin,
    guest_init_path: &Path,
    cpu_template: Option<&str>,
) -> KataResult<FirecrackerMeasuredBasis> {
    let fc_path = Path::new(pin.firecracker().store_path());
    verify_pinned_file("firecracker", fc_path, pin.firecracker().sha256())?;

    let erofs_path = Path::new(pin.mkfs_erofs().store_path());
    verify_pinned_file("mkfs_erofs", erofs_path, pin.mkfs_erofs().sha256())?;

    let kernel_path = Path::new(pin.kernel().store_path());
    verify_pinned_file("kernel", kernel_path, pin.kernel().sha256())?;

    let guest_init_sha256 = sha256_file(guest_init_path).map_err(|e| {
        KataError::Validation(format!(
            "firecracker_guest_init_unreadable: `{}`: {e}",
            guest_init_path.display()
        ))
    })?;
    let boot_args_sha256 = sha256_bytes(pin.kernel().boot_args().as_bytes());

    Ok(FirecrackerMeasuredBasis {
        firecracker: PinnedArtifact {
            store_path: pin.firecracker().store_path().to_owned(),
            sha256: pin.firecracker().sha256().to_owned(),
        },
        mkfs_erofs: PinnedArtifact {
            store_path: pin.mkfs_erofs().store_path().to_owned(),
            sha256: pin.mkfs_erofs().sha256().to_owned(),
        },
        kernel: PinnedArtifact {
            store_path: pin.kernel().store_path().to_owned(),
            sha256: pin.kernel().sha256().to_owned(),
        },
        guest_init_sha256,
        boot_args_sha256,
        cpu_template: cpu_template.map(str::to_owned),
        kvm_api_version: KVM_API_VERSION,
    })
}

/// Probe `/dev/kvm` strictly without opening `/dev/vhost-vsock` and without
/// requiring `unsafe` code: verifies it is char device `(10, 232)` and opens
/// `O_RDWR` under the current UID/groups.
pub fn probe_kvm_device(kvm_path: &Path) -> KataResult<()> {
    let meta = std::fs::metadata(kvm_path).map_err(|e| {
        KataError::Validation(format!(
            "firecracker_kvm_unavailable: cannot stat `{}`: {e}",
            kvm_path.display()
        ))
    })?;
    if !meta.file_type().is_char_device() {
        return Err(KataError::Validation(format!(
            "firecracker_kvm_unavailable: `{}` is not a character device",
            kvm_path.display()
        )));
    }
    let rdev = meta.rdev();
    let major = (rdev >> 8) & 0xfff;
    let minor = (rdev & 0xff) | ((rdev >> 12) & 0xfff00);
    if major != KVM_CHAR_MAJOR || minor != KVM_CHAR_MINOR {
        return Err(KataError::Validation(format!(
            "firecracker_kvm_unavailable: `{}` has device ({major},{minor}), expected ({KVM_CHAR_MAJOR},{KVM_CHAR_MINOR})",
            kvm_path.display()
        )));
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(kvm_path)
        .map_err(|e| {
            KataError::Validation(format!(
                "firecracker_kvm_unavailable: cannot open `{}` read/write (ensure user is in `kvm` group): {e}",
                kvm_path.display()
            ))
        })?;
    Ok(())
}

/// Derive the Firecracker microVM [`ExecutorTerm`] folding every field of
/// [`FirecrackerMeasuredBasis`] plus `tool_host` and `agent_harness`
/// (ADR 0006 §2).
///
/// Provably distinct from [`crate::executor_term::node_executor_term`] (rootless
/// OCI `youki`) so microVM and OCI capsule reuse keys never alias.
pub fn firecracker_executor_term(basis: &FirecrackerMeasuredBasis) -> KataResult<ExecutorTerm> {
    let basis_json = serde_json::to_vec(basis).map_err(|e| {
        KataError::Validation(format!(
            "cannot serialize FirecrackerMeasuredBasis for executor term: {e}"
        ))
    })?;
    let tool_host = format!("kata-toolhost/{TOOLHOST_PROTOCOL_VERSION}/{TOOLHOST_SOURCE_DIGEST}");
    let harness = kata_agent_nanocode::harness_identity()
        .and_then(|id| serde_json::to_string(&id).map_err(|e| e.to_string()))
        .map_err(|e| {
            KataError::Validation(format!(
                "firecracker executor term cannot fold embedded harness: {e}"
            ))
        })?;

    ExecutorTerm::derive(&[
        ("isolation_class", b"microvm"),
        ("firecracker_measured_basis", &basis_json),
        ("tool_host", tool_host.as_bytes()),
        ("agent_harness", harness.as_bytes()),
    ])
}

/// Result returned by a single [`FirecrackerProviderHandle::run_stage`] invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirecrackerStageOutcome {
    pub vmm_pid: u32,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub capture_exceeded: bool,
    pub work_files_synced: u64,
    pub work_bytes_synced: u64,
    /// Provider-measured Firecracker launch/restore latency in microseconds
    /// until guest PID 1 reported `Configured`.
    pub vmm_ready_us: Option<u64>,
    /// Pure Firecracker `PUT /snapshot/load` + resume RPC latency in
    /// microseconds (present on warm snapshot restores).
    pub snapshot_load_us: Option<u64>,
    /// Whether this stage restored from a warm snapshot.
    pub restored_from_snapshot: bool,
}

/// Active handle to a spawned `kata-provider-firecracker` child whose
/// `VmProviderHello` has already been verified against host measurement.
pub struct FirecrackerProviderHandle {
    child: Child,
    /// The provider's stdin, detached from `child` and SHARED with the
    /// [`FirecrackerLeaseWriter`]s this handle hands out, so a `LeaseUntil`
    /// renewal lands while a blocking `wait_completed` owns the handle. `None`
    /// once closed — the provider reads that EOF as its cancel.
    stdin: Arc<Mutex<Option<ChildStdin>>>,
    basis: FirecrackerMeasuredBasis,
}

/// Writes `VmSupervisorFrame::LeaseUntil` renewals to one provider's stdin
/// (ADR 0003 §4), independently of the handle that owns the provider.
#[derive(Clone, Debug)]
pub struct FirecrackerLeaseWriter {
    stdin: Arc<Mutex<Option<ChildStdin>>>,
}

impl FirecrackerLeaseWriter {
    /// Write and flush one `LeaseUntil` frame. BLOCKING: call it from the blocking
    /// pool.
    ///
    /// # Errors
    ///
    /// The provider's stdin is already closed, or the write failed.
    pub fn send_lease_until(&self, lease_until_boottime_ns: u64) -> KataResult<()> {
        let mut guard = self.stdin.lock().map_err(|_| {
            KataError::Internal("firecracker provider stdin lock poisoned".to_owned())
        })?;
        let stdin = guard.as_mut().ok_or_else(|| {
            KataError::Protocol(
                "firecracker provider stdin is already closed; cannot send LeaseUntil".to_owned(),
            )
        })?;
        write_frame(
            stdin,
            &VmSupervisorFrame::LeaseUntil {
                lease_until_boottime_ns,
            },
        )
        .map_err(|e| KataError::Internal(format!("send LeaseUntil to firecracker provider: {e}")))
    }
}

impl FirecrackerProviderHandle {
    /// Spawn `kata-provider-firecracker --measured-basis <json>`, read its
    /// opening `Hello`, and enforce strict byte-equal certificate admission.
    pub fn spawn(provider_bin: &Path, basis: FirecrackerMeasuredBasis) -> KataResult<Self> {
        Self::spawn_with_jailer(provider_bin, basis, None)
    }

    /// Spawn `kata-provider-firecracker --measured-basis <json>` with an
    /// optional [`FirecrackerJailerConfig`] (`--jailer-config <json>`, `--mode system`),
    /// validating jailer config & host privileges fail-closed before launching.
    pub fn spawn_with_jailer(
        provider_bin: &Path,
        basis: FirecrackerMeasuredBasis,
        jailer: Option<&FirecrackerJailerConfig>,
    ) -> KataResult<Self> {
        let mut cmd = Command::new(provider_bin);
        let basis_json = serde_json::to_string(&basis)
            .map_err(|e| KataError::Internal(format!("serialize FirecrackerMeasuredBasis: {e}")))?;
        cmd.args(["--measured-basis", &basis_json]);
        if let Some(jcfg) = jailer {
            jcfg.validate()?;
            jcfg.validate_current_process_privileges()?;
            let jailer_json = serde_json::to_string(jcfg).map_err(|e| {
                KataError::Internal(format!("serialize FirecrackerJailerConfig: {e}"))
            })?;
            cmd.args(["--jailer-config", &jailer_json]);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| {
                KataError::Internal(format!(
                    "spawn kata-provider-firecracker `{}`: {e}",
                    provider_bin.display()
                ))
            })?;

        let stdout = child
            .stdout
            .as_mut()
            .ok_or_else(|| KataError::Internal("provider stdout unavailable".to_owned()))?;
        let opening: VmProviderFrame = read_frame(stdout).map_err(|e| {
            let _ = child.kill();
            let _ = child.wait();
            KataError::Validation(format!("firecracker provider failed opening Hello: {e}"))
        })?;

        match opening {
            VmProviderFrame::Hello(hello) => {
                admit_firecracker_hello(&hello, "firecracker", &basis).map_err(|refusal| {
                    let _ = child.kill();
                    let _ = child.wait();
                    KataError::Validation(format!(
                        "firecracker provider certificate refused: {refusal}"
                    ))
                })?;
            }
            other => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(KataError::Validation(format!(
                    "firecracker provider sent {other:?} before Hello"
                )));
            }
        }

        let stdin = child.stdin.take();
        Ok(Self {
            child,
            stdin: Arc::new(Mutex::new(stdin)),
            basis,
        })
    }

    /// Provider child PID (useful for abrupt `SIGKILL` double-fault proofs).
    #[must_use]
    pub fn provider_pid(&self) -> u32 {
        self.child.id()
    }

    /// A writer for this provider's `LeaseUntil` renewals.
    #[must_use]
    pub fn lease_writer(&self) -> FirecrackerLeaseWriter {
        FirecrackerLeaseWriter {
            stdin: Arc::clone(&self.stdin),
        }
    }

    /// Close the provider's stdin — its EOF, which it reads as cancel.
    fn close_stdin(&self) {
        if let Ok(mut guard) = self.stdin.lock() {
            drop(guard.take());
        }
    }

    /// Send `Assign` and wait until `Accepted { vmm_pid }` arrives, returning
    /// the real Firecracker VMM PID.
    pub fn assign_and_wait_accepted(
        &mut self,
        assignment_id: &str,
        plan: FirecrackerVmPlan,
        capture: VmCaptureSpec,
        lease_until_boottime_ns: Option<u64>,
    ) -> KataResult<u32> {
        if plan.measured_basis != self.basis {
            return Err(KataError::Validation(
                "FirecrackerVmPlan measured_basis disagrees with certified provider".to_owned(),
            ));
        }
        {
            let mut guard = self.stdin.lock().map_err(|_| {
                KataError::Internal("firecracker provider stdin lock poisoned".to_owned())
            })?;
            let stdin = guard
                .as_mut()
                .ok_or_else(|| KataError::Internal("provider stdin unavailable".to_owned()))?;
            write_frame(
                stdin,
                &VmSupervisorFrame::Assign {
                    protocol_version: FIRECRACKER_PROTOCOL_VERSION,
                    assignment_id: assignment_id.to_owned(),
                    plan,
                    capture,
                    lease_until_boottime_ns,
                },
            )
            .map_err(|e| {
                KataError::Internal(format!("send Assign to firecracker provider: {e}"))
            })?;
        }

        let stdout = self
            .child
            .stdout
            .as_mut()
            .ok_or_else(|| KataError::Internal("provider stdout unavailable".to_owned()))?;
        match read_frame::<_, VmProviderFrame>(stdout).map_err(|e| {
            KataError::Internal(format!("read Accepted from firecracker provider: {e}"))
        })? {
            VmProviderFrame::Accepted {
                assignment_id: got_id,
                vmm_pid,
            } if got_id == assignment_id => Ok(vmm_pid),
            VmProviderFrame::Refused { code, reason, .. } => Err(KataError::Validation(format!(
                "firecracker provider refused assignment ({code}): {reason}"
            ))),
            other => Err(KataError::Internal(format!(
                "unexpected frame awaiting Accepted: {other:?}"
            ))),
        }
    }

    /// Wait for the terminal `Completed` or `Refused` frame after
    /// [`Self::assign_and_wait_accepted`].
    pub fn wait_completed(
        mut self,
        assignment_id: &str,
        vmm_pid: u32,
    ) -> KataResult<FirecrackerStageOutcome> {
        let stdout = self
            .child
            .stdout
            .as_mut()
            .ok_or_else(|| KataError::Internal("provider stdout unavailable".to_owned()))?;
        let frame: VmProviderFrame = read_frame(stdout).map_err(|e| {
            KataError::Internal(format!("read Completed from firecracker provider: {e}"))
        })?;
        self.close_stdin();
        let _ = self.child.wait();

        match frame {
            VmProviderFrame::Completed {
                assignment_id: got_id,
                exit_code,
                signal,
                stdout_bytes,
                stderr_bytes,
                capture_exceeded,
                work_files_synced,
                work_bytes_synced,
                vmm_ready_us,
                snapshot_load_us,
                restored_from_snapshot,
            } if got_id == assignment_id => Ok(FirecrackerStageOutcome {
                vmm_pid,
                exit_code,
                signal,
                stdout_bytes,
                stderr_bytes,
                capture_exceeded,
                work_files_synced,
                work_bytes_synced,
                vmm_ready_us,
                snapshot_load_us,
                restored_from_snapshot: restored_from_snapshot.unwrap_or(false),
            }),
            VmProviderFrame::Refused { code, reason, .. } => Err(KataError::Validation(format!(
                "firecracker provider refused stage ({code}): {reason}"
            ))),
            other => Err(KataError::Internal(format!(
                "unexpected terminal frame from firecracker provider: {other:?}"
            ))),
        }
    }

    /// Immediately SIGKILL the provider child (used by abrupt double-fault proofs).
    pub fn kill_provider_now(&mut self) {
        self.close_stdin();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for FirecrackerProviderHandle {
    fn drop(&mut self) {
        self.close_stdin();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn verify_pinned_file(label: &str, path: &Path, expected_sha256: &str) -> KataResult<()> {
    let actual = sha256_file(path).map_err(|e| {
        KataError::Validation(format!(
            "firecracker_pin_absent: `{label}` at `{}` is unreadable: {e}",
            path.display()
        ))
    })?;
    if actual != expected_sha256 {
        return Err(KataError::Validation(format!(
            "firecracker_pin_mismatch: `{label}` at `{}` has sha256 `{actual}`, expected `{expected_sha256}`",
            path.display()
        )));
    }
    Ok(())
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_basis() -> FirecrackerMeasuredBasis {
        FirecrackerMeasuredBasis {
            firecracker: PinnedArtifact {
                store_path: "/nix/store/aaa-firecracker/bin/firecracker".into(),
                sha256: "1".repeat(64),
            },
            mkfs_erofs: PinnedArtifact {
                store_path: "/nix/store/bbb-erofs/bin/mkfs.erofs".into(),
                sha256: "2".repeat(64),
            },
            kernel: PinnedArtifact {
                store_path: "/nix/store/ccc-vmlinux/vmlinux".into(),
                sha256: "3".repeat(64),
            },
            guest_init_sha256: "4".repeat(64),
            boot_args_sha256: "5".repeat(64),
            cpu_template: None,
            kvm_api_version: 12,
        }
    }

    #[test]
    fn firecracker_executor_term_is_distinct_from_oci_and_moves_on_every_basis_field() {
        let oci_term = crate::executor_term::node_executor_term().unwrap();
        let base = sample_basis();
        let fc_term = firecracker_executor_term(&base).unwrap();
        assert_ne!(
            oci_term, fc_term,
            "microVM executor term must never alias OCI executor term"
        );

        let mut moved_fc = base.clone();
        moved_fc.firecracker.sha256 = "a".repeat(64);
        assert_ne!(fc_term, firecracker_executor_term(&moved_fc).unwrap());

        let mut moved_kernel = base.clone();
        moved_kernel.kernel.sha256 = "b".repeat(64);
        assert_ne!(fc_term, firecracker_executor_term(&moved_kernel).unwrap());

        let mut moved_init = base.clone();
        moved_init.guest_init_sha256 = "c".repeat(64);
        assert_ne!(fc_term, firecracker_executor_term(&moved_init).unwrap());

        let mut moved_args = base.clone();
        moved_args.boot_args_sha256 = "d".repeat(64);
        assert_ne!(fc_term, firecracker_executor_term(&moved_args).unwrap());

        let mut moved_cpu = base;
        moved_cpu.cpu_template = Some("T2".into());
        assert_ne!(fc_term, firecracker_executor_term(&moved_cpu).unwrap());
    }

    #[test]
    fn probe_kvm_device_refuses_non_char_device_path() {
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("fake-kvm");
        std::fs::write(&fake, b"not-a-char-device").unwrap();
        let err = probe_kvm_device(&fake).unwrap_err().to_string();
        assert!(err.contains("firecracker_kvm_unavailable"), "{err}");
    }

    #[test]
    fn firecracker_lease_writer_encodes_lease_until_frame_and_fails_after_close() {
        use std::process::{Command, Stdio};

        let dir = tempfile::tempdir().unwrap();
        let rec = dir.path().join("fc-stdin.rec");
        let mut child = Command::new("sh")
            .args(["-c", &format!("cat > \"{}\"", rec.display())])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn cat recorder");
        let stdin = Arc::new(Mutex::new(child.stdin.take()));
        let writer = FirecrackerLeaseWriter {
            stdin: Arc::clone(&stdin),
        };
        writer
            .send_lease_until(12_345_678_900)
            .expect("send LeaseUntil");
        drop(stdin.lock().unwrap().take());
        let status = child.wait().expect("wait recorder");
        assert!(status.success(), "{status}");

        let bytes = std::fs::read(&rec).expect("read recorded stdin");
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let frame: VmSupervisorFrame = read_frame(&mut cursor).expect("decode VmSupervisorFrame");
        assert!(matches!(
            frame,
            VmSupervisorFrame::LeaseUntil {
                lease_until_boottime_ns: 12_345_678_900
            }
        ));
        assert!(
            writer.send_lease_until(99_999).is_err(),
            "writing after stdin close must error"
        );
    }

    #[test]
    fn spawn_with_jailer_refuses_invalid_config_before_spawning_provider() {
        let mut bad_cfg = FirecrackerJailerConfig {
            jailer_bin: std::path::PathBuf::from("/usr/bin/jailer"),
            uid: 0,
            gid: 10001,
            chroot_base_dir: std::path::PathBuf::from("/srv/jailer"),
            netns: None,
            new_pid_ns: true,
            cgroup_version: Some("2".to_owned()),
        };
        let err = FirecrackerProviderHandle::spawn_with_jailer(
            Path::new("/nonexistent/kata-provider-firecracker"),
            sample_basis(),
            Some(&bad_cfg),
        )
        .err()
        .expect("uid=0 must be refused before spawn")
        .to_string();
        assert!(err.contains("jailer_uid_root_refused"), "{err}");

        bad_cfg.uid = 10001;
        // On unprivileged test host (euid != 0 and no CAP_SYS_ADMIN), must refuse with --mode system diagnostic.
        if let Ok(status) = std::fs::read_to_string("/proc/self/status")
            && !status.contains("Uid:\t0\t")
        {
            let err = FirecrackerProviderHandle::spawn_with_jailer(
                Path::new("/nonexistent/kata-provider-firecracker"),
                sample_basis(),
                Some(&bad_cfg),
            )
            .err()
            .expect("unprivileged user mode must refuse jailer")
            .to_string();
            assert!(
                err.contains("firecracker_jailer_requires_system_mode")
                    && err.contains("--mode system"),
                "{err}"
            );
        }
    }
}
