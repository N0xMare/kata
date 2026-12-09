//! `kata-provider-firecracker` — out-of-process, hardware-isolated Firecracker
//! microVM execution provider (ADR 0006).
//!
//! Speaks `kata-firecracker-protocol` over stdin/stdout, launches the Nix-pinned
//! `firecracker` VMM in single-shot `--no-api --config-file <vm.json>` mode
//! (built-in seccomp v2 enabled, zero `virtio-net` NIC), caches read-only EROFS
//! Nix closure rootfs images per `environment_id`, streams `/work` input and
//! post-run `/work` deltas over Firecracker's userspace `AF_UNIX` vsock mux
//! (zero host-side ext4 mount or `e2fsprogs` parser), bridges `kata-toolhost`
//! FIFOs on `AgentToolhost` stages, and enforces cooperative L7 `egress_allow`
//! rules over vsock port `5002`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{
    FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _, symlink,
};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use kata_firecracker_protocol::{
    FIRECRACKER_CERTIFICATE_VERSION, FIRECRACKER_GUEST_CID, FIRECRACKER_PROTOCOL_VERSION,
    FirecrackerMeasuredBasis, FirecrackerVmPlan, GuestVsockFrame, HostVsockFrame,
    MAX_WORK_CHUNK_BYTES, ResolvedGuestShims, VSOCK_PORT_BUILD_CACHE, VSOCK_PORT_CONTROL,
    VSOCK_PORT_EGRESS, VSOCK_PORT_TOOLHOST, VmCaptureSpec, VmProviderCertificate, VmProviderFrame,
    VmProviderHello, VmSnapshotPlan, VmStageMode, VmSupervisorFrame, read_frame,
    resolve_canonical_guest_shims, write_frame,
};
use sha2::{Digest as _, Sha256};

mod jailer;
mod snapshot;

const PROVIDER_NAME: &str = "firecracker";
const O_NOFOLLOW: i32 = 0x20000;

fn main() -> ExitCode {
    let (basis, jailer_cfg) = match parse_provider_argv() {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("kata-provider-firecracker: {msg}");
            return ExitCode::from(2);
        }
    };

    let mut stdout = io::stdout().lock();
    let hello = VmProviderFrame::Hello(VmProviderHello {
        protocol_version: FIRECRACKER_PROTOCOL_VERSION,
        certificate_version: FIRECRACKER_CERTIFICATE_VERSION,
        certificate: VmProviderCertificate {
            provider: PROVIDER_NAME.to_owned(),
            measured_basis: basis.clone(),
        },
    });
    if let Err(err) = write_frame(&mut stdout, &hello) {
        eprintln!("kata-provider-firecracker: write Hello failed: {err}");
        return ExitCode::from(1);
    }
    drop(stdout);

    let mut stdin = io::stdin().lock();
    let assign_frame = match read_frame::<_, VmSupervisorFrame>(&mut stdin) {
        Ok(frame) => frame,
        Err(err) => {
            eprintln!("kata-provider-firecracker: read Assign failed: {err}");
            return ExitCode::from(1);
        }
    };
    drop(stdin);

    let VmSupervisorFrame::Assign {
        protocol_version,
        assignment_id,
        plan,
        capture,
        lease_until_boottime_ns,
    } = assign_frame
    else {
        eprintln!("kata-provider-firecracker: first supervisor frame must be Assign");
        return ExitCode::from(1);
    };

    if protocol_version != FIRECRACKER_PROTOCOL_VERSION {
        let _ = send_provider_frame(&VmProviderFrame::Refused {
            assignment_id,
            code: "protocol_version_mismatch".to_owned(),
            reason: format!(
                "expected protocol {FIRECRACKER_PROTOCOL_VERSION}, got {protocol_version}"
            ),
        });
        return ExitCode::SUCCESS;
    }

    match execute_assignment(
        &assignment_id,
        &basis,
        jailer_cfg.as_ref(),
        &plan,
        &capture,
        lease_until_boottime_ns,
    ) {
        Ok(completed) => {
            let _ = send_provider_frame(&completed);
            ExitCode::SUCCESS
        }
        Err(Refusal { code, reason }) => {
            let _ = send_provider_frame(&VmProviderFrame::Refused {
                assignment_id,
                code,
                reason,
            });
            ExitCode::SUCCESS
        }
    }
}

struct Refusal {
    code: String,
    reason: String,
}

impl Refusal {
    fn new(code: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            reason: reason.into(),
        }
    }
}

fn send_provider_frame(frame: &VmProviderFrame) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    write_frame(&mut stdout, frame).map_err(|e| format!("write provider frame: {e}"))
}

fn parse_provider_argv() -> Result<(FirecrackerMeasuredBasis, Option<jailer::JailerConfig>), String>
{
    let mut args = std::env::args().skip(1);
    let mut basis: Option<FirecrackerMeasuredBasis> = None;
    let mut jailer_cfg: Option<jailer::JailerConfig> = None;
    while let Some(arg) = args.next() {
        if arg == "--measured-basis" {
            let json = args
                .next()
                .ok_or_else(|| "--measured-basis requires a JSON argument".to_owned())?;
            basis = Some(
                serde_json::from_str::<FirecrackerMeasuredBasis>(&json)
                    .map_err(|e| format!("parse --measured-basis JSON: {e}"))?,
            );
        } else if arg == "--jailer-config" {
            let json = args
                .next()
                .ok_or_else(|| "--jailer-config requires a JSON argument".to_owned())?;
            let parsed = serde_json::from_str::<jailer::JailerConfig>(&json)
                .map_err(|e| format!("parse --jailer-config JSON: {e}"))?;
            jailer::validate_jailer_config(&parsed)
                .map_err(|(code, reason)| format!("{code}: {reason}"))?;
            jailer_cfg = Some(parsed);
        }
    }
    let basis =
        basis.ok_or_else(|| "missing required `--measured-basis <json>` argument".to_owned())?;
    Ok((basis, jailer_cfg))
}

fn validate_abs_clean(label: &str, raw: &str) -> Result<PathBuf, Refusal> {
    let p = Path::new(raw);
    if !p.is_absolute() {
        return Err(Refusal::new(
            "plan_refused",
            format!("{label} must be an absolute path: `{raw}`"),
        ));
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(Refusal::new(
                "plan_refused",
                format!("{label} must not contain `..`: `{raw}`"),
            ));
        }
    }
    Ok(p.to_path_buf())
}

fn sha256_file(path: &Path) -> Result<String, Refusal> {
    let mut f = File::open(path).map_err(|e| {
        Refusal::new(
            "artifact_unreadable",
            format!("open `{}` for sha256: {e}", path.display()),
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| {
            Refusal::new(
                "artifact_unreadable",
                format!("read `{}` for sha256: {e}", path.display()),
            )
        })?;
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

fn current_boottime_ns() -> u64 {
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}

fn current_host_realtime_unix_ns() -> Result<u64, String> {
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("host CLOCK_REALTIME precedes UNIX_EPOCH: {e}"))?;
    u64::try_from(dur.as_nanos())
        .map_err(|_| "host CLOCK_REALTIME nanoseconds overflow u64".to_owned())
}

fn execute_assignment(
    assignment_id: &str,
    basis: &FirecrackerMeasuredBasis,
    jailer_cfg: Option<&jailer::JailerConfig>,
    plan: &FirecrackerVmPlan,
    capture: &VmCaptureSpec,
    initial_lease_ns: Option<u64>,
) -> Result<VmProviderFrame, Refusal> {
    if &plan.measured_basis != basis {
        return Err(Refusal::new(
            "measured_basis_mismatch",
            "plan measured_basis disagrees with provider certificate basis",
        ));
    }
    if plan.vcpu_count == 0 || plan.mem_size_mib < 64 {
        return Err(Refusal::new(
            "plan_refused",
            format!(
                "invalid VM dimensions vcpu_count={} mem_size_mib={}",
                plan.vcpu_count, plan.mem_size_mib
            ),
        ));
    }

    // Check lease before spawning anything.
    if let Some(deadline) = initial_lease_ns
        && current_boottime_ns() >= deadline
    {
        return Err(Refusal::new(
            "lease_expired",
            "CLOCK_BOOTTIME already past assignment lease deadline before VM start",
        ));
    }

    let state_root = validate_abs_clean("state_root", &plan.state_root)?;
    let work_dir = validate_abs_clean("work_dir", &plan.work_dir)?;
    let env_cache_dir = validate_abs_clean("env_cache_dir", &plan.env_cache_dir)?;
    let spool_dir = validate_abs_clean("spool_dir", &capture.spool_dir)?;
    let guest_init_path = validate_abs_clean("guest_init_path", &plan.guest_init_path)?;
    let build_cache_socket = plan
        .build_cache_socket
        .as_deref()
        .map(|raw| validate_abs_clean("build_cache_socket", raw))
        .transpose()?;
    if build_cache_socket.is_some() && !plan.egress_allow.is_empty() {
        return Err(Refusal::new(
            "build_cache_egress_unsupported",
            "build_cache_socket cannot be combined with egress_allow",
        ));
    }
    if build_cache_socket.is_some() && matches!(plan.mode, VmStageMode::AgentToolhost { .. }) {
        return Err(Refusal::new(
            "build_cache_requires_shell",
            "build_cache_socket is only supported on shell stages",
        ));
    }

    // Re-verify pinned binary & kernel digests right before launch (fail closed).
    verify_artifact_digest(
        "firecracker",
        Path::new(&basis.firecracker.store_path),
        &basis.firecracker.sha256,
    )?;
    verify_artifact_digest(
        "mkfs_erofs",
        Path::new(&basis.mkfs_erofs.store_path),
        &basis.mkfs_erofs.sha256,
    )?;
    verify_artifact_digest(
        "kernel",
        Path::new(&basis.kernel.store_path),
        &basis.kernel.sha256,
    )?;
    verify_artifact_digest("guest_init", &guest_init_path, &basis.guest_init_sha256)?;
    let got_boot_sha = sha256_bytes(plan.boot_args.as_bytes());
    if got_boot_sha != basis.boot_args_sha256 {
        return Err(Refusal::new(
            "boot_args_mismatch",
            format!(
                "plan boot_args sha256 `{got_boot_sha}` != measured `{}`",
                basis.boot_args_sha256
            ),
        ));
    }

    if let Some(ref cg_parent) = plan.cgroup_parent {
        let cg_path = validate_abs_clean("cgroup_parent", cg_parent)?;
        if !cg_path.is_dir() {
            return Err(Refusal::new(
                "cgroup_parent_missing",
                format!("cgroup_parent `{}` does not exist", cg_path.display()),
            ));
        }
    }

    fs::create_dir_all(&state_root)
        .map_err(|e| Refusal::new("state_root_io", format!("create state_root: {e}")))?;
    fs::create_dir_all(&env_cache_dir)
        .map_err(|e| Refusal::new("env_cache_io", format!("create env_cache_dir: {e}")))?;

    // Dispatch warm snapshot Capture or Restore paths (ADR 0006 §7).
    if let Some(ref snap_plan) = plan.snapshot {
        if jailer_cfg.is_some() {
            return Err(Refusal::new(
                "snapshot_jailer_unsupported",
                "warm snapshots are currently supported in direct unprivileged Firecracker mode \
                 only; omit --firecracker-jailer-* or disable warm snapshots",
            ));
        }
        return match snap_plan {
            VmSnapshotPlan::Capture { output_dir } => {
                if build_cache_socket.is_some() {
                    return Err(Refusal::new(
                        "plan_refused",
                        "warm snapshot capture must not attach build_cache_socket",
                    ));
                }
                execute_snapshot_capture(
                    assignment_id,
                    basis,
                    plan,
                    &state_root,
                    &env_cache_dir,
                    &guest_init_path,
                    output_dir,
                    initial_lease_ns,
                )
            }
            VmSnapshotPlan::Restore {
                vmstate_path,
                vmstate_sha256,
                mem_path,
                mem_sha256,
                rootfs_erofs_path,
                rootfs_erofs_sha256,
                env_erofs_path,
                env_erofs_sha256,
                ..
            } => execute_snapshot_restore(
                assignment_id,
                basis,
                plan,
                capture,
                &state_root,
                &work_dir,
                &spool_dir,
                build_cache_socket.as_deref(),
                vmstate_path,
                vmstate_sha256,
                mem_path,
                mem_sha256,
                rootfs_erofs_path,
                rootfs_erofs_sha256,
                env_erofs_path,
                env_erofs_sha256,
                initial_lease_ns,
            ),
        };
    }

    // Build or reuse the tiny runtime-only `/dev/vda` EROFS rootfs (depends only
    // on guest init + optional toolhost) and resolve or build the read-only
    // `/dev/vdb` `/nix/store` EROFS closure image.
    let rootfs_erofs_path =
        ensure_runtime_rootfs_erofs(plan, basis, &env_cache_dir, &guest_init_path)?;
    let (env_erofs_path, env_shims) = ensure_env_store_erofs(plan, basis, &env_cache_dir)?;

    // Optional Firecracker `jailer` confinement (`--mode system`, ADR 0006 §1).
    // Fail-closed BEFORE preparing any chroot or spawning the VMM.
    let prepared_jail = if let Some(jcfg) = jailer_cfg {
        jailer::validate_jailer_config(jcfg).map_err(|(c, r)| Refusal::new(c, r))?;
        jailer::validate_jailer_vm_id(&plan.vm_id).map_err(|(c, r)| Refusal::new(c, r))?;
        jailer::validate_current_process_jailer_privileges()
            .map_err(|(c, r)| Refusal::new(c, r))?;
        Some(
            jailer::prepare_jailer_chroot(
                jcfg,
                Path::new(&basis.firecracker.store_path),
                &plan.vm_id,
                Path::new(&basis.kernel.store_path),
                &rootfs_erofs_path,
                &env_erofs_path,
            )
            .map_err(|(c, r)| Refusal::new(c, r))?,
        )
    } else {
        None
    };

    // Bind Firecracker's host-side AF_UNIX vsock listeners BEFORE launching VMM.
    // Under `jailer`, bind inside `<chroot_root>/run/vsock.sock_*` so the jailed
    // VMM reaches `/run/vsock.sock` without leaving its chroot.
    // Outside `jailer`, Linux `sockaddr_un.sun_path` is capped at 108 bytes (`SUN_LEN`).
    let (vsock_base, _vsock_dir_guard) = if let Some(ref jail) = prepared_jail {
        (jail.host_vsock_base.clone(), VsockDirGuard(None))
    } else {
        prepare_vsock_base(&state_root)?
    };
    let ctrl_sock_path = PathBuf::from(format!("{}_{}", vsock_base.display(), VSOCK_PORT_CONTROL));
    let _ = fs::remove_file(&vsock_base);
    let _ = fs::remove_file(&ctrl_sock_path);
    let ctrl_listener = UnixListener::bind(&ctrl_sock_path).map_err(|e| {
        Refusal::new(
            "vsock_bind_failed",
            format!("bind control vsock `{}`: {e}", ctrl_sock_path.display()),
        )
    })?;
    if let Some(jcfg) = jailer_cfg {
        let _ = fs::set_permissions(&ctrl_sock_path, fs::Permissions::from_mode(0o660));
        jailer::try_chown_group_for_jail(&ctrl_sock_path, jcfg.gid);
    }

    // Optional toolhost FIFO bridge listener (port 5001).
    // Open `stdout_fifo` (and non-blocking `stderr_fifo`) BEFORE sending `Accepted`
    // so a worker opening its read ends `O_RDONLY | O_NONBLOCK` never observes a
    // premature EOF before the guest connects on vsock port 5001.
    let toolhost_stop = Arc::new(AtomicBool::new(false));
    let (toolhost_thread, toolhost_stderr_fifo) = match &plan.mode {
        VmStageMode::AgentToolhost {
            stdin_fifo,
            stdout_fifo,
            stderr_fifo,
            ..
        } => {
            let in_fifo = validate_abs_clean("stdin_fifo", stdin_fifo)?;
            let out_fifo = validate_abs_clean("stdout_fifo", stdout_fifo)?;
            let err_fifo = validate_abs_clean("stderr_fifo", stderr_fifo)?;
            let fifo_out_file = OpenOptions::new()
                .write(true)
                .open(&out_fifo)
                .map_err(|e| {
                    Refusal::new(
                        "fifo_open_failed",
                        format!("open stdout_fifo `{}` for write: {e}", out_fifo.display()),
                    )
                })?;
            let fifo_err_file = OpenOptions::new()
                .write(true)
                .custom_flags(libc_o_nonblock())
                .open(&err_fifo)
                .ok();
            let th_sock_path =
                PathBuf::from(format!("{}_{}", vsock_base.display(), VSOCK_PORT_TOOLHOST));
            let _ = fs::remove_file(&th_sock_path);
            let th_listener = UnixListener::bind(&th_sock_path).map_err(|e| {
                Refusal::new(
                    "vsock_bind_failed",
                    format!("bind toolhost vsock `{}`: {e}", th_sock_path.display()),
                )
            })?;
            if let Some(jcfg) = jailer_cfg {
                let _ = fs::set_permissions(&th_sock_path, fs::Permissions::from_mode(0o660));
                jailer::try_chown_group_for_jail(&th_sock_path, jcfg.gid);
            }
            (
                Some(spawn_toolhost_bridge(th_listener, in_fifo, fifo_out_file)),
                fifo_err_file,
            )
        }
        VmStageMode::Shell { .. } => (None, None),
    };

    // Optional L7 HTTP/HTTPS CONNECT egress allowlist proxy listener (port 5002).
    let egress_stop = StopFlagGuard::new();
    let egress_enabled = !plan.egress_allow.is_empty();
    if egress_enabled {
        let eg_sock_path = PathBuf::from(format!("{}_{}", vsock_base.display(), VSOCK_PORT_EGRESS));
        let _ = fs::remove_file(&eg_sock_path);
        let eg_listener = UnixListener::bind(&eg_sock_path).map_err(|e| {
            Refusal::new(
                "vsock_bind_failed",
                format!("bind egress vsock `{}`: {e}", eg_sock_path.display()),
            )
        })?;
        if let Some(jcfg) = jailer_cfg {
            let _ = fs::set_permissions(&eg_sock_path, fs::Permissions::from_mode(0o660));
            jailer::try_chown_group_for_jail(&eg_sock_path, jcfg.gid);
        }
        let allowed: BTreeSet<String> = plan
            .egress_allow
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        spawn_l7_egress_proxy(eg_listener, allowed, egress_stop.flag());
    }

    // Optional worker-owned build cache proxy vsock relay (port 5003).
    let build_cache_stop = StopFlagGuard::new();
    let build_cache_enabled = build_cache_socket.is_some();
    if let Some(target_uds) = build_cache_socket {
        let bc_sock_path = PathBuf::from(format!(
            "{}_{}",
            vsock_base.display(),
            VSOCK_PORT_BUILD_CACHE
        ));
        let _ = fs::remove_file(&bc_sock_path);
        let bc_listener = UnixListener::bind(&bc_sock_path).map_err(|e| {
            Refusal::new(
                "vsock_bind_failed",
                format!("bind build_cache vsock `{}`: {e}", bc_sock_path.display()),
            )
        })?;
        if let Some(jcfg) = jailer_cfg {
            let _ = fs::set_permissions(&bc_sock_path, fs::Permissions::from_mode(0o660));
            jailer::try_chown_group_for_jail(&bc_sock_path, jcfg.gid);
        }
        spawn_build_cache_vsock_relay(bc_listener, target_uds, build_cache_stop.flag());
    }

    // Write Firecracker VM JSON (ZERO virtio-net!). When jailed, translate every
    // image/vsock path into chroot-relative coordinates (`/vmlinux`, `/rootfs.erofs`,
    // `/env.erofs`, `/run/vsock.sock`) inside `<chroot_root>/run/vm.json`.
    let (vm_json_path, vm_log_path, vm_cfg) = if let Some(ref jail) = prepared_jail {
        let cfg = build_firecracker_vm_json_from_paths(
            plan,
            basis,
            &jail.chroot_paths.kernel_image,
            &jail.chroot_paths.rootfs,
            &jail.chroot_paths.env_erofs,
            &jail.chroot_paths.vsock_uds,
        );
        (jail.host_vm_json.clone(), jail.host_vm_log.clone(), cfg)
    } else {
        let cfg = build_firecracker_vm_json(
            plan,
            basis,
            &rootfs_erofs_path,
            &env_erofs_path,
            &vsock_base,
        );
        (
            state_root.join("vm.json"),
            state_root.join("firecracker.log"),
            cfg,
        )
    };
    fs::write(&vm_json_path, vm_cfg)
        .map_err(|e| Refusal::new("vm_config_io", format!("write vm.json: {e}")))?;

    let serial_log = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(state_root.join("serial.log"))
        .map_err(|e| Refusal::new("serial_log_io", format!("open serial.log: {e}")))?;
    let serial_err = serial_log
        .try_clone()
        .map_err(|e| Refusal::new("serial_log_io", format!("clone serial.log: {e}")))?;
    let _ = File::create(&vm_log_path);
    if let Some(jcfg) = jailer_cfg {
        let _ = fs::set_permissions(&vm_json_path, fs::Permissions::from_mode(0o440));
        jailer::try_chown_group_for_jail(&vm_json_path, jcfg.gid);
        let _ = fs::set_permissions(&vm_log_path, fs::Permissions::from_mode(0o660));
        jailer::try_chown_group_for_jail(&vm_log_path, jcfg.gid);
    }

    let vmm_launch_start = Instant::now();
    let child = if let (Some(jcfg), Some(jail)) = (jailer_cfg, prepared_jail.as_ref()) {
        let jailer_argv = jailer::build_jailer_argv(
            jcfg,
            Path::new(&basis.firecracker.store_path),
            &plan.vm_id,
            &jail.chroot_paths,
        )
        .map_err(|(c, r)| Refusal::new(c, r))?;
        Command::new(&jcfg.jailer_bin)
            .args(&jailer_argv)
            .stdin(Stdio::null())
            .stdout(Stdio::from(serial_log))
            .stderr(Stdio::from(serial_err))
            .spawn()
            .map_err(|e| {
                Refusal::new(
                    "vmm_spawn_failed",
                    format!(
                        "spawn firecracker jailer `{}`: {e}",
                        jcfg.jailer_bin.display()
                    ),
                )
            })?
    } else {
        Command::new(&basis.firecracker.store_path)
            .args([
                "--no-api",
                "--id",
                &plan.vm_id,
                "--config-file",
                vm_json_path.to_str().unwrap_or_default(),
                "--log-path",
                vm_log_path.to_str().unwrap_or_default(),
                "--level",
                "Warning",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(serial_log))
            .stderr(Stdio::from(serial_err))
            .spawn()
            .map_err(|e| Refusal::new("vmm_spawn_failed", format!("spawn firecracker: {e}")))?
    };

    let vmm_pid = child.id();
    let vmm_handle = Arc::new(Mutex::new(Some(child)));

    // Place VMM inside kata's owned cgroup_parent if requested (so cgroup.kill reaps VMM + vCPUs).
    if let Some(ref cg_parent) = plan.cgroup_parent {
        let procs_path = Path::new(cg_parent).join("cgroup.procs");
        let _ = fs::write(&procs_path, format!("{vmm_pid}\n"));
    }

    // Announce Accepted with real VMM PID so crash/kill proofs can observe it.
    send_provider_frame(&VmProviderFrame::Accepted {
        assignment_id: assignment_id.to_owned(),
        vmm_pid,
    })
    .map_err(|e| Refusal::new("protocol_io", e))?;

    // Background stdin watcher for LeaseUntil renewals and supervisor EOF cancel.
    let lease_deadline_ns = Arc::new(AtomicU64::new(initial_lease_ns.unwrap_or(0)));
    let cancel_flag = Arc::new(AtomicBool::new(false));
    spawn_stdin_lease_watcher(
        Arc::clone(&lease_deadline_ns),
        Arc::clone(&cancel_flag),
        Arc::clone(&vmm_handle),
    );
    if initial_lease_ns.is_some() {
        spawn_lease_enforcer(
            Arc::clone(&lease_deadline_ns),
            Arc::clone(&cancel_flag),
            Arc::clone(&vmm_handle),
        );
    }

    // Under `jailer`, connect to `<chroot_root>/run/firecracker.sock` from the
    // host to confirm the jailed Firecracker API socket came up cleanly inside
    // its chroot before awaiting guest PID 1 Ready on vsock.
    if let Some(ref jail) = prepared_jail {
        let _api_stream = jailer::connect_jailed_api_socket(
            &jail.host_api_sock,
            Duration::from_secs(10),
            &cancel_flag,
            || {
                vmm_handle
                    .lock()
                    .ok()
                    .and_then(|mut guard| guard.as_mut().and_then(|c| c.try_wait().ok().flatten()))
                    .map(|status| format!("exit status {status}"))
            },
        )
        .map_err(|e| {
            kill_vmm(&vmm_handle);
            Refusal::new("jailer_api_sock_failed", e)
        })?;
    }

    // Accept guest PID 1 control connection on `<vsock_base>_5000`.
    let mut ctrl_stream =
        accept_with_timeout(&ctrl_listener, Duration::from_secs(15), &cancel_flag).map_err(
            |e| {
                kill_vmm(&vmm_handle);
                let serial_raw =
                    fs::read_to_string(state_root.join("serial.log")).unwrap_or_default();
                let serial_tail: String = serial_raw
                    .chars()
                    .rev()
                    .take(1024)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                let vmlog_raw = fs::read_to_string(&vm_log_path).unwrap_or_default();
                let vmlog_tail: String = vmlog_raw
                    .chars()
                    .rev()
                    .take(512)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                Refusal::new(
                    "guest_boot_timeout",
                    format!("{e} (serial={serial_tail:?}, vmlog={vmlog_tail:?})"),
                )
            },
        )?;

    // 1. Handshake Ready -> Configure -> Configured
    match read_frame::<_, GuestVsockFrame>(&mut ctrl_stream) {
        Ok(GuestVsockFrame::Ready { .. }) => {}
        other => {
            kill_vmm(&vmm_handle);
            return Err(Refusal::new(
                "guest_handshake_failed",
                format!("expected GuestVsockFrame::Ready, got {other:?}"),
            ));
        }
    }
    write_frame(
        &mut ctrl_stream,
        &HostVsockFrame::Configure {
            work_tmpfs_mib: plan.work_tmpfs_mib.max(16),
            egress_enabled,
            build_cache_enabled,
            mount_nix_store_vdb: true,
            sh_path: env_shims.sh_path,
            busybox_path: env_shims.busybox_path,
            env_path: env_shims.env_path,
            ssl_cert_file: env_shims.ssl_cert_file,
            entropy_seed_hex: None,
            host_realtime_unix_ns: None,
        },
    )
    .map_err(|e| {
        kill_vmm(&vmm_handle);
        Refusal::new("guest_io", format!("send Configure: {e}"))
    })?;
    match read_frame::<_, GuestVsockFrame>(&mut ctrl_stream) {
        Ok(GuestVsockFrame::Configured) => {}
        other => {
            kill_vmm(&vmm_handle);
            return Err(Refusal::new(
                "guest_configure_failed",
                format!("expected Configured, got {other:?}"),
            ));
        }
    }
    let vmm_ready_us = u64::try_from(vmm_launch_start.elapsed().as_micros()).ok();

    let completed = drive_configured_stage(
        assignment_id,
        plan,
        capture,
        &state_root,
        &work_dir,
        &spool_dir,
        ctrl_stream,
        toolhost_thread,
        toolhost_stderr_fifo,
        &vmm_handle,
        egress_stop.flag_ref(),
        build_cache_stop.flag_ref(),
        &toolhost_stop,
        &cancel_flag,
        vmm_ready_us,
        None,
        false,
    )?;

    if let Some(jail) = prepared_jail {
        let _ = jail.guard.cleanup_now();
    }

    Ok(completed)
}

#[allow(clippy::too_many_arguments)]
fn drive_configured_stage(
    assignment_id: &str,
    plan: &FirecrackerVmPlan,
    capture: &VmCaptureSpec,
    state_root: &Path,
    work_dir: &Path,
    spool_dir: &Path,
    mut ctrl_stream: UnixStream,
    toolhost_thread: Option<thread::JoinHandle<()>>,
    mut toolhost_stderr_fifo: Option<File>,
    vmm_handle: &Arc<Mutex<Option<Child>>>,
    egress_stop: &Arc<AtomicBool>,
    build_cache_stop: &Arc<AtomicBool>,
    toolhost_stop: &Arc<AtomicBool>,
    cancel_flag: &Arc<AtomicBool>,
    vmm_ready_us: Option<u64>,
    snapshot_load_us: Option<u64>,
    restored_from_snapshot: bool,
) -> Result<VmProviderFrame, Refusal> {
    // 2. Upload host `/work` directory tree into guest `/work` tmpfs over vsock.
    if work_dir.is_dir() {
        upload_work_dir(&mut ctrl_stream, work_dir, work_dir).map_err(|e| {
            kill_vmm(vmm_handle);
            Refusal::new("work_upload_failed", e)
        })?;
    }

    // 3. Open capture spool files (O_CREAT | O_EXCL | O_NOFOLLOW) for Shell mode.
    let (mut stdout_file, mut stderr_file) = match &plan.mode {
        VmStageMode::Shell { .. } => {
            let out = open_spool_exclusive(&spool_dir.join("stdout"))?;
            let err = open_spool_exclusive(&spool_dir.join("stderr"))?;
            (Some(out), Some(err))
        }
        VmStageMode::AgentToolhost { .. } => (None, None),
    };

    // 4. Send RunShell or RunToolhost.
    let path_env = build_guest_path(&plan.path_prepend);
    match &plan.mode {
        VmStageMode::Shell { argv, env, cwd } => {
            let mut merged_env = env.clone();
            if !merged_env.iter().any(|(k, _)| k == "PATH") {
                merged_env.push(("PATH".to_owned(), path_env));
            }
            write_frame(
                &mut ctrl_stream,
                &HostVsockFrame::RunShell {
                    argv: argv.clone(),
                    env: merged_env,
                    cwd: cwd.clone(),
                    capture_limit_bytes: capture.limit_bytes,
                },
            )
            .map_err(|e| {
                kill_vmm(vmm_handle);
                Refusal::new("guest_io", format!("send RunShell: {e}"))
            })?;
        }
        VmStageMode::AgentToolhost { env, cwd, .. } => {
            let mut merged_env = env.clone();
            if !merged_env.iter().any(|(k, _)| k == "PATH") {
                merged_env.push(("PATH".to_owned(), path_env));
            }
            write_frame(
                &mut ctrl_stream,
                &HostVsockFrame::RunToolhost {
                    env: merged_env,
                    cwd: cwd.clone(),
                },
            )
            .map_err(|e| {
                kill_vmm(vmm_handle);
                Refusal::new("guest_io", format!("send RunToolhost: {e}"))
            })?;
        }
    }

    // 5. Pump capture frames until StageExited.
    let mut stdout_bytes = 0u64;
    let mut stderr_bytes = 0u64;
    let (exit_code, signal, capture_exceeded) = loop {
        match read_frame::<_, GuestVsockFrame>(&mut ctrl_stream) {
            Ok(GuestVsockFrame::Stdout { bytes }) => {
                if let Some(ref mut f) = stdout_file {
                    f.write_all(&bytes).map_err(|e| {
                        Refusal::new("spool_io", format!("write stdout spool: {e}"))
                    })?;
                    stdout_bytes = stdout_bytes.saturating_add(bytes.len() as u64);
                }
            }
            Ok(GuestVsockFrame::Stderr { bytes }) => {
                if let Some(ref mut f) = stderr_file {
                    f.write_all(&bytes).map_err(|e| {
                        Refusal::new("spool_io", format!("write stderr spool: {e}"))
                    })?;
                    stderr_bytes = stderr_bytes.saturating_add(bytes.len() as u64);
                } else if let Some(ref mut f) = toolhost_stderr_fifo {
                    let _ = f.write_all(&bytes);
                    let _ = f.flush();
                } else {
                    let _ = io::stderr().write_all(&bytes);
                }
            }
            Ok(GuestVsockFrame::StageExited {
                exit_code,
                signal,
                capture_exceeded,
            }) => break (exit_code, signal, capture_exceeded),
            Ok(GuestVsockFrame::Error { message }) => {
                kill_vmm(vmm_handle);
                return Err(Refusal::new("guest_stage_error", message));
            }
            other => {
                kill_vmm(vmm_handle);
                return Err(Refusal::new(
                    "guest_protocol_error",
                    format!("unexpected guest frame during stage: {other:?}"),
                ));
            }
        }
    };

    // 6. Receive post-run `/work` delta over vsock into a staged directory,
    //    validating paths, symlinks, entry count, and byte budget BEFORE replacing work_dir.
    let staged_work = state_root.join("work-out-stage");
    let _ = fs::remove_dir_all(&staged_work);
    fs::create_dir_all(&staged_work)
        .map_err(|e| Refusal::new("work_stage_io", format!("create work-out-stage: {e}")))?;

    let (work_files_synced, work_bytes_synced) = receive_work_delta(
        &mut ctrl_stream,
        &staged_work,
        plan.work_max_bytes,
        plan.work_max_entries,
    )
    .map_err(|e| {
        kill_vmm(vmm_handle);
        Refusal::new("work_delta_refused", e)
    })?;

    // Sync validated staged tree into host `work_dir` (cleanly reflecting deletions too!).
    replace_directory_contents(work_dir, &staged_work)
        .map_err(|e| Refusal::new("work_sync_io", format!("apply staged /work delta: {e}")))?;

    // 6b. Receive post-run `/out` delta over vsock (always emitted by kata-vm-init).
    let staged_out = state_root.join("out-stage");
    let _ = fs::remove_dir_all(&staged_out);
    fs::create_dir_all(&staged_out)
        .map_err(|e| Refusal::new("out_stage_io", format!("create out-stage: {e}")))?;
    let _ = receive_work_delta(
        &mut ctrl_stream,
        &staged_out,
        plan.work_max_bytes,
        plan.work_max_entries,
    )
    .map_err(|e| {
        kill_vmm(vmm_handle);
        Refusal::new("out_delta_refused", e)
    })?;
    if let Some(ref out_raw) = plan.out_dir {
        let out_dir = validate_abs_clean("out_dir", out_raw)?;
        replace_directory_contents(&out_dir, &staged_out)
            .map_err(|e| Refusal::new("out_sync_io", format!("apply staged /out delta: {e}")))?;
    } else {
        let _ = fs::remove_dir_all(&staged_out);
    }

    // 7. AckShutdown -> guest reboots -> Firecracker exits cleanly (code 0).
    let _ = write_frame(&mut ctrl_stream, &HostVsockFrame::AckShutdown);
    drop(ctrl_stream);

    egress_stop.store(true, Ordering::SeqCst);
    build_cache_stop.store(true, Ordering::SeqCst);
    toolhost_stop.store(true, Ordering::SeqCst);
    cancel_flag.store(true, Ordering::SeqCst);
    if let Some(handle) = toolhost_thread {
        let _ = handle.join();
    }

    wait_or_kill_vmm(vmm_handle, Duration::from_secs(5));

    Ok(VmProviderFrame::Completed {
        assignment_id: assignment_id.to_owned(),
        exit_code,
        signal,
        stdout_bytes,
        stderr_bytes,
        capture_exceeded,
        work_files_synced,
        work_bytes_synced,
        vmm_ready_us,
        snapshot_load_us,
        restored_from_snapshot: Some(restored_from_snapshot),
    })
}

/// Capture a clean pre-assignment warm Firecracker snapshot (`vmstate.bin`,
/// `mem.bin`, `capture-meta.json`) with `/nix/store` mounted RO, guest shims
/// installed, loopback UP, and `kata-vm-init` parked inside `VsockListener::accept()`
/// with ZERO `/work`, `/tmp`, or stage state (ADR 0006 §7).
#[allow(clippy::too_many_arguments)]
fn execute_snapshot_capture(
    assignment_id: &str,
    basis: &FirecrackerMeasuredBasis,
    plan: &FirecrackerVmPlan,
    state_root: &Path,
    env_cache_dir: &Path,
    guest_init_path: &Path,
    output_dir_raw: &str,
    initial_lease_ns: Option<u64>,
) -> Result<VmProviderFrame, Refusal> {
    let output_dir = validate_abs_clean("snapshot.output_dir", output_dir_raw)?;
    fs::create_dir_all(&output_dir)
        .map_err(|e| Refusal::new("snapshot_capture_io", format!("create output_dir: {e}")))?;
    let _ = fs::set_permissions(&output_dir, fs::Permissions::from_mode(0o700));

    let rootfs_erofs_path =
        ensure_runtime_rootfs_erofs(plan, basis, env_cache_dir, guest_init_path)?;
    let (env_erofs_path, env_shims) = ensure_env_store_erofs(plan, basis, env_cache_dir)?;
    let rootfs_erofs_sha256 = sha256_file(&rootfs_erofs_path)?;
    let env_erofs_sha256 = sha256_file(&env_erofs_path)?;

    // Stage CWD-relative `rootfs.erofs` & `env.erofs` so `vmstate.bin` embeds
    // host-path-independent filenames portable across nodes (ADR 0006 §7).
    let drives_dir =
        snapshot::prepare_portable_drives_dir(state_root, &rootfs_erofs_path, &env_erofs_path)
            .map_err(|(c, r)| Refusal::new(c, r))?;

    let (vsock_base, _vsock_dir_guard) = prepare_vsock_base(state_root)?;
    let api_sock = snapshot::api_socket_path_beside(&vsock_base);
    let ctrl_sock_path = PathBuf::from(format!("{}_{}", vsock_base.display(), VSOCK_PORT_CONTROL));
    let _ = fs::remove_file(&api_sock);
    let _ = fs::remove_file(&vsock_base);
    let _ = fs::remove_file(&ctrl_sock_path);

    let ctrl_listener = UnixListener::bind(&ctrl_sock_path).map_err(|e| {
        Refusal::new(
            "vsock_bind_failed",
            format!(
                "bind capture control vsock `{}`: {e}",
                ctrl_sock_path.display()
            ),
        )
    })?;

    let vm_json_path = state_root.join("vm-capture.json");
    let vm_log_path = state_root.join("firecracker-capture.log");
    let vm_cfg = build_firecracker_vm_json_from_paths(
        plan,
        basis,
        &basis.kernel.store_path,
        snapshot::PORTABLE_ROOTFS_DRIVE_NAME,
        snapshot::PORTABLE_ENV_DRIVE_NAME,
        &vsock_base.to_string_lossy(),
    );
    fs::write(&vm_json_path, vm_cfg)
        .map_err(|e| Refusal::new("vm_config_io", format!("write vm-capture.json: {e}")))?;

    let serial_log = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(state_root.join("serial.log"))
        .map_err(|e| Refusal::new("serial_log_io", format!("open serial.log: {e}")))?;
    let serial_err = serial_log
        .try_clone()
        .map_err(|e| Refusal::new("serial_log_io", format!("clone serial.log: {e}")))?;
    let _ = File::create(&vm_log_path);

    let capture_start = Instant::now();
    // Launch with `--api-sock` AND `--config-file` (built-in seccomp v2 enabled;
    // `--no-seccomp` is never passed) so we can pause & snapshot via HTTP API.
    let child = Command::new(&basis.firecracker.store_path)
        .current_dir(&drives_dir)
        .args([
            "--api-sock",
            api_sock.to_str().unwrap_or_default(),
            "--id",
            &plan.vm_id,
            "--config-file",
            vm_json_path.to_str().unwrap_or_default(),
            "--log-path",
            vm_log_path.to_str().unwrap_or_default(),
            "--level",
            "Warning",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(serial_log))
        .stderr(Stdio::from(serial_err))
        .spawn()
        .map_err(|e| {
            Refusal::new(
                "vmm_spawn_failed",
                format!("spawn firecracker for snapshot capture: {e}"),
            )
        })?;

    let vmm_pid = child.id();
    let vmm_handle = Arc::new(Mutex::new(Some(child)));
    if let Some(ref cg_parent) = plan.cgroup_parent {
        let procs_path = Path::new(cg_parent).join("cgroup.procs");
        let _ = fs::write(&procs_path, format!("{vmm_pid}\n"));
    }

    send_provider_frame(&VmProviderFrame::Accepted {
        assignment_id: assignment_id.to_owned(),
        vmm_pid,
    })
    .map_err(|e| Refusal::new("protocol_io", e))?;

    let lease_deadline_ns = Arc::new(AtomicU64::new(initial_lease_ns.unwrap_or(0)));
    let cancel_flag = Arc::new(AtomicBool::new(false));
    spawn_stdin_lease_watcher(
        Arc::clone(&lease_deadline_ns),
        Arc::clone(&cancel_flag),
        Arc::clone(&vmm_handle),
    );
    if initial_lease_ns.is_some() {
        spawn_lease_enforcer(
            Arc::clone(&lease_deadline_ns),
            Arc::clone(&cancel_flag),
            Arc::clone(&vmm_handle),
        );
    }

    snapshot::wait_for_api_socket(&api_sock, Duration::from_secs(10), &cancel_flag, || {
        vmm_handle
            .lock()
            .ok()
            .and_then(|mut g| g.as_mut().and_then(|c| c.try_wait().ok().flatten()))
            .map(|s| format!("exit status {s}"))
    })
    .map_err(|e| {
        kill_vmm(&vmm_handle);
        Refusal::new("snapshot_api_sock_failed", e)
    })?;

    let mut ctrl_stream =
        accept_with_timeout(&ctrl_listener, Duration::from_secs(15), &cancel_flag).map_err(
            |e| {
                kill_vmm(&vmm_handle);
                Refusal::new("guest_boot_timeout", e)
            },
        )?;

    match read_frame::<_, GuestVsockFrame>(&mut ctrl_stream) {
        Ok(GuestVsockFrame::Ready { .. }) => {}
        other => {
            kill_vmm(&vmm_handle);
            return Err(Refusal::new(
                "guest_handshake_failed",
                format!("expected Ready during snapshot capture, got {other:?}"),
            ));
        }
    }

    write_frame(
        &mut ctrl_stream,
        &HostVsockFrame::PrepareSnapshot {
            mount_nix_store_vdb: true,
            sh_path: env_shims.sh_path.clone(),
            busybox_path: env_shims.busybox_path.clone(),
            env_path: env_shims.env_path.clone(),
            ssl_cert_file: env_shims.ssl_cert_file.clone(),
        },
    )
    .map_err(|e| {
        kill_vmm(&vmm_handle);
        Refusal::new("guest_io", format!("send PrepareSnapshot: {e}"))
    })?;

    match read_frame::<_, GuestVsockFrame>(&mut ctrl_stream) {
        Ok(GuestVsockFrame::SnapshotReady) => {}
        other => {
            kill_vmm(&vmm_handle);
            return Err(Refusal::new(
                "snapshot_prepare_failed",
                format!("expected SnapshotReady, got {other:?}"),
            ));
        }
    }

    // Wait for guest to close the capture control connection so we know the
    // post-restore `VsockListener` is already bound and entering `accept()`.
    let _ = ctrl_stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut eof_probe = [0u8; 16];
    let _ = ctrl_stream.read(&mut eof_probe);
    drop(ctrl_stream);
    thread::sleep(Duration::from_millis(3));

    // Pause VM and capture full snapshot (vmstate.bin + mem.bin).
    let vmstate_out = output_dir.join("vmstate.bin");
    let mem_out = output_dir.join("mem.bin");
    let _ = fs::remove_file(&vmstate_out);
    let _ = fs::remove_file(&mem_out);

    snapshot::pause_vm(&api_sock).map_err(|e| {
        kill_vmm(&vmm_handle);
        Refusal::new("snapshot_pause_failed", e)
    })?;
    snapshot::create_full_snapshot(&api_sock, &vmstate_out, &mem_out).map_err(|e| {
        kill_vmm(&vmm_handle);
        Refusal::new("snapshot_create_failed", e)
    })?;

    let meta = snapshot::CaptureSidecarMeta {
        rootfs_erofs_path: rootfs_erofs_path.to_string_lossy().into_owned(),
        rootfs_erofs_sha256,
        env_erofs_path: env_erofs_path.to_string_lossy().into_owned(),
        env_erofs_sha256,
        sh_path: env_shims.sh_path,
        busybox_path: env_shims.busybox_path,
        env_path: env_shims.env_path,
        ssl_cert_file: env_shims.ssl_cert_file,
    };
    let meta_bytes = serde_json::to_vec_pretty(&meta)
        .map_err(|e| Refusal::new("snapshot_meta_io", format!("serialize capture-meta: {e}")))?;
    fs::write(output_dir.join("capture-meta.json"), meta_bytes)
        .map_err(|e| Refusal::new("snapshot_meta_io", format!("write capture-meta.json: {e}")))?;

    let capture_us = u64::try_from(capture_start.elapsed().as_micros()).ok();
    cancel_flag.store(true, Ordering::SeqCst);
    kill_vmm(&vmm_handle);
    let _ = fs::remove_file(&api_sock);

    Ok(VmProviderFrame::Completed {
        assignment_id: assignment_id.to_owned(),
        exit_code: Some(0),
        signal: None,
        stdout_bytes: 0,
        stderr_bytes: 0,
        capture_exceeded: false,
        work_files_synced: 0,
        work_bytes_synced: 0,
        vmm_ready_us: capture_us,
        snapshot_load_us: None,
        restored_from_snapshot: Some(false),
    })
}

/// Restore a fresh isolated microVM clone from a verified immutable warm
/// snapshot (`vmstate.bin` + read-only `MAP_PRIVATE` `mem.bin`) with its own
/// per-attempt vsock UDS (`vsock_override`), per-attempt 32-byte host CSPRNG
/// entropy seed, synchronized host `CLOCK_REALTIME`, and per-attempt `/work` +
/// `/out` tmpfs (ADR 0006 §7).
///
/// Emits `VmProviderFrame::Accepted` ONLY after `PUT /snapshot/load`, the
/// post-restore vsock handshake, CRNG reseeding, `CLOCK_REALTIME` sync, and
/// `GuestVsockFrame::Configured` have all succeeded, so any restore failure
/// returns `VmProviderFrame::Refused` before `Accepted` and triggers clean
/// key invalidation + cold-boot fallback in `FirecrackerStageDriver`.
#[allow(clippy::too_many_arguments)]
fn execute_snapshot_restore(
    assignment_id: &str,
    basis: &FirecrackerMeasuredBasis,
    plan: &FirecrackerVmPlan,
    capture: &VmCaptureSpec,
    state_root: &Path,
    work_dir: &Path,
    spool_dir: &Path,
    build_cache_socket: Option<&Path>,
    vmstate_path_raw: &str,
    vmstate_sha256: &str,
    mem_path_raw: &str,
    mem_sha256: &str,
    rootfs_erofs_path_raw: &str,
    rootfs_erofs_sha256: &str,
    env_erofs_path_raw: &str,
    env_erofs_sha256: &str,
    initial_lease_ns: Option<u64>,
) -> Result<VmProviderFrame, Refusal> {
    let vmstate_path = validate_abs_clean("snapshot.vmstate_path", vmstate_path_raw)?;
    let mem_path = validate_abs_clean("snapshot.mem_path", mem_path_raw)?;
    let rootfs_erofs_path =
        validate_abs_clean("snapshot.rootfs_erofs_path", rootfs_erofs_path_raw)?;
    let env_erofs_path = validate_abs_clean("snapshot.env_erofs_path", env_erofs_path_raw)?;

    // Fail-closed: if the plan names an explicit prebuilt `env_erofs_sha256`,
    // it MUST match the verified SHA-256 of the `/dev/vdb` drive staged for
    // restore (content-addressed, independent of host directory paths).
    if let Some(ref plan_env_sha) = plan.env_erofs_sha256
        && plan_env_sha != env_erofs_sha256
    {
        return Err(Refusal::new(
            "snapshot_digest_mismatch",
            format!("snapshot env_erofs_sha256 `{env_erofs_sha256}` != plan `{plan_env_sha}`"),
        ));
    }

    // Fail-closed: verify BOTH EROFS drives Firecracker actually opens (`rootfs`
    // and `nixstore`) match their pinned SHA-256 digests BEFORE launching the VMM
    // (preserving the cold-path tampered-EROFS guarantee on the warm path).
    verify_artifact_digest("rootfs_erofs", &rootfs_erofs_path, rootfs_erofs_sha256)?;
    verify_artifact_digest("env_erofs", &env_erofs_path, env_erofs_sha256)?;

    // Fail-closed: verify non-symlink regular files, strictly read-only mode
    // ((mode & 0o222) == 0), and exact SHA-256 BEFORE launching Firecracker.
    snapshot::verify_restore_backing(&vmstate_path, vmstate_sha256, &mem_path, mem_sha256)
        .map_err(|(c, r)| Refusal::new(c, r))?;

    // Stage local verified `rootfs.erofs` & `env.erofs` inside `<state_root>/drives/`
    // so Firecracker's `PUT /snapshot/load` opens the portable CWD-relative names
    // embedded in `vmstate.bin` regardless of host `--state-dir` (ADR 0006 §7).
    let drives_dir =
        snapshot::prepare_portable_drives_dir(state_root, &rootfs_erofs_path, &env_erofs_path)
            .map_err(|(c, r)| Refusal::new(c, r))?;

    // Fresh per-attempt 32-byte host CSPRNG entropy seed for guest CRNG reseed.
    let entropy_seed_hex =
        snapshot::generate_entropy_seed_hex().map_err(|(c, r)| Refusal::new(c, r))?;

    // Fresh per-attempt vsock UDS & API socket paths (never shared between clones!).
    let (vsock_base, _vsock_dir_guard) = prepare_vsock_base(state_root)?;
    let api_sock = snapshot::api_socket_path_beside(&vsock_base);
    let _ = fs::remove_file(&api_sock);
    let _ = fs::remove_file(&vsock_base);

    let egress_enabled = !plan.egress_allow.is_empty();
    let build_cache_enabled = build_cache_socket.is_some();

    let vm_log_path = state_root.join("firecracker-restore.log");
    let serial_log = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(state_root.join("serial.log"))
        .map_err(|e| Refusal::new("serial_log_io", format!("open serial.log: {e}")))?;
    let serial_err = serial_log
        .try_clone()
        .map_err(|e| Refusal::new("serial_log_io", format!("clone serial.log: {e}")))?;
    let _ = File::create(&vm_log_path);

    let restore_start = Instant::now();
    // Spawn Firecracker with `--api-sock` ONLY (no `--config-file`; built-in
    // seccomp v2 stays active; `--no-seccomp` is never passed).
    let child = Command::new(&basis.firecracker.store_path)
        .current_dir(&drives_dir)
        .args([
            "--api-sock",
            api_sock.to_str().unwrap_or_default(),
            "--id",
            &plan.vm_id,
            "--log-path",
            vm_log_path.to_str().unwrap_or_default(),
            "--level",
            "Warning",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(serial_log))
        .stderr(Stdio::from(serial_err))
        .spawn()
        .map_err(|e| {
            Refusal::new(
                "vmm_spawn_failed",
                format!("spawn firecracker for snapshot restore: {e}"),
            )
        })?;

    let vmm_pid = child.id();
    let vmm_handle = Arc::new(Mutex::new(Some(child)));
    if let Some(ref cg_parent) = plan.cgroup_parent {
        let procs_path = Path::new(cg_parent).join("cgroup.procs");
        let _ = fs::write(&procs_path, format!("{vmm_pid}\n"));
    }

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let check_exited = || {
        vmm_handle
            .lock()
            .ok()
            .and_then(|mut g| g.as_mut().and_then(|c| c.try_wait().ok().flatten()))
            .map(|s| format!("exit status {s}"))
    };

    snapshot::wait_for_api_socket(
        &api_sock,
        Duration::from_secs(10),
        &cancel_flag,
        check_exited,
    )
    .map_err(|e| {
        kill_vmm(&vmm_handle);
        let _ = fs::remove_file(&api_sock);
        Refusal::new("snapshot_api_sock_failed", e)
    })?;

    // PUT /snapshot/load (MAP_PRIVATE read-only mem.bin + per-clone vsock_override + resume_vm: true).
    let load_rpc_start = Instant::now();
    snapshot::load_and_resume_snapshot(&api_sock, &vmstate_path, &mem_path, &vsock_base).map_err(
        |e| {
            kill_vmm(&vmm_handle);
            let _ = fs::remove_file(&api_sock);
            Refusal::new("snapshot_load_failed", e)
        },
    )?;
    let snapshot_load_us = u64::try_from(load_rpc_start.elapsed().as_micros()).ok();

    // Connect host -> restored guest PID 1 control listener (`CONNECT 5000\n`).
    let mut ctrl_stream = snapshot::connect_host_to_guest_vsock(
        &vsock_base,
        VSOCK_PORT_CONTROL,
        Duration::from_secs(10),
        &cancel_flag,
        check_exited,
    )
    .map_err(|e| {
        kill_vmm(&vmm_handle);
        let _ = fs::remove_file(&api_sock);
        Refusal::new("snapshot_vsock_connect_failed", e)
    })?;

    let host_realtime_unix_ns = current_host_realtime_unix_ns().map_err(|e| {
        kill_vmm(&vmm_handle);
        let _ = fs::remove_file(&api_sock);
        Refusal::new("host_clock_unavailable", e)
    })?;

    // Send per-attempt Configure carrying mandatory 32-byte host CSPRNG entropy
    // seed, current host CLOCK_REALTIME timestamp, and per-attempt build cache flag.
    write_frame(
        &mut ctrl_stream,
        &HostVsockFrame::Configure {
            work_tmpfs_mib: plan.work_tmpfs_mib.max(16),
            egress_enabled,
            build_cache_enabled,
            mount_nix_store_vdb: false,
            sh_path: None,
            busybox_path: None,
            env_path: None,
            ssl_cert_file: plan.ssl_cert_file.clone(),
            entropy_seed_hex: Some(entropy_seed_hex),
            host_realtime_unix_ns: Some(host_realtime_unix_ns),
        },
    )
    .map_err(|e| {
        kill_vmm(&vmm_handle);
        let _ = fs::remove_file(&api_sock);
        Refusal::new("guest_io", format!("send post-restore Configure: {e}"))
    })?;

    match read_frame::<_, GuestVsockFrame>(&mut ctrl_stream) {
        Ok(GuestVsockFrame::Configured) => {}
        other => {
            kill_vmm(&vmm_handle);
            let _ = fs::remove_file(&api_sock);
            return Err(Refusal::new(
                "guest_configure_failed",
                format!("expected Configured after restore, got {other:?}"),
            ));
        }
    }
    let vmm_ready_us = u64::try_from(restore_start.elapsed().as_micros()).ok();

    if let Some(deadline) = initial_lease_ns
        && current_boottime_ns() >= deadline
    {
        kill_vmm(&vmm_handle);
        let _ = fs::remove_file(&api_sock);
        return Err(Refusal::new(
            "lease_expired",
            "CLOCK_BOOTTIME passed assignment lease deadline during snapshot restore",
        ));
    }

    // Bind optional toolhost FIFO bridge (port 5001) and L7 egress proxy (port 5002)
    // ONLY after guest restore & configure succeeded so a failed restore never
    // touches worker FIFOs or leaks background threads before cold-boot fallback.
    let toolhost_stop = Arc::new(AtomicBool::new(false));
    let (toolhost_thread, toolhost_stderr_fifo) = match &plan.mode {
        VmStageMode::AgentToolhost {
            stdin_fifo,
            stdout_fifo,
            stderr_fifo,
            ..
        } => {
            let in_fifo = validate_abs_clean("stdin_fifo", stdin_fifo).inspect_err(|_| {
                kill_vmm(&vmm_handle);
                let _ = fs::remove_file(&api_sock);
            })?;
            let out_fifo = validate_abs_clean("stdout_fifo", stdout_fifo).inspect_err(|_| {
                kill_vmm(&vmm_handle);
                let _ = fs::remove_file(&api_sock);
            })?;
            let err_fifo = validate_abs_clean("stderr_fifo", stderr_fifo).inspect_err(|_| {
                kill_vmm(&vmm_handle);
                let _ = fs::remove_file(&api_sock);
            })?;
            let fifo_out_file = OpenOptions::new()
                .write(true)
                .open(&out_fifo)
                .map_err(|e| {
                    kill_vmm(&vmm_handle);
                    let _ = fs::remove_file(&api_sock);
                    Refusal::new(
                        "fifo_open_failed",
                        format!("open stdout_fifo `{}` for write: {e}", out_fifo.display()),
                    )
                })?;
            let fifo_err_file = OpenOptions::new()
                .write(true)
                .custom_flags(libc_o_nonblock())
                .open(&err_fifo)
                .ok();
            let th_sock_path =
                PathBuf::from(format!("{}_{}", vsock_base.display(), VSOCK_PORT_TOOLHOST));
            let _ = fs::remove_file(&th_sock_path);
            let th_listener = UnixListener::bind(&th_sock_path).map_err(|e| {
                kill_vmm(&vmm_handle);
                let _ = fs::remove_file(&api_sock);
                Refusal::new(
                    "vsock_bind_failed",
                    format!("bind toolhost vsock `{}`: {e}", th_sock_path.display()),
                )
            })?;
            (
                Some(spawn_toolhost_bridge(th_listener, in_fifo, fifo_out_file)),
                fifo_err_file,
            )
        }
        VmStageMode::Shell { .. } => (None, None),
    };

    let egress_stop = StopFlagGuard::new();
    if egress_enabled {
        let eg_sock_path = PathBuf::from(format!("{}_{}", vsock_base.display(), VSOCK_PORT_EGRESS));
        let _ = fs::remove_file(&eg_sock_path);
        let eg_listener = UnixListener::bind(&eg_sock_path).map_err(|e| {
            kill_vmm(&vmm_handle);
            let _ = fs::remove_file(&api_sock);
            Refusal::new(
                "vsock_bind_failed",
                format!("bind egress vsock `{}`: {e}", eg_sock_path.display()),
            )
        })?;
        let allowed: BTreeSet<String> = plan
            .egress_allow
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        spawn_l7_egress_proxy(eg_listener, allowed, egress_stop.flag());
    }

    let build_cache_stop = StopFlagGuard::new();
    if let Some(target_uds) = build_cache_socket {
        let bc_sock_path = PathBuf::from(format!(
            "{}_{}",
            vsock_base.display(),
            VSOCK_PORT_BUILD_CACHE
        ));
        let _ = fs::remove_file(&bc_sock_path);
        let bc_listener = UnixListener::bind(&bc_sock_path).map_err(|e| {
            kill_vmm(&vmm_handle);
            let _ = fs::remove_file(&api_sock);
            Refusal::new(
                "vsock_bind_failed",
                format!("bind build_cache vsock `{}`: {e}", bc_sock_path.display()),
            )
        })?;
        spawn_build_cache_vsock_relay(
            bc_listener,
            target_uds.to_path_buf(),
            build_cache_stop.flag(),
        );
    }

    // Restore & guest configure succeeded — commit Accepted and start lease watchers.
    send_provider_frame(&VmProviderFrame::Accepted {
        assignment_id: assignment_id.to_owned(),
        vmm_pid,
    })
    .map_err(|e| {
        kill_vmm(&vmm_handle);
        let _ = fs::remove_file(&api_sock);
        Refusal::new("protocol_io", e)
    })?;

    let lease_deadline_ns = Arc::new(AtomicU64::new(initial_lease_ns.unwrap_or(0)));
    spawn_stdin_lease_watcher(
        Arc::clone(&lease_deadline_ns),
        Arc::clone(&cancel_flag),
        Arc::clone(&vmm_handle),
    );
    if initial_lease_ns.is_some() {
        spawn_lease_enforcer(
            Arc::clone(&lease_deadline_ns),
            Arc::clone(&cancel_flag),
            Arc::clone(&vmm_handle),
        );
    }

    let res = drive_configured_stage(
        assignment_id,
        plan,
        capture,
        state_root,
        work_dir,
        spool_dir,
        ctrl_stream,
        toolhost_thread,
        toolhost_stderr_fifo,
        &vmm_handle,
        egress_stop.flag_ref(),
        build_cache_stop.flag_ref(),
        &toolhost_stop,
        &cancel_flag,
        vmm_ready_us,
        snapshot_load_us,
        true,
    );
    let _ = fs::remove_file(&api_sock);
    res
}

fn verify_artifact_digest(name: &str, path: &Path, expected_sha256: &str) -> Result<(), Refusal> {
    let actual = sha256_file(path)?;
    if actual != expected_sha256 {
        return Err(Refusal::new(
            "pinned_artifact_mismatch",
            format!(
                "{name} at `{}` has sha256 `{actual}`, expected `{expected_sha256}`",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn build_guest_path(path_prepend: &[String]) -> String {
    let mut parts: Vec<&str> = path_prepend.iter().map(String::as_str).collect();
    parts.push("/bin");
    parts.push("/usr/bin");
    parts.join(":")
}

fn build_firecracker_vm_json(
    plan: &FirecrackerVmPlan,
    basis: &FirecrackerMeasuredBasis,
    rootfs_erofs_path: &Path,
    env_erofs_path: &Path,
    vsock_base: &Path,
) -> String {
    build_firecracker_vm_json_from_paths(
        plan,
        basis,
        &basis.kernel.store_path,
        &rootfs_erofs_path.to_string_lossy(),
        &env_erofs_path.to_string_lossy(),
        &vsock_base.to_string_lossy(),
    )
}

fn build_firecracker_vm_json_from_paths(
    plan: &FirecrackerVmPlan,
    basis: &FirecrackerMeasuredBasis,
    kernel_image_path: &str,
    rootfs_path: &str,
    env_erofs_path: &str,
    vsock_uds_path: &str,
) -> String {
    let mut machine = serde_json::json!({
        "vcpu_count": plan.vcpu_count,
        "mem_size_mib": plan.mem_size_mib,
    });
    if let Some(ref tmpl) = basis.cpu_template {
        machine["cpu_template"] = serde_json::json!(tmpl);
    }
    // Note: ZERO `network-interfaces` key — hardware-level zero-NIC invariant (ADR 0006 §4).
    // Split-drive EROFS layout (ADR 0006 v2):
    //   - `/dev/vda` ("rootfs"): tiny kata runtime image (`kata-vm-init`, optional `kata-toolhost`)
    //   - `/dev/vdb` ("nixstore"): read-only Nix closure EROFS mounted at `/nix/store`
    let cfg = serde_json::json!({
        "boot-source": {
            "kernel_image_path": kernel_image_path,
            "boot_args": plan.boot_args,
        },
        "drives": [
            {
                "drive_id": "rootfs",
                "path_on_host": rootfs_path,
                "is_root_device": true,
                "is_read_only": true,
            },
            {
                "drive_id": "nixstore",
                "path_on_host": env_erofs_path,
                "is_root_device": false,
                "is_read_only": true,
            }
        ],
        "machine-config": machine,
        "entropy": {},
        "vsock": {
            "guest_cid": FIRECRACKER_GUEST_CID,
            "uds_path": vsock_uds_path,
        }
    });
    serde_json::to_string_pretty(&cfg).expect("serialize firecracker vm.json")
}

/// Build and cache the minimal runtime-only `/dev/vda` EROFS rootfs image.
///
/// Contains ONLY `/.kata/kata-vm-init`, optional `/.kata/kata-toolhost` and
/// `/.kata/kata-harness` (ADR 0003 S4), `/etc/{passwd,group,hosts}`, and empty
/// mountpoints (`/proc`, `/sys`, `/dev`, `/dev/pts`, `/tmp`, `/work`, `/out`,
/// `/bin`, `/usr/bin`, `/nix/store`). Keyed strictly by `guest_init_sha256`,
/// `toolhost_sha256`, and `harness_sha256` (`erofs-runtime-rootfs-v4`) so every
/// Nix environment shares the exact same compact runtime rootfs.
fn ensure_runtime_rootfs_erofs(
    plan: &FirecrackerVmPlan,
    basis: &FirecrackerMeasuredBasis,
    cache_dir: &Path,
    guest_init_path: &Path,
) -> Result<PathBuf, Refusal> {
    let mut key_hasher = Sha256::new();
    key_hasher.update(b"erofs-runtime-rootfs-v4\0");
    key_hasher.update(basis.guest_init_sha256.as_bytes());
    key_hasher.update(b"\0");
    if let Some(ref th) = plan.toolhost_path {
        let th_sha = sha256_file(Path::new(th))?;
        key_hasher.update(th_sha.as_bytes());
    }
    key_hasher.update(b"\0");
    if let Some(ref h) = plan.harness_path {
        let h_sha = sha256_file(Path::new(h))?;
        key_hasher.update(h_sha.as_bytes());
    }
    key_hasher.update(b"\0");
    let cache_key = hex::encode(key_hasher.finalize());
    let final_path = cache_dir.join(format!("runtime-{}.erofs", &cache_key[..32]));
    if final_path.is_file() {
        return Ok(final_path);
    }

    let stage_dir = cache_dir.join(format!(
        ".stage-rt-{}-{}",
        &cache_key[..16],
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&stage_dir);
    for sub in [
        "proc",
        "sys",
        "dev/pts",
        "tmp",
        "work",
        "out",
        "bin",
        "usr/bin",
        "etc",
        ".kata",
        "nix/store",
    ] {
        fs::create_dir_all(stage_dir.join(sub))
            .map_err(|e| Refusal::new("erofs_stage_io", format!("mkdir {sub}: {e}")))?;
    }

    // Install guest PID 1 (`/.kata/kata-vm-init`).
    let dst_init = stage_dir.join(".kata/kata-vm-init");
    fs::copy(guest_init_path, &dst_init)
        .map_err(|e| Refusal::new("erofs_stage_io", format!("copy kata-vm-init: {e}")))?;
    fs::set_permissions(&dst_init, fs::Permissions::from_mode(0o755))
        .map_err(|e| Refusal::new("erofs_stage_io", format!("chmod kata-vm-init: {e}")))?;

    // Optional untouched static musl `/.kata/kata-toolhost`.
    if let Some(ref th) = plan.toolhost_path {
        let dst_th = stage_dir.join(".kata/kata-toolhost");
        fs::copy(th, &dst_th)
            .map_err(|e| Refusal::new("erofs_stage_io", format!("copy kata-toolhost: {e}")))?;
        fs::set_permissions(&dst_th, fs::Permissions::from_mode(0o755))
            .map_err(|e| Refusal::new("erofs_stage_io", format!("chmod kata-toolhost: {e}")))?;
    }

    // Optional static musl `/.kata/kata-harness` (ADR 0003 S4).
    if let Some(ref h) = plan.harness_path {
        let dst_h = stage_dir.join(".kata/kata-harness");
        fs::copy(h, &dst_h)
            .map_err(|e| Refusal::new("erofs_stage_io", format!("copy kata-harness: {e}")))?;
        fs::set_permissions(&dst_h, fs::Permissions::from_mode(0o755))
            .map_err(|e| Refusal::new("erofs_stage_io", format!("chmod kata-harness: {e}")))?;
    }

    // Minimal `/etc/passwd`, `/etc/group`, `/etc/hosts` for guest tools.
    let _ = fs::write(
        stage_dir.join("etc/passwd"),
        "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/sh\n",
    );
    let _ = fs::write(stage_dir.join("etc/group"), "root:x:0:\nnogroup:x:65534:\n");
    let _ = fs::write(
        stage_dir.join("etc/hosts"),
        "127.0.0.1 localhost\n::1 localhost\n",
    );

    run_mkfs_erofs(
        &basis.mkfs_erofs.store_path,
        &stage_dir,
        cache_dir,
        &cache_key[..16],
        &final_path,
    )?;
    Ok(final_path)
}

/// Resolve a prebuilt/R2-cached read-only `/nix/store` EROFS image (`/dev/vdb`),
/// or deterministically build and cache one from `plan.closure_store_paths`.
fn ensure_env_store_erofs(
    plan: &FirecrackerVmPlan,
    basis: &FirecrackerMeasuredBasis,
    cache_dir: &Path,
) -> Result<(PathBuf, ResolvedGuestShims), Refusal> {
    if let Some(ref prebuilt) = plan.env_erofs_path {
        let expected_sha = plan.env_erofs_sha256.as_deref().ok_or_else(|| {
            Refusal::new(
                "env_erofs_sha256_missing",
                "env_erofs_path requires env_erofs_sha256 for fail-closed verification",
            )
        })?;
        let path = validate_abs_clean("env_erofs_path", prebuilt)?;
        verify_artifact_digest("env_erofs", &path, expected_sha)?;
        return Ok((path, resolve_canonical_guest_shims(plan)));
    }

    for sp in &plan.closure_store_paths {
        let _ = validate_abs_clean("closure_store_path", sp)?;
    }
    let shims = resolve_canonical_guest_shims(plan);

    let mut key_hasher = Sha256::new();
    key_hasher.update(b"erofs-nixstore-v3\0");
    key_hasher.update(plan.environment_id.as_bytes());
    key_hasher.update(b"\0");
    for sp in &plan.closure_store_paths {
        key_hasher.update(sp.as_bytes());
        key_hasher.update(b"\0");
    }
    let cache_key = hex::encode(key_hasher.finalize());
    let final_path = cache_dir.join(format!("env-{}.erofs", &cache_key[..32]));
    if final_path.is_file() {
        return Ok((final_path, shims));
    }

    let stage_dir = cache_dir.join(format!(
        ".stage-env-{}-{}",
        &cache_key[..16],
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir)
        .map_err(|e| Refusal::new("erofs_stage_io", format!("mkdir env stage: {e}")))?;

    // Root entries in `/dev/vdb` are `<basename>` directly because guest PID 1
    // mounts `/dev/vdb` read-only at `/nix/store`.
    for sp in &plan.closure_store_paths {
        let src = validate_abs_clean("closure_store_path", sp)?;
        let base = src.file_name().ok_or_else(|| {
            Refusal::new(
                "invalid_closure_store_path",
                format!("closure path `{sp}` has no basename"),
            )
        })?;
        let dst = stage_dir.join(base);
        copy_tree_preserving_links(&src, &dst)
            .map_err(|e| Refusal::new("erofs_stage_io", format!("copy closure `{sp}`: {e}")))?;
    }

    run_mkfs_erofs(
        &basis.mkfs_erofs.store_path,
        &stage_dir,
        cache_dir,
        &cache_key[..16],
        &final_path,
    )?;
    Ok((final_path, shims))
}

fn run_mkfs_erofs(
    mkfs_erofs_bin: &str,
    stage_dir: &Path,
    cache_dir: &Path,
    tag: &str,
    final_path: &Path,
) -> Result<(), Refusal> {
    let tmp_img = cache_dir.join(format!(".{tag}-{}.erofs.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp_img);
    let out = Command::new(mkfs_erofs_bin)
        .args([
            "-T",
            "0",
            "--all-time",
            "--all-root",
            "-x",
            "-1",
            "-U",
            "00000000-0000-0000-0000-000000000000",
            "-z",
            "lz4hc,9",
            "--quiet",
        ])
        .arg(&tmp_img)
        .arg(stage_dir)
        .output()
        .map_err(|e| Refusal::new("mkfs_erofs_failed", format!("spawn mkfs.erofs: {e}")))?;
    let _ = fs::remove_dir_all(stage_dir);
    if !out.status.success() {
        let _ = fs::remove_file(&tmp_img);
        return Err(Refusal::new(
            "mkfs_erofs_failed",
            format!(
                "mkfs.erofs exited {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ),
        ));
    }

    fs::rename(&tmp_img, final_path)
        .map_err(|e| Refusal::new("erofs_cache_io", format!("rename erofs image: {e}")))?;
    Ok(())
}

fn copy_tree_preserving_links(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p)?;
        }
        let target = fs::read_link(src)?;
        let _ = fs::remove_file(dst);
        symlink(target, dst)?;
        return Ok(());
    }
    if meta.file_type().is_file() {
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p)?;
        }
        fs::copy(src, dst)?;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(meta.mode() & 0o777));
        return Ok(());
    }
    if meta.file_type().is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_tree_preserving_links(&entry.path(), &dst.join(entry.file_name()))?;
        }
    }
    Ok(())
}

fn open_spool_exclusive(path: &Path) -> Result<File, Refusal> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            Refusal::new(
                "spool_open_refused",
                format!("open spool `{}` O_EXCL|O_NOFOLLOW: {e}", path.display()),
            )
        })
}

fn accept_with_timeout(
    listener: &UnixListener,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<UnixStream, String> {
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking on vsock listener: {e}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err("cancelled while awaiting guest Ready".to_owned());
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                return Ok(stream);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("timed out waiting for guest kata-vm-init vsock connect".to_owned());
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("accept vsock control stream: {e}")),
        }
    }
}

fn upload_work_dir(stream: &mut UnixStream, root: &Path, dir: &Path) -> Result<(), String> {
    let mut children: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("read_dir {}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|d| d.path()))
        .collect();
    children.sort();
    for path in children {
        let meta =
            fs::symlink_metadata(&path).map_err(|e| format!("lstat {}: {e}", path.display()))?;
        let rel = path
            .strip_prefix(root)
            .map_err(|e| format!("strip_prefix: {e}"))?
            .to_string_lossy()
            .to_string();
        if meta.file_type().is_dir() {
            write_frame(stream, &HostVsockFrame::WorkDir { path: rel })
                .map_err(|e| format!("write WorkDir: {e}"))?;
            upload_work_dir(stream, root, &path)?;
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&path)
                .map_err(|e| format!("readlink: {e}"))?
                .to_string_lossy()
                .to_string();
            write_frame(stream, &HostVsockFrame::WorkSymlink { path: rel, target })
                .map_err(|e| format!("write WorkSymlink: {e}"))?;
        } else if meta.file_type().is_file() {
            let size = meta.len();
            let mode = meta.mode() & 0o777;
            write_frame(
                stream,
                &HostVsockFrame::WorkFileBegin {
                    path: rel,
                    mode,
                    size,
                },
            )
            .map_err(|e| format!("write WorkFileBegin: {e}"))?;
            if size > 0 {
                let mut f =
                    File::open(&path).map_err(|e| format!("open {}: {e}", path.display()))?;
                let mut buf = vec![0u8; MAX_WORK_CHUNK_BYTES];
                loop {
                    let n = f
                        .read(&mut buf)
                        .map_err(|e| format!("read {}: {e}", path.display()))?;
                    if n == 0 {
                        break;
                    }
                    write_frame(
                        stream,
                        &HostVsockFrame::WorkFileChunk {
                            bytes: buf[..n].to_vec(),
                        },
                    )
                    .map_err(|e| format!("write WorkFileChunk: {e}"))?;
                }
            }
        }
    }
    Ok(())
}

/// Strictly validate a guest-supplied relative path under `stage_root`.
/// Refuses empty paths, absolute paths, `..`, `.`, and null bytes.
fn validate_guest_work_rel_path(stage_root: &Path, rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(format!("invalid guest /work relative path `{rel}`"));
    }
    let mut out = stage_root.to_path_buf();
    let mut depth = 0usize;
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => {
                out.push(seg);
                depth += 1;
            }
            _ => {
                return Err(format!(
                    "guest /work path `{rel}` contains forbidden component"
                ));
            }
        }
    }
    if depth == 0 {
        return Err(format!("guest /work path `{rel}` resolved to root"));
    }
    Ok(out)
}

/// Strictly validate a guest-supplied symlink target stays within `/work`
/// (rejects absolute targets and targets that escape above `/work`).
fn validate_guest_symlink_target(rel_link: &str, target: &str) -> Result<(), String> {
    if target.is_empty() || target.starts_with('/') || target.contains('\0') {
        return Err(format!(
            "refusing guest symlink `{rel_link}` -> `{target}` (absolute or empty target)"
        ));
    }
    let mut depth: isize = Path::new(rel_link)
        .parent()
        .map_or(0, |p| p.components().count().cast_signed());
    for comp in Path::new(target).components() {
        match comp {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(format!(
                        "refusing escaping guest symlink `{rel_link}` -> `{target}`"
                    ));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "refusing absolute guest symlink `{rel_link}` -> `{target}`"
                ));
            }
        }
    }
    Ok(())
}

fn receive_work_delta(
    stream: &mut UnixStream,
    stage_root: &Path,
    max_bytes: u64,
    max_entries: u64,
) -> Result<(u64, u64), String> {
    let mut entries = 0u64;
    let mut bytes_total = 0u64;
    let mut active_file: Option<(File, u64, u64)> = None;

    loop {
        let frame: GuestVsockFrame =
            read_frame(stream).map_err(|e| format!("read work delta frame: {e}"))?;
        match frame {
            GuestVsockFrame::WorkDeltaDir { path } => {
                if active_file.is_some() {
                    return Err("WorkDeltaDir arrived mid-file".to_owned());
                }
                entries = entries.saturating_add(1);
                if max_entries > 0 && entries > max_entries {
                    return Err(format!(
                        "guest /work entries {entries} exceeded limit {max_entries}"
                    ));
                }
                let full = validate_guest_work_rel_path(stage_root, &path)?;
                fs::create_dir_all(&full).map_err(|e| format!("mkdir {}: {e}", full.display()))?;
            }
            GuestVsockFrame::WorkDeltaFileBegin { path, mode, size } => {
                if active_file.is_some() {
                    return Err("WorkDeltaFileBegin arrived mid-file".to_owned());
                }
                entries = entries.saturating_add(1);
                if max_entries > 0 && entries > max_entries {
                    return Err(format!(
                        "guest /work entries {entries} exceeded limit {max_entries}"
                    ));
                }
                bytes_total = bytes_total.saturating_add(size);
                if max_bytes > 0 && bytes_total > max_bytes {
                    return Err(format!(
                        "guest /work bytes {bytes_total} exceeded limit {max_bytes}"
                    ));
                }
                let full = validate_guest_work_rel_path(stage_root, &path)?;
                if let Some(p) = full.parent() {
                    fs::create_dir_all(p).map_err(|e| format!("mkdir parent: {e}"))?;
                }
                let f = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .custom_flags(O_NOFOLLOW)
                    .open(&full)
                    .map_err(|e| format!("create staged file `{}`: {e}", full.display()))?;
                let _ = fs::set_permissions(&full, fs::Permissions::from_mode(mode & 0o777));
                if size > 0 {
                    active_file = Some((f, size, 0));
                }
            }
            GuestVsockFrame::WorkDeltaFileChunk { bytes } => {
                let Some((mut f, expected, mut written)) = active_file.take() else {
                    return Err("WorkDeltaFileChunk without WorkDeltaFileBegin".to_owned());
                };
                f.write_all(&bytes)
                    .map_err(|e| format!("write staged delta chunk: {e}"))?;
                written = written.saturating_add(bytes.len() as u64);
                if written > expected {
                    return Err(format!(
                        "guest /work file chunk overflow: {written} > {expected}"
                    ));
                }
                if written < expected {
                    active_file = Some((f, expected, written));
                }
            }
            GuestVsockFrame::WorkDeltaSymlink { path, target } => {
                if active_file.is_some() {
                    return Err("WorkDeltaSymlink arrived mid-file".to_owned());
                }
                entries = entries.saturating_add(1);
                if max_entries > 0 && entries > max_entries {
                    return Err(format!(
                        "guest /work entries {entries} exceeded limit {max_entries}"
                    ));
                }
                let full = validate_guest_work_rel_path(stage_root, &path)?;
                validate_guest_symlink_target(&path, &target)?;
                if let Some(p) = full.parent() {
                    fs::create_dir_all(p).map_err(|e| format!("mkdir parent: {e}"))?;
                }
                symlink(&target, &full).map_err(|e| format!("create staged symlink: {e}"))?;
            }
            GuestVsockFrame::WorkDeltaDone { .. } => {
                if active_file.is_some() {
                    return Err("incomplete guest /work file at WorkDeltaDone".to_owned());
                }
                return Ok((entries, bytes_total));
            }
            other => {
                return Err(format!("unexpected frame during work delta: {other:?}"));
            }
        }
    }
}

fn replace_directory_contents(dst: &Path, staged: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(dst)? {
        let entry = entry?;
        let p = entry.path();
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(&p)?;
        } else {
            fs::remove_file(&p)?;
        }
    }
    for entry in fs::read_dir(staged)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if fs::rename(&from, &to).is_err() {
            copy_tree_preserving_links(&from, &to)?;
        }
    }
    let _ = fs::remove_dir_all(staged);
    Ok(())
}

fn copy_userspace(mut src: impl Read, mut dst: impl Write) {
    // Explicit userspace read/write loop rather than `std::io::copy`:
    // on Linux, `std::io::copy` specializes UnixStream <-> FIFO into `splice(2)`,
    // which holds the destination FIFO's `pipe->mutex` across a blocking socket
    // read and deadlocks any concurrent FIFO reader (even with O_NONBLOCK).
    let mut buf = [0u8; 16 * 1024];
    loop {
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if dst.write_all(&buf[..n]).is_err() {
                    break;
                }
                let _ = dst.flush();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

struct VsockDirGuard(Option<PathBuf>);

impl Drop for VsockDirGuard {
    fn drop(&mut self) {
        if let Some(ref dir) = self.0 {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

/// RAII stop-flag guard so vsock proxy/relay accept loops always terminate on
/// every normal exit, refusal, or early error return.
struct StopFlagGuard(Arc<AtomicBool>);

impl StopFlagGuard {
    fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0)
    }

    fn flag_ref(&self) -> &Arc<AtomicBool> {
        &self.0
    }
}

impl Drop for StopFlagGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn prepare_vsock_base(state_root: &Path) -> Result<(PathBuf, VsockDirGuard), Refusal> {
    let direct = state_root.join("v.sock");
    let probe_len = format!("{}_{}", direct.display(), VSOCK_PORT_BUILD_CACHE).len();
    if probe_len < 96 {
        return Ok((direct, VsockDirGuard(None)));
    }
    let short_dir = PathBuf::from(format!("/tmp/kfc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&short_dir);
    fs::create_dir(&short_dir).map_err(|e| {
        Refusal::new(
            "vsock_dir_io",
            format!("create short vsock dir `{}`: {e}", short_dir.display()),
        )
    })?;
    fs::set_permissions(&short_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
        let _ = fs::remove_dir_all(&short_dir);
        Refusal::new(
            "vsock_dir_io",
            format!("chmod 0700 `{}`: {e}", short_dir.display()),
        )
    })?;
    Ok((short_dir.join("v.sock"), VsockDirGuard(Some(short_dir))))
}

const fn libc_o_nonblock() -> i32 {
    0o4000
}

fn spawn_toolhost_bridge(
    listener: UnixListener,
    stdin_fifo: PathBuf,
    fifo_out: File,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let Ok((vsock, _)) = listener.accept() else {
            return;
        };
        let Ok(vsock_read) = vsock.try_clone() else {
            return;
        };
        let vsock_write = vsock;

        let _t_in = thread::spawn(move || {
            if let Ok(fifo_in) = File::open(&stdin_fifo) {
                copy_userspace(fifo_in, &vsock_write);
                let _ = vsock_write.shutdown(std::net::Shutdown::Write);
            }
        });
        copy_userspace(vsock_read, fifo_out);
    })
}

/// Hard concurrency cap for guest -> worker `build_cache` vsock port `5003`
/// relayed connections so untrusted guest code cannot FD- or thread-exhaust
/// `kata-provider-firecracker`.
const MAX_BUILD_CACHE_RELAY_CONNS: usize = 64;

/// RAII concurrency slot released automatically when a relayed connection ends.
struct RelayConnGuard {
    active: Arc<AtomicUsize>,
}

impl RelayConnGuard {
    fn try_acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < limit).then_some(cur + 1)
            })
            .ok()
            .map(|_| Self {
                active: Arc::clone(active),
            })
    }
}

impl Drop for RelayConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Connect to a host Unix domain socket safely even when `path` exceeds Linux's
/// 108-byte `sockaddr_un.sun_path` (`SUN_LEN`) ceiling, using an `O_PATH`
/// parent directory descriptor and `/proc/self/fd/<fd>/<name>`.
///
/// Refuses symlinks and non-socket targets fail-closed (`symlink_metadata` +
/// `statat(..., AT_SYMLINK_NOFOLLOW)`).
fn connect_unix_long_path(path: &Path) -> io::Result<UnixStream> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing symlink or non-socket build_cache UDS `{}`",
                path.display()
            ),
        ));
    }
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unix socket path `{}` has no parent", path.display()),
        )
    })?;
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unix socket path `{}` has no file name", path.display()),
        )
    })?;
    let dir_fd = rustix::fs::open(
        parent,
        rustix::fs::OFlags::PATH
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let st = rustix::fs::statat(&dir_fd, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map_err(io::Error::from)?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::Socket {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing symlink or non-socket build_cache UDS `{}`",
                path.display()
            ),
        ));
    }
    let short_path = PathBuf::from(format!("/proc/self/fd/{}", dir_fd.as_raw_fd())).join(name);
    UnixStream::connect(&short_path)
}

/// Host-side stream relay bridging Firecracker's vsock port `5003`
/// (`<vsock_base>_5003`) directly to `kata-worker`'s per-capsule
/// `BuildCacheProxy` Unix socket (ADR 0006 + ADR 0007).
///
/// Zero cache storage, credentials, or HTTP policy live inside
/// `kata-provider-firecracker`; every request is enforced by `kata-worker`.
fn spawn_build_cache_vsock_relay(
    listener: UnixListener,
    target_uds: PathBuf,
    stop: Arc<AtomicBool>,
) {
    spawn_build_cache_vsock_relay_with_limit(
        listener,
        target_uds,
        stop,
        MAX_BUILD_CACHE_RELAY_CONNS,
    );
}

fn spawn_build_cache_vsock_relay_with_limit(
    listener: UnixListener,
    target_uds: PathBuf,
    stop: Arc<AtomicBool>,
    max_conns: usize,
) {
    let _ = listener.set_nonblocking(true);
    let target = Arc::new(target_uds);
    let active = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((client, _)) => {
                    let Some(slot_guard) = RelayConnGuard::try_acquire(&active, max_conns) else {
                        let _ = client.shutdown(std::net::Shutdown::Both);
                        drop(client);
                        continue;
                    };
                    let _ = client.set_nonblocking(false);
                    let target_path = Arc::clone(&target);
                    thread::spawn(move || {
                        let _guard = slot_guard;
                        let Ok(upstream) = connect_unix_long_path(&target_path) else {
                            let _ = client.shutdown(std::net::Shutdown::Both);
                            return;
                        };
                        bridge_unix_streams(client, upstream);
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
}

fn bridge_unix_streams(a: UnixStream, b: UnixStream) {
    let (Ok(mut a_r), Ok(mut b_w)) = (a.try_clone(), b.try_clone()) else {
        return;
    };
    let mut b_r = b;
    let mut a_w = a;
    let t = thread::spawn(move || {
        let _ = io::copy(&mut a_r, &mut b_w);
        let _ = b_w.flush();
        let _ = b_w.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut b_r, &mut a_w);
    let _ = a_w.flush();
    let _ = a_w.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

/// Host-side L7 HTTP/HTTPS CONNECT allowlist proxy bound to Firecracker's
/// vsock port `5002` (ADR 0006 §4). Refuses every target `host:port` not
/// explicitly listed in `egress_allow` with `HTTP/1.1 403 Forbidden`.
fn spawn_l7_egress_proxy(listener: UnixListener, allowed: BTreeSet<String>, stop: Arc<AtomicBool>) {
    let _ = listener.set_nonblocking(true);
    let allowed = Arc::new(allowed);
    thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let allow = Arc::clone(&allowed);
                    thread::spawn(move || {
                        let _ = handle_l7_proxy_conn(stream, &allow);
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
}

fn handle_l7_proxy_conn(mut client: UnixStream, allowed: &BTreeSet<String>) -> io::Result<()> {
    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        headers.push(line);
    }

    let Some(parsed) = parse_l7_proxy_target(&request_line) else {
        client.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")?;
        return Ok(());
    };

    if !allowed.contains(&parsed.authority_lower) {
        let body = format!(
            "kata microvm egress refused: `{}` is not in egress_allow\n",
            parsed.authority_lower
        );
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        client.write_all(resp.as_bytes())?;
        client.flush()?;
        let _ = client.shutdown(std::net::Shutdown::Write);
        return Ok(());
    }

    let Ok(mut upstream) = TcpStream::connect(&parsed.authority_lower) else {
        client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")?;
        let _ = client.shutdown(std::net::Shutdown::Write);
        return Ok(());
    };

    if parsed.is_connect {
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        client.flush()?;
    } else {
        let forward_line = format!("{} {} {}\r\n", parsed.method, parsed.path, parsed.version);
        upstream.write_all(forward_line.as_bytes())?;
        for h in &headers {
            if !h.to_ascii_lowercase().starts_with("proxy-connection:") {
                upstream.write_all(h.as_bytes())?;
            }
        }
        upstream.write_all(b"Connection: close\r\n\r\n")?;
        upstream.flush()?;
    }

    let mut up_r = upstream.try_clone()?;
    let mut cl_w = client.try_clone()?;
    let t = thread::spawn(move || {
        let _ = io::copy(&mut up_r, &mut cl_w);
        let _ = cl_w.flush();
        let _ = cl_w.shutdown(std::net::Shutdown::Write);
    });
    let _ = io::copy(&mut reader, &mut upstream);
    let _ = upstream.flush();
    let _ = upstream.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedProxyTarget {
    is_connect: bool,
    method: String,
    authority_lower: String,
    path: String,
    version: String,
}

fn parse_l7_proxy_target(request_line: &str) -> Option<ParsedProxyTarget> {
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?;
    let version = parts.next()?.to_owned();
    if method.eq_ignore_ascii_case("CONNECT") {
        let authority_lower = target.to_ascii_lowercase();
        let (host, port) = authority_lower.rsplit_once(':')?;
        if host.is_empty() || port.parse::<u16>().is_err() {
            return None;
        }
        return Some(ParsedProxyTarget {
            is_connect: true,
            method,
            authority_lower,
            path: String::new(),
            version,
        });
    }
    let rest = target.strip_prefix("http://")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let authority_lower = if host_port.contains(':') {
        host_port.to_ascii_lowercase()
    } else {
        format!("{}:80", host_port.to_ascii_lowercase())
    };
    let (host, port) = authority_lower.rsplit_once(':')?;
    if host.is_empty() || port.parse::<u16>().is_err() {
        return None;
    }
    Some(ParsedProxyTarget {
        is_connect: false,
        method,
        authority_lower,
        path: path.to_owned(),
        version,
    })
}

fn spawn_stdin_lease_watcher(
    lease_deadline_ns: Arc<AtomicU64>,
    cancel_flag: Arc<AtomicBool>,
    vmm: Arc<Mutex<Option<Child>>>,
) {
    thread::spawn(move || {
        let mut stdin = io::stdin();
        loop {
            match read_frame::<_, VmSupervisorFrame>(&mut stdin) {
                Ok(VmSupervisorFrame::LeaseUntil {
                    lease_until_boottime_ns,
                }) => {
                    lease_deadline_ns.fetch_max(lease_until_boottime_ns, Ordering::SeqCst);
                }
                Ok(_) => {}
                Err(_) => {
                    cancel_flag.store(true, Ordering::SeqCst);
                    kill_vmm(&vmm);
                    break;
                }
            }
        }
    });
}

fn spawn_lease_enforcer(
    lease_deadline_ns: Arc<AtomicU64>,
    cancel_flag: Arc<AtomicBool>,
    vmm: Arc<Mutex<Option<Child>>>,
) {
    thread::spawn(move || {
        while !cancel_flag.load(Ordering::SeqCst) {
            let deadline = lease_deadline_ns.load(Ordering::SeqCst);
            if deadline > 0 && current_boottime_ns() >= deadline {
                cancel_flag.store(true, Ordering::SeqCst);
                kill_vmm(&vmm);
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
    });
}

fn kill_vmm(vmm: &Arc<Mutex<Option<Child>>>) {
    if let Ok(mut guard) = vmm.lock()
        && let Some(ref mut child) = *guard
    {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn wait_or_kill_vmm(vmm: &Arc<Mutex<Option<Child>>>, grace: Duration) {
    let deadline = Instant::now() + grace;
    loop {
        if let Ok(mut guard) = vmm.lock() {
            let Some(ref mut child) = *guard else { return };
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return;
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(15));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l7_proxy_target_parser_handles_connect_and_http_and_refuses_malformed() {
        assert_eq!(
            parse_l7_proxy_target("CONNECT api.anthropic.com:443 HTTP/1.1\r\n"),
            Some(ParsedProxyTarget {
                is_connect: true,
                method: "CONNECT".into(),
                authority_lower: "api.anthropic.com:443".into(),
                path: String::new(),
                version: "HTTP/1.1".into(),
            })
        );
        assert_eq!(
            parse_l7_proxy_target("GET http://127.0.0.1:9999/health HTTP/1.1\r\n"),
            Some(ParsedProxyTarget {
                is_connect: false,
                method: "GET".into(),
                authority_lower: "127.0.0.1:9999".into(),
                path: "/health".into(),
                version: "HTTP/1.1".into(),
            })
        );
        assert_eq!(
            parse_l7_proxy_target("GET http://example.com/a HTTP/1.1\r\n")
                .unwrap()
                .authority_lower,
            "example.com:80"
        );
        assert!(parse_l7_proxy_target("CONNECT no-port HTTP/1.1\r\n").is_none());
        assert!(parse_l7_proxy_target("GET /relative HTTP/1.1\r\n").is_none());
    }

    #[test]
    fn guest_work_path_and_symlink_validators_refuse_escapes() {
        let root = Path::new("/tmp/stage");
        assert!(validate_guest_work_rel_path(root, "src/main.rs").is_ok());
        assert!(validate_guest_work_rel_path(root, "../escape").is_err());
        assert!(validate_guest_work_rel_path(root, "/etc/passwd").is_err());
        assert!(validate_guest_work_rel_path(root, "").is_err());

        assert!(validate_guest_symlink_target("a/b", "../c").is_ok());
        assert!(validate_guest_symlink_target("a/b", "../../escape").is_err());
        assert!(validate_guest_symlink_target("a/b", "/etc/shadow").is_err());
    }

    #[test]
    fn build_cache_vsock_relay_forwards_over_long_unix_socket_path() {
        let dir = tempfile::tempdir().unwrap();
        // Construct a >115-byte target Unix socket path to exercise `O_PATH` connect.
        let deep = dir
            .path()
            .join("very-long-attempt-directory-segment-0123456789")
            .join("second-long-nested-segment-0123456789abcdef")
            .join("third-segment");
        fs::create_dir_all(&deep).unwrap();
        let target_sock = deep.join("build-cache.sock");
        assert!(target_sock.as_os_str().as_encoded_bytes().len() > 110);

        // Bind target via O_PATH `/proc/self/fd/<fd>/build-cache.sock`.
        let dir_fd = rustix::fs::open(
            &deep,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let bind_short =
            PathBuf::from(format!("/proc/self/fd/{}", dir_fd.as_raw_fd())).join("build-cache.sock");
        let upstream_listener = UnixListener::bind(&bind_short).unwrap();
        drop(dir_fd);

        let vsock_path = dir.path().join("v.sock_5003");
        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let stop = StopFlagGuard::new();
        spawn_build_cache_vsock_relay(vsock_listener, target_sock, stop.flag());

        let upstream = thread::spawn(move || {
            let (mut conn, _) = upstream_listener.accept().unwrap();
            let mut req = [0u8; 4];
            conn.read_exact(&mut req).unwrap();
            assert_eq!(&req, b"PING");
            conn.write_all(b"PONG").unwrap();
            conn.flush().unwrap();
            let _ = conn.shutdown(std::net::Shutdown::Write);
        });

        let mut client = UnixStream::connect(&vsock_path).unwrap();
        client.write_all(b"PING").unwrap();
        client.flush().unwrap();
        let _ = client.shutdown(std::net::Shutdown::Write);
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).unwrap();
        assert_eq!(resp, b"PONG");
        upstream.join().unwrap();
    }

    #[test]
    fn connect_unix_long_path_refuses_symlinks_and_non_sockets() {
        let dir = tempfile::tempdir().unwrap();
        let real_sock = dir.path().join("real.sock");
        let _listener = UnixListener::bind(&real_sock).unwrap();

        let link_sock = dir.path().join("link.sock");
        symlink(&real_sock, &link_sock).unwrap();
        let err = connect_unix_long_path(&link_sock)
            .expect_err("connect_unix_long_path MUST refuse symlink UDS targets");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let reg_file = dir.path().join("not-a-sock");
        fs::write(&reg_file, b"hello").unwrap();
        let err2 = connect_unix_long_path(&reg_file)
            .expect_err("connect_unix_long_path MUST refuse regular files");
        assert_eq!(err2.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn build_cache_vsock_relay_caps_concurrent_connections_and_reclaims_slots() {
        let dir = tempfile::tempdir().unwrap();
        let target_sock = dir.path().join("target.sock");
        let upstream_listener = UnixListener::bind(&target_sock).unwrap();

        let vsock_path = dir.path().join("v.sock_5003");
        let vsock_listener = UnixListener::bind(&vsock_path).unwrap();
        let stop = StopFlagGuard::new();
        spawn_build_cache_vsock_relay_with_limit(vsock_listener, target_sock, stop.flag(), 2);

        // Upstream accepts 2 held connections sequentially (so `c1` is deterministically
        // bound to `hold1` and `c2` to `hold2` regardless of relay thread scheduling),
        // then responds to a 3rd after slot release.
        let upstream = thread::spawn(move || {
            let (mut c1, _) = upstream_listener.accept().unwrap();
            let mut b1 = [0u8; 1];
            c1.read_exact(&mut b1).unwrap();
            assert_eq!(&b1, b"a");
            c1.write_all(b"1").unwrap();

            let (mut c2, _) = upstream_listener.accept().unwrap();
            let mut b2 = [0u8; 1];
            c2.read_exact(&mut b2).unwrap();
            assert_eq!(&b2, b"b");
            c2.write_all(b"2").unwrap();

            // Hold c1 & c2 open until client closes c1 (`hold1`).
            let mut drain = [0u8; 8];
            let _ = c1.read(&mut drain);
            drop(c1);
            // Slot freed -> 4th client reaches upstream!
            let (mut c3, _) = upstream_listener.accept().unwrap();
            let mut req = [0u8; 2];
            c3.read_exact(&mut req).unwrap();
            assert_eq!(&req, b"OK");
            c3.write_all(b"GO").unwrap();
            let _ = c3.shutdown(std::net::Shutdown::Write);
            drop(c2);
        });

        let mut hold1 = UnixStream::connect(&vsock_path).unwrap();
        hold1.write_all(b"a").unwrap();
        let mut ack1 = [0u8; 1];
        hold1.read_exact(&mut ack1).unwrap();
        assert_eq!(&ack1, b"1");

        let mut hold2 = UnixStream::connect(&vsock_path).unwrap();
        hold2.write_all(b"b").unwrap();
        let mut ack2 = [0u8; 1];
        hold2.read_exact(&mut ack2).unwrap();
        assert_eq!(&ack2, b"2");

        // 3rd simultaneous connection exceeds max_conns=2 and MUST be closed immediately!
        let mut overflow = UnixStream::connect(&vsock_path).unwrap();
        overflow
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 8];
        let n = overflow.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "overflow connection must receive immediate EOF/close");
        drop(overflow);

        // Close hold1 -> slot is reclaimed -> new connection succeeds!
        let _ = hold1.shutdown(std::net::Shutdown::Both);
        drop(hold1);
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut reply = Vec::new();
        while Instant::now() < deadline {
            let mut recovered = UnixStream::connect(&vsock_path).unwrap();
            recovered
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            if recovered.write_all(b"OK").is_ok() {
                let _ = recovered.shutdown(std::net::Shutdown::Write);
                reply.clear();
                let _ = recovered.read_to_end(&mut reply);
                if reply == b"GO" {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(reply, b"GO");

        drop(hold2);
        upstream.join().unwrap();
    }
}
