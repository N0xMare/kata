//! `kata-vm-init` — minimal static musl guest PID 1 for Firecracker microVMs
//! (ADR 0006).
//!
//! Responsibilities:
//! 1. Mount kernel pseudo-filesystems (`/proc`, `/sys`, `/dev`, `/dev/pts`, `/tmp`).
//! 2. Connect over `AF_VSOCK` to the host (`VMADDR_CID_HOST`, port `5000`) and
//!    announce `GuestVsockFrame::Ready { kernel_release }`.
//! 3. Mount a size-bounded `tmpfs` at `/work`, bring up guest loopback (`lo`,
//!    `127.0.0.1/8`) unconditionally via `NETLINK_ROUTE`, and optionally start
//!    the L7 loopback-to-vsock egress relay (`127.0.0.1:18080` -> host vsock
//!    port `5002`).
//! 4. Receive materialized `/work` input files over strict length-prefixed
//!    vsock frames (zero host-side ext4 mount or parser).
//! 5. Run either a one-shot shell stage (capturing stdout/stderr up to the
//!    combined byte cap) or an interactive `/.kata/kata-toolhost` session
//!    bridged byte-for-byte over vsock port `5001`.
//! 6. Kill and reap every non-PID-1 guest process so `/work` is quiescent,
//!    stream the post-run `/work` tree back over vsock, await `AckShutdown`,
//!    and trigger `reboot(LINUX_REBOOT_CMD_RESTART)` so Firecracker exits `0`.

// The workspace `deny(unsafe_code)` applies rather than `#![forbid(unsafe_code)]`
// solely for two audited Linux operations:
// 1. The `RNDRESEEDCRNG` (`_IO('R', 0x07)`) no-argument ioctl on `/dev/urandom`
//    in `reseed_guest_entropy`, forcing an immediate kernel ChaCha20 CRNG reseed
//    after warm snapshot restore (ADR 0006 §7).
// 2. `CommandExt::pre_exec` in `install_stage_cap_drop`, dropping every Linux
//    capability (bounding, ambient, securebits, effective, permitted, inheritable)
//    and setting `PR_SET_NO_NEW_PRIVS` via raw async-signal-safe syscalls before
//    execing stage/toolhost children so `PR_SET_DUMPABLE=0` cannot be bypassed
//    by `CAP_SYS_PTRACE` inside the guest. No other `unsafe` block exists.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("kata-vm-init is Linux-only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(err) = linux_vm_init::run() {
        eprintln!("kata-vm-init fatal: {err}");
    }
    linux_vm_init::clean_reboot();
}

#[cfg(target_os = "linux")]
mod linux_vm_init {
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
    use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
    use std::path::{Component, Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use kata_firecracker_protocol::{
        GuestVsockFrame, HostVsockFrame, MAX_WORK_CHUNK_BYTES, VSOCK_PORT_BUILD_CACHE,
        VSOCK_PORT_CONTROL, VSOCK_PORT_EGRESS, VSOCK_PORT_TOOLHOST, read_frame, write_frame,
    };
    use rustix::mount::{MountFlags, mount};
    use rustix::process::{Pid, Signal, WaitOptions, kill_process, wait};
    use rustix::system::{RebootCommand, reboot};
    use rustix::thread::{
        CapabilitiesSecureBits, CapabilitySet, CapabilitySets, clear_ambient_capability_set,
        remove_capability_from_bounding_set, set_capabilities, set_capabilities_secure_bits,
        set_no_new_privs,
    };
    use vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockAddr, VsockListener, VsockStream};

    const GUEST_EGRESS_LISTEN: &str = "127.0.0.1:18080";
    const GUEST_BUILD_CACHE_LISTEN: &str = "127.0.0.1:19201";
    const GUEST_TOOLHOST_PATH: &str = "/.kata/kata-toolhost";
    /// Linux `uapi/linux/random.h` `_IO('R', 0x07)` — forces immediate kernel CRNG reseed.
    const RNDRESEEDCRNG: rustix::ioctl::Opcode = 0x5207;

    pub fn clean_reboot() {
        let _ = reboot(RebootCommand::Restart);
        thread::sleep(Duration::from_secs(1));
    }

    pub fn run() -> Result<(), String> {
        mount_base_filesystems()?;

        let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_else(|_| "unknown".to_owned())
            .trim()
            .to_owned();

        let stream = connect_vsock_with_retry(VSOCK_PORT_CONTROL, Duration::from_secs(5))?;
        let mut reader = stream
            .try_clone()
            .map_err(|e| format!("clone control vsock stream: {e}"))?;
        let mut writer = Arc::new(Mutex::new(stream));

        send_guest(&writer, &GuestVsockFrame::Ready { kernel_release })?;

        let first_frame = read_frame::<_, HostVsockFrame>(&mut reader)
            .map_err(|e| format!("read initial host control frame: {e}"))?;

        let (
            work_tmpfs_mib,
            egress_enabled,
            build_cache_enabled,
            ssl_cert_file,
            entropy_seed_hex,
            host_realtime_unix_ns,
            from_snapshot,
        ) = match first_frame {
            HostVsockFrame::Configure {
                work_tmpfs_mib,
                egress_enabled,
                build_cache_enabled,
                mount_nix_store_vdb,
                sh_path,
                busybox_path,
                env_path,
                ssl_cert_file,
                entropy_seed_hex,
                host_realtime_unix_ns,
            } => {
                if mount_nix_store_vdb {
                    mount_nix_store_erofs()?;
                }
                install_guest_bin_shims(
                    sh_path.as_deref(),
                    busybox_path.as_deref(),
                    env_path.as_deref(),
                )?;
                bring_loopback_up()?;
                (
                    work_tmpfs_mib.max(16),
                    egress_enabled,
                    build_cache_enabled,
                    ssl_cert_file,
                    entropy_seed_hex,
                    host_realtime_unix_ns,
                    false,
                )
            }
            HostVsockFrame::PrepareSnapshot {
                mount_nix_store_vdb,
                sh_path,
                busybox_path,
                env_path,
                ssl_cert_file: snap_ssl_cert_file,
            } => {
                if mount_nix_store_vdb {
                    mount_nix_store_erofs()?;
                }
                install_guest_bin_shims(
                    sh_path.as_deref(),
                    busybox_path.as_deref(),
                    env_path.as_deref(),
                )?;
                bring_loopback_up()?;

                // Bind the post-restore control listener BEFORE acknowledging
                // `SnapshotReady` so every clone restored from this snapshot is
                // already parked inside kernel `accept()` with zero polling delay.
                let listener = bind_vsock_control_listener()?;
                send_guest(&writer, &GuestVsockFrame::SnapshotReady)?;

                // Close the capture control connection so the capture host sees
                // deterministic EOF before pausing the VM and dumping `vmstate.bin`.
                drop(reader);
                drop(writer);

                // --- SNAPSHOT PAUSE & CAPTURE OCCURS HERE ---
                // Every clone resumes cleanly here and accepts its own fresh
                // per-attempt host control stream via `vsock_override`.
                let restored_stream = accept_post_restore_control(listener)?;
                reader = restored_stream
                    .try_clone()
                    .map_err(|e| format!("clone restored control vsock stream: {e}"))?;
                writer = Arc::new(Mutex::new(restored_stream));

                match read_frame::<_, HostVsockFrame>(&mut reader)
                    .map_err(|e| format!("read post-restore Configure: {e}"))?
                {
                    HostVsockFrame::Configure {
                        work_tmpfs_mib,
                        egress_enabled,
                        build_cache_enabled,
                        ssl_cert_file,
                        entropy_seed_hex,
                        host_realtime_unix_ns,
                        ..
                    } => (
                        work_tmpfs_mib.max(16),
                        egress_enabled,
                        build_cache_enabled,
                        ssl_cert_file.or(snap_ssl_cert_file),
                        entropy_seed_hex,
                        host_realtime_unix_ns,
                        true,
                    ),
                    other => {
                        let msg = format!("expected post-restore Configure, got {other:?}");
                        let _ = send_guest(
                            &writer,
                            &GuestVsockFrame::Error {
                                message: msg.clone(),
                            },
                        );
                        return Err(msg);
                    }
                }
            }
            other => {
                let msg = format!("expected Configure or PrepareSnapshot frame, got {other:?}");
                let _ = send_guest(
                    &writer,
                    &GuestVsockFrame::Error {
                        message: msg.clone(),
                    },
                );
                return Err(msg);
            }
        };

        if from_snapshot {
            let Some(ref seed_hex) = entropy_seed_hex else {
                let msg = "post-snapshot Configure missing required entropy_seed_hex".to_owned();
                let _ = send_guest(
                    &writer,
                    &GuestVsockFrame::Error {
                        message: msg.clone(),
                    },
                );
                return Err(msg);
            };
            if let Err(err) = reseed_guest_entropy(seed_hex) {
                let _ = send_guest(
                    &writer,
                    &GuestVsockFrame::Error {
                        message: err.clone(),
                    },
                );
                return Err(err);
            }

            let Some(unix_ns) = host_realtime_unix_ns else {
                let msg =
                    "post-snapshot Configure missing required host_realtime_unix_ns".to_owned();
                let _ = send_guest(
                    &writer,
                    &GuestVsockFrame::Error {
                        message: msg.clone(),
                    },
                );
                return Err(msg);
            };
            if let Err(err) = sync_guest_realtime_clock(unix_ns) {
                let _ = send_guest(
                    &writer,
                    &GuestVsockFrame::Error {
                        message: err.clone(),
                    },
                );
                return Err(err);
            }
        }

        mount_work_tmpfs(work_tmpfs_mib)?;
        if egress_enabled {
            start_loopback_egress_relay()?;
        }
        if build_cache_enabled {
            start_loopback_build_cache_relay()?;
        }
        send_guest(&writer, &GuestVsockFrame::Configured)?;

        // Receive input `/work` tree until `RunShell` or `RunToolhost`.
        let stage_cmd = receive_work_and_launch(&mut reader)?;

        let (exit_code, signal, capture_exceeded) = match stage_cmd {
            StageCommand::Shell {
                argv,
                env,
                cwd,
                capture_limit_bytes,
            } => run_shell_stage(
                &writer,
                argv,
                env,
                cwd,
                capture_limit_bytes,
                egress_enabled,
                ssl_cert_file.as_deref(),
            )?,
            StageCommand::Toolhost { env, cwd } => {
                run_toolhost_stage(&writer, env, cwd, egress_enabled, ssl_cert_file.as_deref())?
            }
        };

        // Kill and reap all non-PID-1 guest processes so `/work` is quiescent.
        kill_and_reap_all_descendants();

        send_guest(
            &writer,
            &GuestVsockFrame::StageExited {
                exit_code,
                signal,
                capture_exceeded,
            },
        )?;

        // Stream post-run `/work` contents, then `/out` contents, deterministically back to the host.
        stream_work_delta(&writer, Path::new("/work"))?;
        stream_work_delta(&writer, Path::new("/out"))?;

        // Wait for host AckShutdown before restarting/exiting the microVM.
        match read_frame::<_, HostVsockFrame>(&mut reader)
            .map_err(|e| format!("read AckShutdown: {e}"))?
        {
            HostVsockFrame::AckShutdown => Ok(()),
            other => Err(format!("expected AckShutdown, got {other:?}")),
        }
    }

    enum StageCommand {
        Shell {
            argv: Vec<String>,
            env: Vec<(String, String)>,
            cwd: String,
            capture_limit_bytes: u64,
        },
        Toolhost {
            env: Vec<(String, String)>,
            cwd: String,
        },
    }

    fn send_guest(writer: &Arc<Mutex<VsockStream>>, frame: &GuestVsockFrame) -> Result<(), String> {
        let mut guard = writer
            .lock()
            .map_err(|_| "vsock writer mutex poisoned".to_owned())?;
        write_frame(&mut *guard, frame).map_err(|e| format!("write vsock frame: {e}"))
    }

    fn mount_base_filesystems() -> Result<(), String> {
        use std::ffi::CStr;
        let specs: &[(&str, &str, &str, Option<&CStr>)] = &[
            ("proc", "/proc", "proc", None),
            ("sysfs", "/sys", "sysfs", None),
            ("devtmpfs", "/dev", "devtmpfs", None),
            ("devpts", "/dev/pts", "devpts", None),
            ("tmpfs", "/tmp", "tmpfs", Some(c"mode=1777")),
            ("tmpfs", "/out", "tmpfs", Some(c"size=16m,mode=0755")),
        ];
        for &(source, target, fstype, data) in specs {
            let _ = fs::create_dir_all(target);
            match mount(source, target, fstype, MountFlags::empty(), data) {
                Ok(()) => {}
                Err(err) if err == rustix::io::Errno::BUSY => {}
                Err(err) => {
                    return Err(format!("mount {fstype} on {target} failed: {err}"));
                }
            }
        }
        Ok(())
    }

    fn mount_nix_store_erofs() -> Result<(), String> {
        let _ = fs::create_dir_all("/nix/store");
        mount(
            "/dev/vdb",
            "/nix/store",
            "erofs",
            MountFlags::RDONLY | MountFlags::NOATIME,
            None,
        )
        .map_err(|err| format!("mount /dev/vdb erofs on /nix/store failed: {err}"))
    }

    fn install_guest_bin_shims(
        sh_path: Option<&str>,
        busybox_path: Option<&str>,
        env_path: Option<&str>,
    ) -> Result<(), String> {
        // Mount tiny writable tmpfs overlays at `/bin` and `/usr/bin` so the
        // runtime `/dev/vda` rootfs stays completely environment-independent
        // while `/bin/sh`, `/bin/busybox`, and `#!/usr/bin/env` shebangs work.
        for dir in ["/bin", "/usr/bin"] {
            let _ = fs::create_dir_all(dir);
            mount(
                "tmpfs",
                dir,
                "tmpfs",
                MountFlags::empty(),
                Some(c"size=1m,mode=0755"),
            )
            .map_err(|err| format!("mount tmpfs on {dir} failed: {err}"))?;
        }
        if let Some(target) = sh_path {
            symlink(target, "/bin/sh").map_err(|e| format!("symlink /bin/sh -> {target}: {e}"))?;
        }
        if let Some(target) = busybox_path {
            symlink(target, "/bin/busybox")
                .map_err(|e| format!("symlink /bin/busybox -> {target}: {e}"))?;
        }
        if let Some(target) = env_path {
            symlink(target, "/usr/bin/env")
                .map_err(|e| format!("symlink /usr/bin/env -> {target}: {e}"))?;
        }
        Ok(())
    }

    fn mount_work_tmpfs(size_mib: u32) -> Result<(), String> {
        let _ = fs::create_dir_all("/work");
        let opts = std::ffi::CString::new(format!("size={size_mib}m,mode=0755"))
            .map_err(|e| format!("invalid tmpfs options: {e}"))?;
        mount(
            "tmpfs",
            "/work",
            "tmpfs",
            MountFlags::empty(),
            Some(opts.as_c_str()),
        )
        .map_err(|err| format!("mount /work tmpfs ({opts:?}): {err}"))
    }

    fn bind_vsock_control_listener() -> Result<VsockListener, String> {
        let addr = VsockAddr::new(VMADDR_CID_ANY, VSOCK_PORT_CONTROL);
        VsockListener::bind(&addr)
            .map_err(|e| format!("bind vsock control listener port {VSOCK_PORT_CONTROL}: {e}"))
    }

    fn accept_post_restore_control(mut listener: VsockListener) -> Result<VsockStream, String> {
        for attempt in 0..8 {
            match listener.accept() {
                Ok((stream, _peer)) => return Ok(stream),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) if attempt < 7 => {
                    drop(listener);
                    listener = bind_vsock_control_listener()?;
                }
                Err(err) => {
                    return Err(format!(
                        "accept post-restore vsock control connection: {err}"
                    ));
                }
            }
        }
        Err("exhausted retries accepting post-restore vsock control connection".to_owned())
    }

    fn decode_hex_seed(seed_hex: &str) -> Result<Vec<u8>, String> {
        let bytes = seed_hex.as_bytes();
        if bytes.len() < 64 || !bytes.len().is_multiple_of(2) {
            return Err(format!(
                "entropy_seed_hex must be an even hex string of at least 64 chars (32 bytes), got {} chars",
                bytes.len()
            ));
        }
        let mut out = Vec::with_capacity(bytes.len() / 2);
        let (chunks, _) = bytes.as_chunks::<2>();
        for chunk in chunks {
            let hi = hex_nibble(chunk[0])?;
            let lo = hex_nibble(chunk[1])?;
            out.push((hi << 4) | lo);
        }
        Ok(out)
    }

    fn hex_nibble(b: u8) -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("invalid hex byte 0x{b:02x} in entropy_seed_hex")),
        }
    }

    /// Mix the fresh per-attempt host CSPRNG seed (and fresh `/dev/hwrng` bytes
    /// from Firecracker's `virtio-rng`, if present) into the guest kernel's
    /// BLAKE2s input pool and immediately force a kernel ChaCha20 CRNG reseed
    /// via `ioctl(/dev/urandom, RNDRESEEDCRNG)` so concurrent clones restored
    /// from the same warm snapshot never share `/dev/urandom` or `getrandom()`
    /// state.
    ///
    /// Also drains 512 bytes from `/dev/hwrng` so Linux's `virtio-rng` /
    /// `hw_random` pre-snapshot internal cache buffer (64 bytes) is completely
    /// flushed and every subsequent `/dev/hwrng` read returns fresh per-clone
    /// host entropy.
    fn reseed_guest_entropy(seed_hex: &str) -> Result<(), String> {
        let mut mix = decode_hex_seed(seed_hex)?;
        if let Ok(mut hwrng) = File::open("/dev/hwrng") {
            let mut hw = [0u8; 512];
            if hwrng.read_exact(&mut hw).is_ok() {
                mix.extend_from_slice(&hw);
            }
        }
        let mut urandom = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/urandom")
            .map_err(|e| format!("open /dev/urandom for post-restore reseed: {e}"))?;
        urandom
            .write_all(&mix)
            .map_err(|e| format!("write entropy seed into /dev/urandom: {e}"))?;
        urandom
            .flush()
            .map_err(|e| format!("flush /dev/urandom seed write: {e}"))?;
        // SAFETY: `RNDRESEEDCRNG` (`_IO('R', 0x07)` = `0x5207`) is a Linux
        // no-argument ioctl on `/dev/urandom` that reads or writes zero
        // userspace memory and invokes `crng_reseed(NULL)` in
        // `drivers/char/random.c` under PID 1's `CAP_SYS_ADMIN`.
        #[allow(unsafe_code)]
        unsafe {
            let ctl = rustix::ioctl::NoArg::<{ RNDRESEEDCRNG }>::new();
            rustix::ioctl::ioctl(&urandom, ctl)
        }
        .map_err(|e| format!("ioctl(/dev/urandom, RNDRESEEDCRNG) failed: {e}"))?;
        Ok(())
    }

    /// Step guest `CLOCK_REALTIME` from snapshot capture time to the current
    /// host wall-clock time via safe `rustix::time::clock_settime` under PID 1's
    /// `CAP_SYS_TIME` so `date`, TLS certificate validation, `/work` file
    /// mtimes, and agent commit timestamps match a freshly cold-booted microVM.
    fn sync_guest_realtime_clock(unix_ns: u64) -> Result<(), String> {
        let secs = i64::try_from(unix_ns / 1_000_000_000)
            .map_err(|_| format!("host_realtime_unix_ns {unix_ns} seconds overflow i64"))?;
        let nsecs = i64::try_from(unix_ns % 1_000_000_000)
            .map_err(|_| format!("host_realtime_unix_ns {unix_ns} subsec overflow i64"))?;
        let ts = rustix::time::Timespec {
            tv_sec: secs,
            tv_nsec: nsecs,
        };
        rustix::time::clock_settime(rustix::time::ClockId::Realtime, ts)
            .map_err(|e| format!("clock_settime(CLOCK_REALTIME, {secs}.{nsecs:09}) failed: {e}"))
    }

    fn connect_vsock_with_retry(port: u32, timeout: Duration) -> Result<VsockStream, String> {
        let deadline = Instant::now() + timeout;
        let addr = VsockAddr::new(VMADDR_CID_HOST, port);
        loop {
            match VsockStream::connect(&addr) {
                Ok(stream) => return Ok(stream),
                Err(err) => {
                    if Instant::now() >= deadline {
                        return Err(format!("connect vsock host:{port} failed: {err}"));
                    }
                    thread::sleep(Duration::from_millis(15));
                }
            }
        }
    }

    /// Bring guest loopback (`lo`) UP with `127.0.0.1/8` via pure-Rust
    /// `NETLINK_ROUTE` (`RTM_NEWLINK` + `RTM_NEWADDR`) so offline microVMs
    /// support hermetic `127.0.0.1` loopback tests without needing `ip` or
    /// `busybox` in the Nix environment closure.
    fn bring_loopback_up() -> Result<(), String> {
        use rustix::net::netlink::SocketAddrNetlink;
        use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketType, recv, sendto, socket};

        const NLMSG_ERROR: u16 = 2;
        const RTM_NEWLINK: u16 = 16;
        const RTM_NEWADDR: u16 = 20;
        const NLM_F_REQUEST: u16 = 0x0001;
        const NLM_F_ACK: u16 = 0x0004;
        const NLM_F_EXCL: u16 = 0x0200;
        const NLM_F_CREATE: u16 = 0x0400;
        const IFF_UP: u32 = 0x1;
        const AF_INET: u8 = 2;
        const RT_SCOPE_HOST: u8 = 254;
        const IFA_LOCAL: u16 = 2;
        const IFA_ADDRESS: u16 = 1;
        const EEXIST_NEG: i32 = -17;

        let lo_ifindex: u32 = fs::read_to_string("/sys/class/net/lo/ifindex")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(1);

        // Protocol 0 on AF_NETLINK is NETLINK_ROUTE (Linux netlink(7)).
        let sock = socket(AddressFamily::NETLINK, SocketType::RAW, None)
            .map_err(|e| format!("open NETLINK_ROUTE socket: {e}"))?;
        let kernel_addr = SocketAddrNetlink::new(0, 0);

        let send_and_check = |msg: &[u8], allow_eexist: bool, label: &str| -> Result<(), String> {
            sendto(&sock, msg, SendFlags::empty(), &kernel_addr)
                .map_err(|e| format!("netlink send {label}: {e}"))?;
            let mut reply = [0u8; 1024];
            let (n, _) = recv(&sock, &mut reply, RecvFlags::empty())
                .map_err(|e| format!("netlink recv {label}: {e}"))?;
            if n < 20 {
                return Err(format!("netlink {label}: truncated reply ({n} bytes)"));
            }
            let nl_type = u16::from_ne_bytes([reply[4], reply[5]]);
            if nl_type == NLMSG_ERROR {
                let err_code = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]);
                if err_code != 0 && !(allow_eexist && err_code == EEXIST_NEG) {
                    return Err(format!("netlink {label} failed with errno {}", -err_code));
                }
            }
            Ok(())
        };

        // 1. RTM_NEWLINK: set IFF_UP on `lo` (16-byte nlmsghdr + 16-byte ifinfomsg = 32 bytes).
        let mut link_msg = [0u8; 32];
        link_msg[0..4].copy_from_slice(&32u32.to_ne_bytes());
        link_msg[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
        link_msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        link_msg[8..12].copy_from_slice(&1u32.to_ne_bytes()); // seq=1
        link_msg[20..24].copy_from_slice(&lo_ifindex.cast_signed().to_ne_bytes());
        link_msg[24..28].copy_from_slice(&IFF_UP.to_ne_bytes()); // ifi_flags
        link_msg[28..32].copy_from_slice(&IFF_UP.to_ne_bytes()); // ifi_change
        send_and_check(&link_msg, false, "RTM_NEWLINK lo up")?;

        // 2. RTM_NEWADDR: ensure 127.0.0.1/8 is bound on `lo` (ignore EEXIST if kernel auto-bound).
        // 16-byte nlmsghdr + 8-byte ifaddrmsg + 2 * (4-byte rta + 4-byte IPv4) = 40 bytes.
        let mut addr_msg = [0u8; 40];
        addr_msg[0..4].copy_from_slice(&40u32.to_ne_bytes());
        addr_msg[4..6].copy_from_slice(&RTM_NEWADDR.to_ne_bytes());
        addr_msg[6..8].copy_from_slice(
            &(NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK).to_ne_bytes(),
        );
        addr_msg[8..12].copy_from_slice(&2u32.to_ne_bytes()); // seq=2
        addr_msg[16] = AF_INET;
        addr_msg[17] = 8; // prefixlen /8
        addr_msg[18] = 0; // ifa_flags
        addr_msg[19] = RT_SCOPE_HOST;
        addr_msg[20..24].copy_from_slice(&lo_ifindex.to_ne_bytes());
        // RTA 1: IFA_LOCAL = 127.0.0.1
        addr_msg[24..26].copy_from_slice(&8u16.to_ne_bytes());
        addr_msg[26..28].copy_from_slice(&IFA_LOCAL.to_ne_bytes());
        addr_msg[28..32].copy_from_slice(&[127, 0, 0, 1]);
        // RTA 2: IFA_ADDRESS = 127.0.0.1
        addr_msg[32..34].copy_from_slice(&8u16.to_ne_bytes());
        addr_msg[34..36].copy_from_slice(&IFA_ADDRESS.to_ne_bytes());
        addr_msg[36..40].copy_from_slice(&[127, 0, 0, 1]);
        send_and_check(&addr_msg, true, "RTM_NEWADDR 127.0.0.1/8")?;

        Ok(())
    }

    fn start_loopback_egress_relay() -> Result<(), String> {
        start_loopback_vsock_relay(GUEST_EGRESS_LISTEN, VSOCK_PORT_EGRESS, "egress")
    }

    fn start_loopback_build_cache_relay() -> Result<(), String> {
        start_loopback_vsock_relay(
            GUEST_BUILD_CACHE_LISTEN,
            VSOCK_PORT_BUILD_CACHE,
            "build cache",
        )
    }

    fn start_loopback_vsock_relay(
        listen_addr: &str,
        host_vsock_port: u32,
        label: &str,
    ) -> Result<(), String> {
        let listener = TcpListener::bind(listen_addr)
            .map_err(|e| format!("bind guest {label} loopback {listen_addr}: {e}"))?;
        thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(tcp) = incoming else { continue };
                let _ = tcp.set_nodelay(true);
                thread::spawn(move || {
                    let Ok(vsock) =
                        VsockStream::connect(&VsockAddr::new(VMADDR_CID_HOST, host_vsock_port))
                    else {
                        return;
                    };
                    bridge_streams(tcp, vsock);
                });
            }
        });
        Ok(())
    }

    fn copy_userspace(mut src: impl Read, mut dst: impl Write) {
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

    fn bridge_streams<A, B>(a: A, b: B)
    where
        A: Read + Write + Send + 'static + HalfCloseStream,
        B: Read + Write + Send + 'static + HalfCloseStream,
    {
        let (Ok(mut a_r), Ok(mut b_w)) = (a.try_clone_stream(), b.try_clone_stream()) else {
            return;
        };
        let mut b_r = b;
        let mut a_w = a;
        let t1 = thread::spawn(move || {
            let _ = io::copy(&mut a_r, &mut b_w);
            let _ = b_w.flush();
            b_w.shutdown_write();
        });
        let _ = io::copy(&mut b_r, &mut a_w);
        let _ = a_w.flush();
        a_w.shutdown_write();
        let _ = t1.join();
    }

    trait HalfCloseStream: Sized {
        fn try_clone_stream(&self) -> io::Result<Self>;
        fn shutdown_write(&self);
    }

    impl HalfCloseStream for std::net::TcpStream {
        fn try_clone_stream(&self) -> io::Result<Self> {
            self.try_clone()
        }
        fn shutdown_write(&self) {
            let _ = self.shutdown(std::net::Shutdown::Write);
        }
    }

    impl HalfCloseStream for VsockStream {
        fn try_clone_stream(&self) -> io::Result<Self> {
            self.try_clone()
        }
        fn shutdown_write(&self) {
            let _ = self.shutdown(std::net::Shutdown::Write);
        }
    }

    fn validate_relative_work_path(rel: &str) -> Result<PathBuf, String> {
        if rel.is_empty() {
            return Err("empty relative work path".to_owned());
        }
        let p = Path::new(rel);
        let mut out = PathBuf::from("/work");
        for comp in p.components() {
            match comp {
                Component::Normal(seg) => out.push(seg),
                _ => return Err(format!("invalid work path `{rel}`")),
            }
        }
        Ok(out)
    }

    fn receive_work_and_launch(reader: &mut VsockStream) -> Result<StageCommand, String> {
        let mut active_file: Option<(File, u64, u64)> = None;
        loop {
            let frame: HostVsockFrame =
                read_frame(reader).map_err(|e| format!("read host frame: {e}"))?;
            match frame {
                HostVsockFrame::WorkDir { path } => {
                    if active_file.is_some() {
                        return Err("unexpected WorkDir mid-file".to_owned());
                    }
                    let full = validate_relative_work_path(&path)?;
                    fs::create_dir_all(&full)
                        .map_err(|e| format!("create work dir {}: {e}", full.display()))?;
                }
                HostVsockFrame::WorkFileBegin { path, mode, size } => {
                    if active_file.is_some() {
                        return Err("unexpected WorkFileBegin mid-file".to_owned());
                    }
                    let full = validate_relative_work_path(&path)?;
                    if let Some(parent) = full.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("create parent {}: {e}", parent.display()))?;
                    }
                    let f = OpenOptions::new()
                        .create(true)
                        .truncate(true)
                        .write(true)
                        .open(&full)
                        .map_err(|e| format!("open work file {}: {e}", full.display()))?;
                    let perm = fs::Permissions::from_mode(mode & 0o777);
                    let _ = fs::set_permissions(&full, perm);
                    if size > 0 {
                        active_file = Some((f, size, 0));
                    }
                }
                HostVsockFrame::WorkFileChunk { bytes } => {
                    let Some((mut f, expected, mut written)) = active_file.take() else {
                        return Err("unexpected WorkFileChunk without WorkFileBegin".to_owned());
                    };
                    f.write_all(&bytes)
                        .map_err(|e| format!("write work file chunk: {e}"))?;
                    written = written.saturating_add(bytes.len() as u64);
                    if written > expected {
                        return Err(format!(
                            "work file chunk overflow: wrote {written} > expected {expected}"
                        ));
                    }
                    if written < expected {
                        active_file = Some((f, expected, written));
                    }
                }
                HostVsockFrame::WorkSymlink { path, target } => {
                    if active_file.is_some() {
                        return Err("unexpected WorkSymlink mid-file".to_owned());
                    }
                    let full = validate_relative_work_path(&path)?;
                    if let Some(parent) = full.parent() {
                        fs::create_dir_all(parent)
                            .map_err(|e| format!("create parent {}: {e}", parent.display()))?;
                    }
                    symlink(&target, &full)
                        .map_err(|e| format!("symlink {} -> {target}: {e}", full.display()))?;
                }
                HostVsockFrame::RunShell {
                    argv,
                    env,
                    cwd,
                    capture_limit_bytes,
                } => {
                    if active_file.is_some() {
                        return Err("incomplete work file before RunShell".to_owned());
                    }
                    return Ok(StageCommand::Shell {
                        argv,
                        env,
                        cwd,
                        capture_limit_bytes,
                    });
                }
                HostVsockFrame::RunToolhost { env, cwd } => {
                    if active_file.is_some() {
                        return Err("incomplete work file before RunToolhost".to_owned());
                    }
                    return Ok(StageCommand::Toolhost { env, cwd });
                }
                HostVsockFrame::Configure { .. }
                | HostVsockFrame::PrepareSnapshot { .. }
                | HostVsockFrame::AckShutdown => {
                    return Err("unexpected control frame during work upload".to_owned());
                }
            }
        }
    }

    fn run_shell_stage(
        writer: &Arc<Mutex<VsockStream>>,
        argv: Vec<String>,
        env: Vec<(String, String)>,
        cwd: String,
        capture_limit_bytes: u64,
        egress_enabled: bool,
        ssl_cert_file: Option<&str>,
    ) -> Result<(Option<i32>, Option<i32>, bool), String> {
        let Some((program, rest_args)) = argv.split_first() else {
            return Err("RunShell argv is empty".to_owned());
        };
        let mut cmd = Command::new(program);
        cmd.args(rest_args)
            .current_dir(&cwd)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let has_ssl_cert = env.iter().any(|(k, _)| k == "SSL_CERT_FILE");
        let has_nix_ssl = env.iter().any(|(k, _)| k == "NIX_SSL_CERT_FILE");
        if let Some(ca) = ssl_cert_file {
            if !has_ssl_cert {
                cmd.env("SSL_CERT_FILE", ca);
            }
            if !has_nix_ssl {
                cmd.env("NIX_SSL_CERT_FILE", ca);
            }
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        if egress_enabled {
            let proxy_url = format!("http://{GUEST_EGRESS_LISTEN}");
            cmd.env("HTTP_PROXY", &proxy_url);
            cmd.env("HTTPS_PROXY", &proxy_url);
            cmd.env("http_proxy", &proxy_url);
            cmd.env("https_proxy", &proxy_url);
            cmd.env("NO_PROXY", "127.0.0.1,localhost");
        }
        install_stage_cap_drop(&mut cmd);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn shell `{program}`: {e}"))?;
        let child_pid = child.id();
        let stdout = child.stdout.take().ok_or("missing child stdout")?;
        let stderr = child.stderr.take().ok_or("missing child stderr")?;

        let total_captured = Arc::new(AtomicU64::new(0));
        let exceeded = Arc::new(AtomicBool::new(false));

        let pump = |mut pipe: Box<dyn Read + Send>, is_stdout: bool| {
            let w = Arc::clone(writer);
            let total = Arc::clone(&total_captured);
            let exc = Arc::clone(&exceeded);
            thread::spawn(move || {
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let prev = total.fetch_add(n as u64, Ordering::SeqCst);
                            if capture_limit_bytes > 0
                                && prev.saturating_add(n as u64) > capture_limit_bytes
                            {
                                exc.store(true, Ordering::SeqCst);
                                if let Some(pid) = Pid::from_raw(child_pid.cast_signed()) {
                                    let _ = kill_process(pid, Signal::KILL);
                                }
                                break;
                            }
                            let frame = if is_stdout {
                                GuestVsockFrame::Stdout {
                                    bytes: buf[..n].to_vec(),
                                }
                            } else {
                                GuestVsockFrame::Stderr {
                                    bytes: buf[..n].to_vec(),
                                }
                            };
                            if send_guest(&w, &frame).is_err() {
                                break;
                            }
                        }
                    }
                }
            })
        };

        let t_out = pump(Box::new(stdout), true);
        let t_err = pump(Box::new(stderr), false);

        let status = child
            .wait()
            .map_err(|e| format!("wait shell `{program}`: {e}"))?;
        let _ = t_out.join();
        let _ = t_err.join();

        Ok((
            status.code(),
            status.signal(),
            exceeded.load(Ordering::SeqCst),
        ))
    }

    fn run_toolhost_stage(
        writer: &Arc<Mutex<VsockStream>>,
        env: Vec<(String, String)>,
        cwd: String,
        egress_enabled: bool,
        ssl_cert_file: Option<&str>,
    ) -> Result<(Option<i32>, Option<i32>, bool), String> {
        let th_vsock = connect_vsock_with_retry(VSOCK_PORT_TOOLHOST, Duration::from_secs(5))?;
        let th_vsock_read = th_vsock
            .try_clone()
            .map_err(|e| format!("clone toolhost vsock: {e}"))?;
        let th_vsock_closer = th_vsock
            .try_clone()
            .map_err(|e| format!("clone toolhost vsock closer: {e}"))?;
        let mut th_vsock_write = th_vsock;

        let mut cmd = Command::new(GUEST_TOOLHOST_PATH);
        cmd.current_dir(&cwd)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let has_ssl_cert = env.iter().any(|(k, _)| k == "SSL_CERT_FILE");
        let has_nix_ssl = env.iter().any(|(k, _)| k == "NIX_SSL_CERT_FILE");
        if let Some(ca) = ssl_cert_file {
            if !has_ssl_cert {
                cmd.env("SSL_CERT_FILE", ca);
            }
            if !has_nix_ssl {
                cmd.env("NIX_SSL_CERT_FILE", ca);
            }
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        if egress_enabled {
            let proxy_url = format!("http://{GUEST_EGRESS_LISTEN}");
            cmd.env("HTTP_PROXY", &proxy_url);
            cmd.env("HTTPS_PROXY", &proxy_url);
            cmd.env("http_proxy", &proxy_url);
            cmd.env("https_proxy", &proxy_url);
            cmd.env("NO_PROXY", "127.0.0.1,localhost");
        }
        install_stage_cap_drop(&mut cmd);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("spawn {GUEST_TOOLHOST_PATH}: {e}"))?;
        let child_in = child.stdin.take().ok_or("missing toolhost stdin")?;
        let child_out = child.stdout.take().ok_or("missing toolhost stdout")?;
        let mut child_err = child.stderr.take().ok_or("missing toolhost stderr")?;

        let t_in = thread::spawn(move || {
            copy_userspace(th_vsock_read, child_in);
        });
        let t_out = thread::spawn(move || {
            copy_userspace(child_out, &mut th_vsock_write);
            let _ = th_vsock_write.shutdown(std::net::Shutdown::Write);
        });
        let w = Arc::clone(writer);
        let t_err = thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match child_err.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let _ = send_guest(
                            &w,
                            &GuestVsockFrame::Stderr {
                                bytes: buf[..n].to_vec(),
                            },
                        );
                    }
                }
            }
        });

        let status = child
            .wait()
            .map_err(|e| format!("wait {GUEST_TOOLHOST_PATH}: {e}"))?;
        let _ = t_out.join();
        let _ = th_vsock_closer.shutdown(std::net::Shutdown::Both);
        let _ = t_err.join();
        drop(t_in);

        Ok((status.code(), status.signal(), false))
    }

    /// Drop every Linux capability (bounding, securebits, ambient, effective,
    /// permitted, inheritable) and arm `PR_SET_NO_NEW_PRIVS` in the forked stage
    /// child before `execve` while keeping PID 1's own capabilities intact for
    /// teardown/reboot.
    fn install_stage_cap_drop(cmd: &mut Command) {
        // SAFETY: `pre_exec` runs in the forked child before `execve`, where
        // only async-signal-safe operations are permitted (the optional egress
        // relay thread may be live in PID 1). This closure captures nothing,
        // performs zero heap allocations and acquires zero locks, invoking only
        // direct inline `rustix` Linux syscalls (`prctl`/`capset`) and
        // returning unboxed `io::Error::from_raw_os_error` on failure.
        #[allow(unsafe_code)]
        unsafe {
            cmd.pre_exec(|| {
                for bit in 0..64_u32 {
                    let cap = CapabilitySet::from_bits_retain(1_u64 << bit);
                    // Bounding-set bits past the running kernel's `CAP_LAST_CAP`
                    // return `EINVAL`; every valid bit must be dropped.
                    match remove_capability_from_bounding_set(cap) {
                        Ok(()) => {}
                        Err(rustix::io::Errno::INVAL) => break,
                        Err(err) => return Err(io::Error::from_raw_os_error(err.raw_os_error())),
                    }
                }
                set_capabilities_secure_bits(
                    CapabilitiesSecureBits::NO_ROOT | CapabilitiesSecureBits::NO_ROOT_LOCKED,
                )
                .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
                clear_ambient_capability_set()
                    .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
                set_capabilities(
                    None,
                    CapabilitySets {
                        effective: CapabilitySet::empty(),
                        permitted: CapabilitySet::empty(),
                        inheritable: CapabilitySet::empty(),
                    },
                )
                .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
                set_no_new_privs(true)
                    .map_err(|err| io::Error::from_raw_os_error(err.raw_os_error()))?;
                Ok(())
            });
        }
    }

    fn kill_and_reap_all_descendants() {
        let my_pid = std::process::id();
        if let Ok(entries) = fs::read_dir("/proc") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else { continue };
                let Ok(pid_u32) = s.parse::<u32>() else {
                    continue;
                };
                if pid_u32 <= 1 || pid_u32 == my_pid {
                    continue;
                }
                if let Some(pid) = Pid::from_raw(pid_u32.cast_signed()) {
                    let _ = kill_process(pid, Signal::KILL);
                }
            }
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            match wait(WaitOptions::NOHANG) {
                Ok(Some(_)) => {}
                Ok(None) => thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
    }

    fn stream_work_delta(writer: &Arc<Mutex<VsockStream>>, root: &Path) -> Result<(), String> {
        let mut total_entries = 0u64;
        let mut total_bytes = 0u64;
        walk_work_dir(writer, root, root, &mut total_entries, &mut total_bytes)?;
        send_guest(
            writer,
            &GuestVsockFrame::WorkDeltaDone {
                total_entries,
                total_bytes,
            },
        )
    }

    fn walk_work_dir(
        writer: &Arc<Mutex<VsockStream>>,
        root: &Path,
        dir: &Path,
        total_entries: &mut u64,
        total_bytes: &mut u64,
    ) -> Result<(), String> {
        let mut children: Vec<PathBuf> = fs::read_dir(dir)
            .map_err(|e| format!("read_dir {}: {e}", dir.display()))?
            .filter_map(|e| e.ok().map(|d| d.path()))
            .collect();
        children.sort();

        for path in children {
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("lstat {}: {e}", path.display()))?;
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix {}: {e}", path.display()))?
                .to_string_lossy()
                .to_string();

            if meta.file_type().is_dir() {
                *total_entries += 1;
                send_guest(writer, &GuestVsockFrame::WorkDeltaDir { path: rel })?;
                walk_work_dir(writer, root, &path, total_entries, total_bytes)?;
            } else if meta.file_type().is_symlink() {
                *total_entries += 1;
                let target = fs::read_link(&path)
                    .map_err(|e| format!("readlink {}: {e}", path.display()))?
                    .to_string_lossy()
                    .to_string();
                send_guest(
                    writer,
                    &GuestVsockFrame::WorkDeltaSymlink { path: rel, target },
                )?;
            } else if meta.file_type().is_file() {
                *total_entries += 1;
                let size = meta.len();
                let mode = meta.mode() & 0o777;
                *total_bytes = total_bytes.saturating_add(size);
                send_guest(
                    writer,
                    &GuestVsockFrame::WorkDeltaFileBegin {
                        path: rel,
                        mode,
                        size,
                    },
                )?;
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
                        send_guest(
                            writer,
                            &GuestVsockFrame::WorkDeltaFileChunk {
                                bytes: buf[..n].to_vec(),
                            },
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}
