//! `kata-vm-init` — minimal static musl guest PID 1 for Firecracker microVMs
//! (ADR 0006).
//!
//! Responsibilities:
//! 1. Mount kernel pseudo-filesystems (`/proc`, `/sys`, `/dev`, `/dev/pts`, `/tmp`).
//! 2. Connect over `AF_VSOCK` to the host (`VMADDR_CID_HOST`, port `5000`) and
//!    announce `GuestVsockFrame::Ready { kernel_release }`.
//! 3. Mount a size-bounded `tmpfs` at `/work`, optionally bring up `lo` and
//!    start the L7 loopback-to-vsock egress relay (`127.0.0.1:18080` -> host
//!    vsock port `5002`).
//! 4. Receive materialized `/work` input files over strict length-prefixed
//!    vsock frames (zero host-side ext4 mount or parser).
//! 5. Run either a one-shot shell stage (capturing stdout/stderr up to the
//!    combined byte cap) or an interactive `/.kata/kata-toolhost` session
//!    bridged byte-for-byte over vsock port `5001`.
//! 6. Kill and reap every non-PID-1 guest process so `/work` is quiescent,
//!    stream the post-run `/work` tree back over vsock, await `AckShutdown`,
//!    and trigger `reboot(LINUX_REBOOT_CMD_RESTART)` so Firecracker exits `0`.

#![forbid(unsafe_code)]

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
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::{Component, Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use kata_firecracker_protocol::{
        GuestVsockFrame, HostVsockFrame, MAX_WORK_CHUNK_BYTES, VSOCK_PORT_CONTROL,
        VSOCK_PORT_EGRESS, VSOCK_PORT_TOOLHOST, read_frame, write_frame,
    };
    use rustix::mount::{MountFlags, mount};
    use rustix::process::{Pid, Signal, WaitOptions, kill_process, wait};
    use rustix::system::{RebootCommand, reboot};
    use vsock::{VMADDR_CID_HOST, VsockAddr, VsockStream};

    const GUEST_EGRESS_LISTEN: &str = "127.0.0.1:18080";
    const GUEST_TOOLHOST_PATH: &str = "/.kata/kata-toolhost";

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
        let writer = Arc::new(Mutex::new(stream));

        send_guest(&writer, &GuestVsockFrame::Ready { kernel_release })?;

        let (work_tmpfs_mib, egress_enabled) = match read_frame::<_, HostVsockFrame>(&mut reader)
            .map_err(|e| format!("read Configure: {e}"))?
        {
            HostVsockFrame::Configure {
                work_tmpfs_mib,
                egress_enabled,
            } => (work_tmpfs_mib.max(16), egress_enabled),
            other => {
                let msg = format!("expected Configure frame, got {other:?}");
                let _ = send_guest(
                    &writer,
                    &GuestVsockFrame::Error {
                        message: msg.clone(),
                    },
                );
                return Err(msg);
            }
        };

        mount_work_tmpfs(work_tmpfs_mib)?;
        if egress_enabled {
            start_loopback_egress_relay()?;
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
            } => run_shell_stage(&writer, argv, env, cwd, capture_limit_bytes, egress_enabled)?,
            StageCommand::Toolhost { env, cwd } => {
                run_toolhost_stage(&writer, env, cwd, egress_enabled)?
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

    fn bring_loopback_up() {
        let attempts: &[(&str, &[&str])] = &[
            (
                "/bin/busybox",
                &["ip", "addr", "add", "127.0.0.1/8", "dev", "lo"],
            ),
            ("/bin/busybox", &["ip", "link", "set", "lo", "up"]),
            ("/bin/busybox", &["ifconfig", "lo", "127.0.0.1", "up"]),
            ("ip", &["addr", "add", "127.0.0.1/8", "dev", "lo"]),
            ("ip", &["link", "set", "lo", "up"]),
        ];
        for &(bin, args) in attempts {
            let _ = Command::new(bin)
                .args(args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    fn start_loopback_egress_relay() -> Result<(), String> {
        bring_loopback_up();
        let listener = TcpListener::bind(GUEST_EGRESS_LISTEN)
            .map_err(|e| format!("bind guest egress loopback {GUEST_EGRESS_LISTEN}: {e}"))?;
        thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(tcp) = incoming else { continue };
                thread::spawn(move || {
                    let Ok(vsock) =
                        VsockStream::connect(&VsockAddr::new(VMADDR_CID_HOST, VSOCK_PORT_EGRESS))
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
                HostVsockFrame::Configure { .. } | HostVsockFrame::AckShutdown => {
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
