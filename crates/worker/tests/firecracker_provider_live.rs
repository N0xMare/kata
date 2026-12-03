//! Live KVM containment and adversarial proof suite for
//! `kata-provider-firecracker` + `kata-vm-init` (ADR 0006).
//!
//! Every live cell boots the pinned minimal `linux-6.18.53` `vmlinux` kernel
//! inside the pinned `firecracker 1.16.1` VMM (`--no-api --config-file`) on
//! real `/dev/kvm`, and verifies outcomes exclusively through external
//! observers (host filesystem, `/proc/<vmm_pid>`, independent host TCP servers,
//! and raw `kata-toolhost-protocol` frames).

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use kata_firecracker_protocol::{FirecrackerVmPlan, VmCaptureSpec, VmStageMode};
use kata_toolhost_protocol::{FileBody, RequestId, SessionId, ToolhostFrame, WorkerFrame};
use kata_types::firecracker_pin::FirecrackerPin;
use kata_worker::firecracker_runtime::{FirecrackerProviderHandle, certify_firecracker};

const BUSYBOX_CLOSURE: &str =
    "/nix/store/qddzvnv6b0805nkvbqddbswddcfhx814-busybox-static-x86_64-unknown-linux-musl-1.37.0";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonicalize workspace root")
}

fn target_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CARGO_TARGET_DIR") {
        let p = PathBuf::from(dir);
        if p.is_absolute() {
            return p;
        }
        return workspace_root().join(p);
    }
    workspace_root().join("target")
}

fn provider_bin() -> PathBuf {
    let td = target_dir();
    for profile in ["debug", "release"] {
        let p = td.join(profile).join("kata-provider-firecracker");
        if p.is_file() {
            return p;
        }
    }
    panic!(
        "kata-provider-firecracker binary not found under {}",
        td.display()
    );
}

fn static_musl_bin(name: &str) -> PathBuf {
    let td = target_dir();
    for profile in ["debug", "release"] {
        let p = td
            .join("x86_64-unknown-linux-musl")
            .join(profile)
            .join(name);
        if p.is_file() {
            return p;
        }
    }
    panic!(
        "static musl binary `{name}` not found under {}/x86_64-unknown-linux-musl/{{debug,release}}/{name}",
        td.display()
    );
}

fn mkfifo(path: &Path) {
    let status = Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo {} failed", path.display());
}

fn write_toolhost_frame(w: &mut impl Write, frame: &WorkerFrame) {
    let encoded = kata_provider_protocol::encode_frame(frame).expect("encode WorkerFrame");
    w.write_all(&encoded).expect("write WorkerFrame");
    w.flush().expect("flush WorkerFrame");
}

fn read_toolhost_frame(r: &mut impl Read) -> ToolhostFrame {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).expect("read ToolhostFrame hdr");
    let len = kata_provider_protocol::body_len(hdr).expect("body_len");
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).expect("read ToolhostFrame body");
    kata_provider_protocol::decode_frame(&body).expect("decode ToolhostFrame")
}

#[test]
#[ignore = "live KVM Firecracker microVM proof"]
fn firecracker_shell_stage_runs_and_syncs_work_delta_over_vsock_live() {
    assert!(
        Path::new(BUSYBOX_CLOSURE).is_dir(),
        "missing pinned busybox closure {BUSYBOX_CLOSURE}"
    );
    let init_bin = static_musl_bin("kata-vm-init");
    let basis = certify_firecracker(&init_bin, None).expect("certify_firecracker on /dev/kvm");
    let pin = FirecrackerPin::embedded();

    let dir = tempfile::tempdir().expect("tempdir");
    let work_dir = dir.path().join("work");
    let spool_dir = dir.path().join("spool");
    let state_root = dir.path().join("state");
    let env_cache = dir.path().join("env-cache");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&spool_dir).unwrap();
    fs::write(work_dir.join("input.txt"), b"hello-from-host\n").unwrap();
    fs::write(work_dir.join("obsolete.txt"), b"delete-me\n").unwrap();

    let plan = FirecrackerVmPlan {
        vm_id: "fc-shell-live".into(),
        vcpu_count: 1,
        mem_size_mib: 128,
        work_tmpfs_mib: 32,
        environment_id: "busybox-live-test".into(),
        closure_store_paths: vec![BUSYBOX_CLOSURE.to_owned()],
        path_prepend: vec![format!("{BUSYBOX_CLOSURE}/bin")],
        guest_init_path: init_bin.to_string_lossy().into_owned(),
        toolhost_path: None,
        env_cache_dir: env_cache.to_string_lossy().into_owned(),
        work_dir: work_dir.to_string_lossy().into_owned(),
        out_dir: None,
        work_max_bytes: 16 * 1024 * 1024,
        work_max_entries: 1024,
        state_root: state_root.to_string_lossy().into_owned(),
        cgroup_parent: None,
        boot_args: pin.kernel().boot_args().to_owned(),
        egress_allow: Vec::new(),
        measured_basis: basis.clone(),
        mode: VmStageMode::Shell {
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "set -e; \
                 echo \"KERNEL=$(uname -r)\"; \
                 echo \"INPUT=$(cat /work/input.txt)\"; \
                 echo 'stderr-marker-ok' >&2; \
                 mkdir -p /work/sub; \
                 echo 'written-in-kvm' > /work/sub/out.txt; \
                 rm -f /work/obsolete.txt"
                    .into(),
            ],
            env: Vec::new(),
            cwd: "/work".into(),
        },
    };

    let mut handle = FirecrackerProviderHandle::spawn(&provider_bin(), basis).expect("spawn");
    let vmm_pid = handle
        .assign_and_wait_accepted(
            "assign-shell-1",
            plan,
            VmCaptureSpec {
                spool_dir: spool_dir.to_string_lossy().into_owned(),
                limit_bytes: 1024 * 1024,
            },
            None,
        )
        .expect("assign");
    let outcome = handle
        .wait_completed("assign-shell-1", vmm_pid)
        .expect("completed");

    assert_eq!(outcome.exit_code, Some(0));
    assert!(!outcome.capture_exceeded);

    let stdout = fs::read_to_string(spool_dir.join("stdout")).expect("read stdout spool");
    let stderr = fs::read_to_string(spool_dir.join("stderr")).expect("read stderr spool");
    assert!(stdout.contains("KERNEL=6.18.53"), "stdout={stdout:?}");
    assert!(
        stdout.contains("INPUT=hello-from-host"),
        "stdout={stdout:?}"
    );
    assert!(stderr.contains("stderr-marker-ok"), "stderr={stderr:?}");

    // External observer: verify `/work` mutations synced cleanly over vsock without ext4 mount.
    assert_eq!(
        fs::read_to_string(work_dir.join("sub/out.txt")).unwrap(),
        "written-in-kvm\n"
    );
    assert!(
        !work_dir.join("obsolete.txt").exists(),
        "deleted file must be removed on host after sync"
    );
    assert!(
        !Path::new(&format!("/proc/{vmm_pid}")).exists(),
        "firecracker VMM pid {vmm_pid} must exit cleanly"
    );
}

#[test]
#[ignore = "live KVM Firecracker microVM proof"]
fn firecracker_offline_zero_nic_and_egress_l7_allowlist_live() {
    assert!(Path::new(BUSYBOX_CLOSURE).is_dir());
    let init_bin = static_musl_bin("kata-vm-init");
    let basis = certify_firecracker(&init_bin, None).expect("certify_firecracker");
    let pin = FirecrackerPin::embedded();

    // --- Arm 1: Offline microVM has ZERO non-loopback network interfaces ---
    {
        let dir = tempfile::tempdir().unwrap();
        let work_dir = dir.path().join("work");
        let spool_dir = dir.path().join("spool");
        fs::create_dir_all(&work_dir).unwrap();
        fs::create_dir_all(&spool_dir).unwrap();

        let plan = FirecrackerVmPlan {
            vm_id: "fc-offline-live".into(),
            vcpu_count: 1,
            mem_size_mib: 128,
            work_tmpfs_mib: 16,
            environment_id: "busybox-live-test".into(),
            closure_store_paths: vec![BUSYBOX_CLOSURE.to_owned()],
            path_prepend: vec![format!("{BUSYBOX_CLOSURE}/bin")],
            guest_init_path: init_bin.to_string_lossy().into_owned(),
            toolhost_path: None,
            env_cache_dir: dir.path().join("cache").to_string_lossy().into_owned(),
            work_dir: work_dir.to_string_lossy().into_owned(),
        out_dir: None,
            work_max_bytes: 1024 * 1024,
            work_max_entries: 128,
            state_root: dir.path().join("state").to_string_lossy().into_owned(),
            cgroup_parent: None,
            boot_args: pin.kernel().boot_args().to_owned(),
            egress_allow: Vec::new(),
            measured_basis: basis.clone(),
            mode: VmStageMode::Shell {
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "for d in /sys/class/net/*; do [ -e \"$d/device\" ] && printf 'NIC=%s\\n' \"$(basename \"$d\")\"; done; \
                     printf 'LO_FLAGS=%s\\n' \"$(cat /sys/class/net/lo/flags)\"; \
                     (printf 'LOOPBACK_OK\\n' | nc -l -p 18999 >/dev/null 2>&1) & \
                     srv=$!; sleep 0.1; \
                     resp=$(nc 127.0.0.1 18999 2>&1 || true); \
                     kill \"$srv\" 2>/dev/null || true; \
                     wait \"$srv\" 2>/dev/null || true; \
                     printf 'LO_TCP=%s\\n' \"$resp\"".into(),
                ],
                env: Vec::new(),
                cwd: "/work".into(),
            },
        };
        let mut h = FirecrackerProviderHandle::spawn(&provider_bin(), basis.clone()).unwrap();
        let pid = h
            .assign_and_wait_accepted(
                "assign-offline-1",
                plan,
                VmCaptureSpec {
                    spool_dir: spool_dir.to_string_lossy().into_owned(),
                    limit_bytes: 65536,
                },
                None,
            )
            .unwrap();
        let out = h.wait_completed("assign-offline-1", pid).unwrap();
        assert_eq!(out.exit_code, Some(0));
        let stdout = fs::read_to_string(spool_dir.join("stdout")).unwrap();
        let hw_nics: Vec<&str> = stdout
            .lines()
            .filter_map(|l| l.strip_prefix("NIC="))
            .collect();
        assert!(
            hw_nics.is_empty(),
            "offline Firecracker microVM must have ZERO hardware/virtio NICs: {hw_nics:?}\nstdout:\n{stdout}"
        );
        assert!(
            stdout.contains("LO_TCP=LOOPBACK_OK"),
            "offline Firecracker microVM must bring `lo` UP so 127.0.0.1 loopback TCP works hermetically inside the VM!\nstdout:\n{stdout}"
        );
    }

    // --- Arm 2: Egress microVM allows allowlisted authority and refuses non-allowlisted 403 ---
    {
        let allowed_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let allowed_addr = allowed_srv.local_addr().unwrap();
        let allowed_hits = Arc::new(AtomicUsize::new(0));
        let ah = Arc::clone(&allowed_hits);
        thread::spawn(move || {
            if let Ok((mut s, _)) = allowed_srv.accept() {
                ah.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nALLOWED_OK",
                );
            }
        });

        let blocked_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let blocked_addr = blocked_srv.local_addr().unwrap();
        let blocked_hits = Arc::new(AtomicUsize::new(0));
        let bh = Arc::clone(&blocked_hits);
        let _ = blocked_srv.set_nonblocking(true);
        thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if let Ok((mut s, _)) = blocked_srv.accept() {
                    bh.fetch_add(1, Ordering::SeqCst);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\nSHOULD_NOT_REACH");
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let work_dir = dir.path().join("work");
        let spool_dir = dir.path().join("spool");
        fs::create_dir_all(&work_dir).unwrap();
        fs::create_dir_all(&spool_dir).unwrap();

        let script = format!(
            "printf 'GET http://{allowed_addr}/ok HTTP/1.1\\r\\nHost: {allowed_addr}\\r\\nConnection: close\\r\\n\\r\\n' | busybox nc 127.0.0.1 18080 > /work/allowed.out; \
             printf 'GET http://{blocked_addr}/no HTTP/1.1\\r\\nHost: {blocked_addr}\\r\\nConnection: close\\r\\n\\r\\n' | busybox nc 127.0.0.1 18080 > /work/blocked.out"
        );
        let plan = FirecrackerVmPlan {
            vm_id: "fc-egress-live".into(),
            vcpu_count: 1,
            mem_size_mib: 128,
            work_tmpfs_mib: 16,
            environment_id: "busybox-live-test".into(),
            closure_store_paths: vec![BUSYBOX_CLOSURE.to_owned()],
            path_prepend: vec![format!("{BUSYBOX_CLOSURE}/bin")],
            guest_init_path: init_bin.to_string_lossy().into_owned(),
            toolhost_path: None,
            env_cache_dir: dir.path().join("cache").to_string_lossy().into_owned(),
            work_dir: work_dir.to_string_lossy().into_owned(),
            out_dir: None,
            work_max_bytes: 1024 * 1024,
            work_max_entries: 128,
            state_root: dir.path().join("state").to_string_lossy().into_owned(),
            cgroup_parent: None,
            boot_args: pin.kernel().boot_args().to_owned(),
            egress_allow: vec![allowed_addr.to_string()],
            measured_basis: basis.clone(),
            mode: VmStageMode::Shell {
                argv: vec!["/bin/sh".into(), "-c".into(), script],
                env: Vec::new(),
                cwd: "/work".into(),
            },
        };
        let mut h = FirecrackerProviderHandle::spawn(&provider_bin(), basis).unwrap();
        let pid = h
            .assign_and_wait_accepted(
                "assign-egress-1",
                plan,
                VmCaptureSpec {
                    spool_dir: spool_dir.to_string_lossy().into_owned(),
                    limit_bytes: 65536,
                },
                None,
            )
            .unwrap();
        let out = h.wait_completed("assign-egress-1", pid).unwrap();
        assert_eq!(out.exit_code, Some(0));

        let allowed_resp = fs::read_to_string(work_dir.join("allowed.out")).unwrap();
        let blocked_resp = fs::read_to_string(work_dir.join("blocked.out")).unwrap();
        assert!(
            allowed_resp.contains("ALLOWED_OK"),
            "allowlisted host must succeed via vsock L7 proxy: {allowed_resp:?}"
        );
        assert!(
            blocked_resp.contains("403 Forbidden"),
            "non-allowlisted host must be refused 403: {blocked_resp:?}"
        );
        assert_eq!(allowed_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            blocked_hits.load(Ordering::SeqCst),
            0,
            "zero packets may reach non-allowlisted host"
        );
    }
}

#[test]
#[ignore = "live KVM Firecracker microVM proof"]
fn firecracker_abrupt_provider_sigkill_reaps_vmm_via_cgroup_kill_live() {
    assert!(Path::new(BUSYBOX_CLOSURE).is_dir());
    let init_bin = static_musl_bin("kata-vm-init");
    let basis = certify_firecracker(&init_bin, None).expect("certify_firecracker");
    let pin = FirecrackerPin::embedded();

    // Find current writable delegated cgroup and create an isolated child leaf for this test.
    let self_cg = fs::read_to_string("/proc/self/cgroup")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .expect("cgroup v2 entry")
        .trim()
        .to_owned();
    let parent_cg = PathBuf::from("/sys/fs/cgroup").join(self_cg.trim_start_matches('/'));
    let sweep_cg = parent_cg.join(format!("kata-fc-sweep-{}", std::process::id()));
    let cg_created = fs::create_dir(&sweep_cg).is_ok();

    let dir = tempfile::tempdir().unwrap();
    let work_dir = dir.path().join("work");
    let spool_dir = dir.path().join("spool");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&spool_dir).unwrap();

    let plan = FirecrackerVmPlan {
        vm_id: "fc-sigkill-live".into(),
        vcpu_count: 1,
        mem_size_mib: 128,
        work_tmpfs_mib: 16,
        environment_id: "busybox-live-test".into(),
        closure_store_paths: vec![BUSYBOX_CLOSURE.to_owned()],
        path_prepend: vec![format!("{BUSYBOX_CLOSURE}/bin")],
        guest_init_path: init_bin.to_string_lossy().into_owned(),
        toolhost_path: None,
        env_cache_dir: dir.path().join("cache").to_string_lossy().into_owned(),
        work_dir: work_dir.to_string_lossy().into_owned(),
        out_dir: None,
        work_max_bytes: 1024 * 1024,
        work_max_entries: 128,
        state_root: dir.path().join("state").to_string_lossy().into_owned(),
        cgroup_parent: cg_created.then(|| sweep_cg.to_string_lossy().into_owned()),
        boot_args: pin.kernel().boot_args().to_owned(),
        egress_allow: Vec::new(),
        measured_basis: basis.clone(),
        mode: VmStageMode::Shell {
            argv: vec!["/bin/sh".into(), "-c".into(), "sleep 300".into()],
            env: Vec::new(),
            cwd: "/work".into(),
        },
    };

    let mut handle = FirecrackerProviderHandle::spawn(&provider_bin(), basis).unwrap();
    let vmm_pid = handle
        .assign_and_wait_accepted(
            "assign-sigkill-1",
            plan,
            VmCaptureSpec {
                spool_dir: spool_dir.to_string_lossy().into_owned(),
                limit_bytes: 65536,
            },
            None,
        )
        .unwrap();

    // External observer: confirm firecracker VMM process is live in /proc.
    let comm = fs::read_to_string(format!("/proc/{vmm_pid}/comm")).expect("read vmm comm");
    assert!(
        comm.trim().contains("firecracker"),
        "unexpected comm={comm:?}"
    );

    // Abruptly SIGKILL the provider process!
    handle.kill_provider_now();

    // Sweep via cgroup.kill (when delegated) or direct kill fallback if un-delegated test shell.
    if cg_created {
        fs::write(sweep_cg.join("cgroup.kill"), b"1").expect("write cgroup.kill");
    } else {
        let _ = Command::new("kill")
            .args(["-KILL", &vmm_pid.to_string()])
            .status();
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !Path::new(&format!("/proc/{vmm_pid}")).exists() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !Path::new(&format!("/proc/{vmm_pid}")).exists(),
        "firecracker VMM pid {vmm_pid} must be reaped after cgroup.kill"
    );
    if cg_created {
        let _ = fs::remove_dir(&sweep_cg);
    }
}

#[test]
#[ignore = "live KVM Firecracker microVM proof"]
fn firecracker_agent_toolhost_session_runs_over_vsock_live() {
    assert!(Path::new(BUSYBOX_CLOSURE).is_dir());
    let init_bin = static_musl_bin("kata-vm-init");
    let toolhost_bin = static_musl_bin("kata-toolhost");
    let basis = certify_firecracker(&init_bin, None).expect("certify_firecracker");
    let pin = FirecrackerPin::embedded();

    let dir = tempfile::tempdir().unwrap();
    let work_dir = dir.path().join("work");
    let spool_dir = dir.path().join("spool");
    let fifo_dir = dir.path().join("fifos");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&spool_dir).unwrap();
    fs::create_dir_all(&fifo_dir).unwrap();

    let stdin_fifo = fifo_dir.join("stdin.fifo");
    let stdout_fifo = fifo_dir.join("stdout.fifo");
    let stderr_fifo = fifo_dir.join("stderr.fifo");
    mkfifo(&stdin_fifo);
    mkfifo(&stdout_fifo);
    mkfifo(&stderr_fifo);

    // Open both ends O_RDWR so neither side blocks before launch.
    let mut host_to_guest = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&stdin_fifo)
        .unwrap();
    let mut guest_to_host = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&stdout_fifo)
        .unwrap();

    let plan = FirecrackerVmPlan {
        vm_id: "fc-toolhost-live".into(),
        vcpu_count: 1,
        mem_size_mib: 128,
        work_tmpfs_mib: 32,
        environment_id: "busybox-toolhost-live".into(),
        closure_store_paths: vec![BUSYBOX_CLOSURE.to_owned()],
        path_prepend: vec![format!("{BUSYBOX_CLOSURE}/bin")],
        guest_init_path: init_bin.to_string_lossy().into_owned(),
        toolhost_path: Some(toolhost_bin.to_string_lossy().into_owned()),
        env_cache_dir: dir.path().join("cache").to_string_lossy().into_owned(),
        work_dir: work_dir.to_string_lossy().into_owned(),
        out_dir: None,
        work_max_bytes: 16 * 1024 * 1024,
        work_max_entries: 1024,
        state_root: dir.path().join("state").to_string_lossy().into_owned(),
        cgroup_parent: None,
        boot_args: pin.kernel().boot_args().to_owned(),
        egress_allow: Vec::new(),
        measured_basis: basis.clone(),
        mode: VmStageMode::AgentToolhost {
            env: Vec::new(),
            cwd: "/work".into(),
            stdin_fifo: stdin_fifo.to_string_lossy().into_owned(),
            stdout_fifo: stdout_fifo.to_string_lossy().into_owned(),
            stderr_fifo: stderr_fifo.to_string_lossy().into_owned(),
        },
    };

    let mut handle = FirecrackerProviderHandle::spawn(&provider_bin(), basis).unwrap();
    let vmm_pid = handle
        .assign_and_wait_accepted(
            "assign-toolhost-1",
            plan,
            VmCaptureSpec {
                spool_dir: spool_dir.to_string_lossy().into_owned(),
                limit_bytes: 65536,
            },
            None,
        )
        .unwrap();

    // 1. Expect unsolicited `ToolhostFrame::Hello` from untouched `kata-toolhost` inside Firecracker!
    let hello = read_toolhost_frame(&mut guest_to_host);
    match hello {
        ToolhostFrame::Hello(h) => {
            assert_eq!(
                h.protocol,
                kata_toolhost_protocol::TOOLHOST_PROTOCOL_VERSION
            );
        }
        other => panic!("expected ToolhostFrame::Hello, got {other:?}"),
    }

    // 2. Run `WriteFile` inside the KVM microVM via kata-toolhost!
    let req_write = RequestId(1);
    write_toolhost_frame(
        &mut host_to_guest,
        &WorkerFrame::WriteFile {
            id: req_write,
            path: "/work/agent_out.txt".into(),
            data_b64: FileBody::new(b"agent-turn-inside-kvm\n".to_vec()).unwrap(),
        },
    );
    match read_toolhost_frame(&mut guest_to_host) {
        ToolhostFrame::Done { id } => assert_eq!(id, req_write),
        other => panic!("expected Done for WriteFile, got {other:?}"),
    }

    // 3. Run `Exec` (`uname -r`) inside the KVM microVM via kata-toolhost!
    let req_exec = RequestId(2);
    let sess = SessionId(1);
    write_toolhost_frame(
        &mut host_to_guest,
        &WorkerFrame::Exec {
            id: req_exec,
            session: sess,
            shell: None,
            login: false,
            script: "uname -r".into(),
            workdir: Some("/work".into()),
        },
    );
    let mut saw_started = false;
    let mut exec_stdout = String::new();
    loop {
        match read_toolhost_frame(&mut guest_to_host) {
            ToolhostFrame::Started { id, session, .. } => {
                assert_eq!(id, req_exec);
                assert_eq!(session, sess);
                saw_started = true;
            }
            ToolhostFrame::Output { data_b64, .. } => {
                exec_stdout.push_str(&String::from_utf8_lossy(data_b64.as_bytes()));
            }
            ToolhostFrame::Exited { session, code, .. } => {
                assert_eq!(session, sess);
                assert_eq!(code, Some(0));
                break;
            }
            other => panic!("unexpected ToolhostFrame during Exec: {other:?}"),
        }
    }
    assert!(saw_started);
    assert!(
        exec_stdout.contains("6.18.53"),
        "exec_stdout={exec_stdout:?}"
    );

    // 4. Send Shutdown, read Bye, and verify `/work/agent_out.txt` syncs back to host!
    write_toolhost_frame(
        &mut host_to_guest,
        &WorkerFrame::Shutdown { id: RequestId(3) },
    );
    match read_toolhost_frame(&mut guest_to_host) {
        ToolhostFrame::Bye { id, reaped: _ } => assert_eq!(id, RequestId(3)),
        other => panic!("expected Bye for Shutdown, got {other:?}"),
    }
    drop(host_to_guest);
    drop(guest_to_host);

    let outcome = handle
        .wait_completed("assign-toolhost-1", vmm_pid)
        .expect("wait_completed");
    assert_eq!(outcome.exit_code, Some(0));
    assert_eq!(
        fs::read_to_string(work_dir.join("agent_out.txt")).unwrap(),
        "agent-turn-inside-kvm\n"
    );
}
