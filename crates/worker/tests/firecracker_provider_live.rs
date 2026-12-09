//! Live KVM containment and adversarial proof suite for
//! `kata-provider-firecracker` + `kata-vm-init` (ADR 0006).
//!
//! Every live cell boots the pinned minimal `linux-6.18.53` `vmlinux` kernel
//! inside the pinned `firecracker 1.16.1` VMM (`--no-api --config-file`) on
//! real `/dev/kvm`, and verifies outcomes exclusively through external
//! observers (host filesystem, `/proc/<vmm_pid>`, independent host TCP servers,
//! and raw `kata-toolhost-protocol` frames).

#![forbid(unsafe_code)]

#[path = "../../agent-nanocode/tests/fixtures/mock_provider.rs"]
#[allow(dead_code)]
mod mock_provider;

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
        env_erofs_path: None,
        env_erofs_sha256: None,
        sh_path: None,
        busybox_path: None,
        env_path: None,
        ssl_cert_file: None,
        path_prepend: vec![format!("{BUSYBOX_CLOSURE}/bin")],
        guest_init_path: init_bin.to_string_lossy().into_owned(),
        toolhost_path: None,
        harness_path: None,
        env_cache_dir: env_cache.to_string_lossy().into_owned(),
        work_dir: work_dir.to_string_lossy().into_owned(),
        out_dir: None,
        work_max_bytes: 16 * 1024 * 1024,
        work_max_entries: 1024,
        state_root: state_root.to_string_lossy().into_owned(),
        cgroup_parent: None,
        boot_args: pin.kernel().boot_args().to_owned(),
        egress_allow: Vec::new(),
        build_cache_socket: None,
        measured_basis: basis.clone(),
        snapshot: None,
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
            env_erofs_path: None,
            env_erofs_sha256: None,
            sh_path: None,
            busybox_path: None,
            env_path: None,
            ssl_cert_file: None,
            path_prepend: vec![format!("{BUSYBOX_CLOSURE}/bin")],
            guest_init_path: init_bin.to_string_lossy().into_owned(),
            toolhost_path: None,
            harness_path: None,
            env_cache_dir: dir.path().join("cache").to_string_lossy().into_owned(),
            work_dir: work_dir.to_string_lossy().into_owned(),
        out_dir: None,
            work_max_bytes: 1024 * 1024,
            work_max_entries: 128,
            state_root: dir.path().join("state").to_string_lossy().into_owned(),
            cgroup_parent: None,
            boot_args: pin.kernel().boot_args().to_owned(),
            egress_allow: Vec::new(),
            build_cache_socket: None,
            measured_basis: basis.clone(),
            snapshot: None,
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
            env_erofs_path: None,
            env_erofs_sha256: None,
            sh_path: None,
            busybox_path: None,
            env_path: None,
            ssl_cert_file: None,
            path_prepend: vec![format!("{BUSYBOX_CLOSURE}/bin")],
            guest_init_path: init_bin.to_string_lossy().into_owned(),
            toolhost_path: None,
            harness_path: None,
            env_cache_dir: dir.path().join("cache").to_string_lossy().into_owned(),
            work_dir: work_dir.to_string_lossy().into_owned(),
            out_dir: None,
            work_max_bytes: 1024 * 1024,
            work_max_entries: 128,
            state_root: dir.path().join("state").to_string_lossy().into_owned(),
            cgroup_parent: None,
            boot_args: pin.kernel().boot_args().to_owned(),
            egress_allow: vec![allowed_addr.to_string()],
            build_cache_socket: None,
            measured_basis: basis.clone(),
            snapshot: None,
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
        env_erofs_path: None,
        env_erofs_sha256: None,
        sh_path: None,
        busybox_path: None,
        env_path: None,
        ssl_cert_file: None,
        path_prepend: vec![format!("{BUSYBOX_CLOSURE}/bin")],
        guest_init_path: init_bin.to_string_lossy().into_owned(),
        toolhost_path: None,
        harness_path: None,
        env_cache_dir: dir.path().join("cache").to_string_lossy().into_owned(),
        work_dir: work_dir.to_string_lossy().into_owned(),
        out_dir: None,
        work_max_bytes: 1024 * 1024,
        work_max_entries: 128,
        state_root: dir.path().join("state").to_string_lossy().into_owned(),
        cgroup_parent: cg_created.then(|| sweep_cg.to_string_lossy().into_owned()),
        boot_args: pin.kernel().boot_args().to_owned(),
        egress_allow: Vec::new(),
        build_cache_socket: None,
        measured_basis: basis.clone(),
        snapshot: None,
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
        env_erofs_path: None,
        env_erofs_sha256: None,
        sh_path: None,
        busybox_path: None,
        env_path: None,
        ssl_cert_file: None,
        path_prepend: vec![format!("{BUSYBOX_CLOSURE}/bin")],
        guest_init_path: init_bin.to_string_lossy().into_owned(),
        toolhost_path: Some(toolhost_bin.to_string_lossy().into_owned()),
        harness_path: None,
        env_cache_dir: dir.path().join("cache").to_string_lossy().into_owned(),
        work_dir: work_dir.to_string_lossy().into_owned(),
        out_dir: None,
        work_max_bytes: 16 * 1024 * 1024,
        work_max_entries: 1024,
        state_root: dir.path().join("state").to_string_lossy().into_owned(),
        cgroup_parent: None,
        boot_args: pin.kernel().boot_args().to_owned(),
        egress_allow: Vec::new(),
        build_cache_socket: None,
        measured_basis: basis.clone(),
        snapshot: None,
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

#[test]
#[ignore = "live KVM Firecracker microVM proof"]
fn firecracker_prebuilt_nix_erofs_python_and_content_plane_cache_live() {
    use kata_content_contract::{
        AttemptContentBudget, AttemptPolicyRegistry, AttemptReadSet, ContentPlane as _,
    };
    use kata_content_plane::local::LocalCasContentPlane;
    use kata_content_plane::node_cache::NodeContentCache;
    use kata_core::store::cas::CasStore;
    use kata_firecracker_protocol::ErofsEnvManifest;
    use kata_types::cache::CasAddress;
    use kata_worker::firecracker_driver::FirecrackerEnvErofs;
    use std::str::FromStr as _;

    // Build/locate the deterministic Nix-built Python EROFS closure (`nix/erofs-envs.nix#python`).
    let nix_out = Command::new("nix")
        .args([
            "build",
            "--no-link",
            "--print-out-paths",
            "-f",
            "nix/erofs-envs.nix",
            "python",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR").to_owned() + "/../..")
        .output()
        .expect("invoke nix build nix/erofs-envs.nix python");
    assert!(
        nix_out.status.success(),
        "nix build python erofs failed: {}",
        String::from_utf8_lossy(&nix_out.stderr)
    );
    let env_dir = PathBuf::from(String::from_utf8_lossy(&nix_out.stdout).trim());
    let erofs_src = env_dir.join("env.erofs");
    let manifest =
        ErofsEnvManifest::from_file(&env_dir.join("manifest.json")).expect("parse manifest.json");
    assert_eq!(manifest.label, "kata-python");

    // Store the deterministic EROFS image in ContentPlane and resolve it through NodeContentCache
    // (identical trait path to Topology B Cloudflare R2).
    let dir = tempfile::tempdir().unwrap();
    let cas = Arc::new(CasStore::open(dir.path().join("cas.db"), dir.path().join("cas")).unwrap());
    let policies = Arc::new(AttemptPolicyRegistry::new());
    let plane = Arc::new(LocalCasContentPlane::new(cas, Arc::clone(&policies)));
    let cache =
        Arc::new(NodeContentCache::open(dir.path().join("nvme-cache"), 512 * 1024 * 1024).unwrap());
    let addr =
        CasAddress::from_str(&format!("{}.sha256", manifest.sha256)).expect("sha256 CasAddress");
    let erofs_bytes = fs::read(&erofs_src).expect("read env.erofs");

    let rt = tokio::runtime::Runtime::new().unwrap();
    let resolved = rt.block_on(async {
        let budget = AttemptContentBudget {
            max_bytes: 512 * 1024 * 1024,
            max_objects: 64,
        };
        policies.register_attempt("erofs-upload", budget, AttemptReadSet::default());
        plane
            .put_bytes("erofs-upload", addr, erofs_bytes)
            .await
            .expect("put env.erofs into content plane");

        let mut reads = AttemptReadSet::default();
        reads.insert(addr);
        policies.register_attempt("py-stage-1", budget, reads);

        let env_src = FirecrackerEnvErofs::ContentPlane {
            plane: Arc::clone(&plane) as Arc<dyn kata_content_contract::ContentPlane>,
            cache: Arc::clone(&cache),
            manifest: manifest.clone(),
        };
        env_src
            .resolve("py-stage-1")
            .await
            .expect("resolve erofs from cache/plane")
    });
    assert_eq!(cache.stats().pinned_object_count, 1);

    let init_bin = static_musl_bin("kata-vm-init");
    let basis = certify_firecracker(&init_bin, None).expect("certify_firecracker");
    let pin = FirecrackerPin::embedded();

    let work_dir = dir.path().join("work");
    let spool_dir = dir.path().join("spool");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&spool_dir).unwrap();

    // Write a `#!/usr/bin/env python3` executable script into `/work` to verify:
    //   1. Dynamically-linked glibc + python3 runs off read-only `/dev/vdb` `/nix/store` EROFS
    //   2. `/usr/bin/env` shebang wiring works
    //   3. `SSL_CERT_FILE` points to the closure's CA bundle and is readable
    //   4. `/nix/store` is strictly read-only (`EROFS`)
    let script_path = work_dir.join("check.py");
    fs::write(
        &script_path,
        r"#!/usr/bin/env python3
import json, os, platform, sys
ca = os.environ.get('SSL_CERT_FILE', '')
ca_exists = bool(ca) and os.path.isfile(ca)
ro_ok = False
try:
    open('/nix/store/.should_fail', 'w').write('x')
except OSError:
    ro_ok = True
out = {
    'python': sys.version.split()[0],
    'kernel': platform.release(),
    'ca_exists': ca_exists,
    'nix_store_ro': ro_ok,
}
open('/work/py_result.json', 'w').write(json.dumps(out))
print('PY_OK', out['python'], out['kernel'])
",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let plan = FirecrackerVmPlan {
        vm_id: "fc-py-erofs-v2".into(),
        vcpu_count: 1,
        mem_size_mib: 256,
        work_tmpfs_mib: 64,
        environment_id: "kata-python-erofs-v2".into(),
        closure_store_paths: Vec::new(),
        env_erofs_path: Some(resolved.erofs_path.to_string_lossy().into_owned()),
        env_erofs_sha256: Some(resolved.sha256.clone()),
        sh_path: resolved.sh_path.clone(),
        busybox_path: resolved.busybox_path.clone(),
        env_path: resolved.env_path.clone(),
        ssl_cert_file: resolved.ssl_cert_file.clone(),
        path_prepend: resolved.path_prepend.clone(),
        guest_init_path: init_bin.to_string_lossy().into_owned(),
        toolhost_path: None,
        harness_path: None,
        env_cache_dir: dir.path().join("env-cache").to_string_lossy().into_owned(),
        work_dir: work_dir.to_string_lossy().into_owned(),
        out_dir: None,
        work_max_bytes: 16 * 1024 * 1024,
        work_max_entries: 1024,
        state_root: dir.path().join("state").to_string_lossy().into_owned(),
        cgroup_parent: None,
        boot_args: pin.kernel().boot_args().to_owned(),
        egress_allow: Vec::new(),
        build_cache_socket: None,
        measured_basis: basis.clone(),
        snapshot: None,
        mode: VmStageMode::Shell {
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "set -e; git --version; /work/check.py".into(),
            ],
            env: Vec::new(),
            cwd: "/work".into(),
        },
    };

    let mut handle = FirecrackerProviderHandle::spawn(&provider_bin(), basis).unwrap();
    let vmm_pid = handle
        .assign_and_wait_accepted(
            "assign-py-erofs-1",
            plan,
            VmCaptureSpec {
                spool_dir: spool_dir.to_string_lossy().into_owned(),
                limit_bytes: 65536,
            },
            None,
        )
        .unwrap();
    let outcome = handle.wait_completed("assign-py-erofs-1", vmm_pid).unwrap();
    drop(resolved);
    assert_eq!(cache.stats().pinned_object_count, 0);

    let stdout = fs::read_to_string(spool_dir.join("stdout")).unwrap();
    let stderr = fs::read_to_string(spool_dir.join("stderr")).unwrap();
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "stdout={stdout:?}\nstderr={stderr:?}"
    );
    assert!(stdout.contains("git version"), "stdout={stdout:?}");
    assert!(stdout.contains("PY_OK 3."), "stdout={stdout:?}");

    let py_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(work_dir.join("py_result.json")).unwrap())
            .expect("parse py_result.json");
    assert_eq!(py_json["kernel"], "6.18.53");
    assert_eq!(py_json["ca_exists"], true);
    assert_eq!(py_json["nix_store_ro"], true);
}

#[test]
#[ignore = "live KVM Firecracker microVM proof"]
fn firecracker_tampered_env_erofs_is_refused_fail_closed_live() {
    let init_bin = static_musl_bin("kata-vm-init");
    let basis = certify_firecracker(&init_bin, None).expect("certify_firecracker");
    let pin = FirecrackerPin::embedded();

    let dir = tempfile::tempdir().unwrap();
    let work_dir = dir.path().join("work");
    let spool_dir = dir.path().join("spool");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&spool_dir).unwrap();
    let bogus_erofs = dir.path().join("tampered.erofs");
    fs::write(&bogus_erofs, b"not-a-valid-erofs-with-wrong-sha").unwrap();

    let plan = FirecrackerVmPlan {
        vm_id: "fc-tamper-v2".into(),
        vcpu_count: 1,
        mem_size_mib: 128,
        work_tmpfs_mib: 32,
        environment_id: "tamper-test".into(),
        closure_store_paths: Vec::new(),
        env_erofs_path: Some(bogus_erofs.to_string_lossy().into_owned()),
        env_erofs_sha256: Some("0".repeat(64)),
        sh_path: None,
        busybox_path: None,
        env_path: None,
        ssl_cert_file: None,
        path_prepend: Vec::new(),
        guest_init_path: init_bin.to_string_lossy().into_owned(),
        toolhost_path: None,
        harness_path: None,
        env_cache_dir: dir.path().join("cache").to_string_lossy().into_owned(),
        work_dir: work_dir.to_string_lossy().into_owned(),
        out_dir: None,
        work_max_bytes: 1024 * 1024,
        work_max_entries: 128,
        state_root: dir.path().join("state").to_string_lossy().into_owned(),
        cgroup_parent: None,
        boot_args: pin.kernel().boot_args().to_owned(),
        egress_allow: Vec::new(),
        build_cache_socket: None,
        measured_basis: basis.clone(),
        snapshot: None,
        mode: VmStageMode::Shell {
            argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
            env: Vec::new(),
            cwd: "/work".into(),
        },
    };

    let mut handle = FirecrackerProviderHandle::spawn(&provider_bin(), basis).unwrap();
    let err = handle
        .assign_and_wait_accepted(
            "assign-tamper-1",
            plan,
            VmCaptureSpec {
                spool_dir: spool_dir.to_string_lossy().into_owned(),
                limit_bytes: 65536,
            },
            None,
        )
        .expect_err("tampered env_erofs must refuse fail-closed before launch");
    let msg = err.to_string();
    assert!(
        msg.contains("artifact_digest_mismatch") || msg.contains("env_erofs"),
        "unexpected refusal message: {msg}"
    );
}

#[test]
#[ignore = "live KVM Firecracker microVM proof"]
fn firecracker_s4_in_capsule_harness_and_code_mode_live() {
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::ExitStatus;

    use async_trait::async_trait;
    use kata_agent::adapter::session::CancelToken;
    use kata_agent::adapter::{
        AgentAdapter, AttemptScope, InteractiveProcess, SessionSeed, Signal, TurnOutcome,
    };
    use kata_login_store::WorkerAuth;
    use kata_types::agent::{AdapterKind, HarnessCredential, Prompt};
    use kata_types::error::{KataError, KataResult};
    use kata_types::execution_contract::{
        ArtifactId, CapsuleBudgets, CapsuleId, GuestAccess, GuestMapping, GuestPath,
    };
    use kata_types::primitives::ContentHash;
    use kata_types::redaction::LiftedSecrets;
    use kata_worker::harness_adapter::CapsuleHarnessAdapter;
    use kata_worker::harness_relay::TestEndpoint;
    use mock_provider::{MockProvider, code_reply, exec_command_reply, message_reply, usage};
    use serde_json::json;
    use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite};
    use tokio::net::unix::pipe;

    struct VsockFifoProcess {
        handle: Arc<tokio::sync::Mutex<Option<FirecrackerProviderHandle>>>,
        assignment_id: String,
        vmm_pid: u32,
        stdin: Option<pipe::Sender>,
        stdout: Option<pipe::Receiver>,
        stderr: Option<pipe::Receiver>,
        exit: Option<ExitStatus>,
    }

    #[async_trait]
    impl InteractiveProcess for VsockFifoProcess {
        fn take_stdin(&mut self) -> Option<Box<dyn AsyncWrite + Send + Unpin>> {
            self.stdin
                .take()
                .map(|s| Box::new(s) as Box<dyn AsyncWrite + Send + Unpin>)
        }

        fn take_stdout(&mut self) -> Option<Box<dyn AsyncRead + Send + Unpin>> {
            self.stdout
                .take()
                .map(|r| Box::new(r) as Box<dyn AsyncRead + Send + Unpin>)
        }

        fn take_stderr(&mut self) -> Option<Box<dyn AsyncRead + Send + Unpin>> {
            self.stderr
                .take()
                .map(|r| Box::new(r) as Box<dyn AsyncRead + Send + Unpin>)
        }

        async fn signal(&mut self, signal: Signal) -> KataResult<()> {
            let sig = match signal {
                Signal::Interrupt => rustix::process::Signal::INT,
                Signal::Terminate => rustix::process::Signal::TERM,
                Signal::Kill => rustix::process::Signal::KILL,
            };
            if let Some(pid) = rustix::process::Pid::from_raw(self.vmm_pid.cast_signed()) {
                let _ = rustix::process::kill_process(pid, sig);
            }
            Ok(())
        }

        async fn wait(&mut self) -> KataResult<ExitStatus> {
            if let Some(status) = self.exit {
                return Ok(status);
            }
            let maybe_handle = self.handle.lock().await.take();
            let Some(handle) = maybe_handle else {
                let status = ExitStatus::from_raw(0);
                self.exit = Some(status);
                return Ok(status);
            };
            let assign_id = self.assignment_id.clone();
            let vmm_pid = self.vmm_pid;
            let outcome =
                tokio::task::spawn_blocking(move || handle.wait_completed(&assign_id, vmm_pid))
                    .await
                    .map_err(|e| KataError::Internal(format!("join firecracker wait: {e}")))??;
            assert_eq!(
                outcome.exit_code,
                Some(0),
                "Firecracker microVM must exit cleanly with code 0: {outcome:?}"
            );
            let raw = if let Some(sig) = outcome.signal {
                sig & 0x7f
            } else {
                (outcome.exit_code.unwrap_or(1) & 0xff) << 8
            };
            let status = ExitStatus::from_raw(raw);
            self.exit = Some(status);
            Ok(status)
        }
    }

    assert!(Path::new(BUSYBOX_CLOSURE).is_dir());
    let init_bin = static_musl_bin("kata-vm-init");
    let toolhost_bin = static_musl_bin("kata-toolhost");
    let harness_bin = static_musl_bin("kata-harness");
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

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime for firecracker S4 proof");

    rt.block_on(async {
        let stdin = pipe::OpenOptions::new()
            .read_write(true)
            .open_sender(&stdin_fifo)
            .expect("open stdin fifo sender");
        let stdout = pipe::OpenOptions::new()
            .open_receiver(&stdout_fifo)
            .expect("open stdout fifo receiver");
        let mut stderr_rx = pipe::OpenOptions::new()
            .open_receiver(&stderr_fifo)
            .expect("open stderr fifo receiver");
        let stderr_buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let stderr_sink = Arc::clone(&stderr_buf);
        let stderr_task = tokio::spawn(async move {
            let mut tmp = [0u8; 4096];
            while let Ok(n) = stderr_rx.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
                stderr_sink.lock().unwrap().extend_from_slice(&tmp[..n]);
            }
        });

        let plan = FirecrackerVmPlan {
            vm_id: "fc-s4-harness-live".into(),
            vcpu_count: 1,
            mem_size_mib: 512,
            work_tmpfs_mib: 64,
            environment_id: "busybox-s4-harness-live".into(),
            closure_store_paths: vec![BUSYBOX_CLOSURE.to_owned()],
            env_erofs_path: None,
            env_erofs_sha256: None,
            sh_path: None,
            busybox_path: None,
            env_path: None,
            ssl_cert_file: None,
            path_prepend: vec![format!("{BUSYBOX_CLOSURE}/bin")],
            guest_init_path: init_bin.to_string_lossy().into_owned(),
            toolhost_path: Some(toolhost_bin.to_string_lossy().into_owned()),
            harness_path: Some(harness_bin.to_string_lossy().into_owned()),
            env_cache_dir: dir.path().join("cache").to_string_lossy().into_owned(),
            work_dir: work_dir.to_string_lossy().into_owned(),
            out_dir: None,
            work_max_bytes: 16 * 1024 * 1024,
            work_max_entries: 1024,
            state_root: dir.path().join("state").to_string_lossy().into_owned(),
            cgroup_parent: None,
            boot_args: pin.kernel().boot_args().to_owned(),
            egress_allow: Vec::new(),
            build_cache_socket: None,
            measured_basis: basis.clone(),
            snapshot: None,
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
                "assign-fc-s4-1",
                plan,
                VmCaptureSpec {
                    spool_dir: spool_dir.to_string_lossy().into_owned(),
                    limit_bytes: 65536,
                },
                None,
            )
            .expect("assign Firecracker S4 microVM");

        let probe_script = r#"set -u
nics="$(ls /sys/class/net | tr '\n' ',' | sed 's/,$//')"
hw_nics=0
for d in /sys/class/net/*/device; do
    if [ -e "$d" ]; then
        hw_nics=$((hw_nics + 1))
    fi
done
hpid=""
for p in /proc/[0-9]*; do
    if [ -r "$p/comm" ] && [ "$(cat "$p/comm" 2>/dev/null)" = "kata-harness" ]; then
        hpid="${p#/proc/}"
        break
    fi
done
if [ -z "$hpid" ]; then
    echo "HARNESS_PID=MISSING" > /work/fc-s4-probe.txt
    exit 1
fi
mem_err="$(dd if="/proc/$hpid/mem" bs=1 count=1 2>&1 >/dev/null || true)"
case "$mem_err" in
    *"Permission denied"*|*"Operation not permitted"*) mem_res="EACCES" ;;
    *) mem_res="UNEXPECTED:$mem_err" ;;
esac
h_cap="$(awk '/^CapEff:/ { print $2 }' "/proc/$hpid/status")"
s_cap="$(awk '/^CapEff:/ { print $2 }' /proc/self/status)"
kernel="$(uname -r)"
printf 'FC_S4_KVM_PROOF_OK\n' > /work/fc-s4-proof.txt
cat > /work/fc-s4-probe.txt <<EOF
NICS=$nics
HW_NICS=$hw_nics
HARNESS_PID=$hpid
MEM_OPEN=$mem_res
HARNESS_CAP_EFF=$h_cap
SELF_CAP_EFF=$s_cap
KERNEL=$kernel
EOF
cat /work/fc-s4-probe.txt
"#;

        let mock = MockProvider::start(vec![
            exec_command_reply(
                "fc1",
                &json!({ "cmd": probe_script, "yield_time_ms": 15_000 }),
                usage(10, 0, 10),
            ),
            code_reply(
                "fc2",
                "const sum = Array.from({ length: 50 }, (_, i) => i + 1).reduce((a, b) => a + b, 0);\n\
                 text('FC_CM_SUM=' + sum);",
                usage(10, 0, 10),
            ),
            message_reply("fc3", "fc_s4_complete", usage(5, 0, 5)),
        ])
        .await;

        let scope = AttemptScope::new(
            ulid::Ulid::new(),
            SessionSeed::new(ContentHash::new([0x5a; 32])),
            vec![GuestMapping {
                artifact: ArtifactId(ContentHash::new([1; 32])),
                guest_path: GuestPath::new("/work".to_owned()).unwrap(),
                access: GuestAccess::ReadWrite,
            }],
            CapsuleBudgets {
                wall_time_ms: 90_000,
                output_bytes: 1 << 20,
                memory_bytes: 512 << 20,
                process_count: 64,
                result_bytes: 4 << 20,
                result_entries: 128,
                work_delta_bytes: kata_types::execution_contract::CAPSULE_WORK_DELTA_BYTES,
                work_delta_entries: kata_types::execution_contract::CAPSULE_WORK_DELTA_ENTRIES,
            },
            CapsuleId(ContentHash::new([0x77; 32])),
            LiftedSecrets::none(),
        );

        let proc = Box::new(VsockFifoProcess {
            handle: Arc::new(tokio::sync::Mutex::new(Some(handle))),
            assignment_id: "assign-fc-s4-1".to_owned(),
            vmm_pid,
            stdin: Some(stdin),
            stdout: Some(stdout),
            stderr: None,
            exit: None,
        });

        let mut session = CapsuleHarnessAdapter::openai()
            .with_endpoint(TestEndpoint {
                url: mock.url.clone(),
                websocket_url: None,
            })
            .open(scope, proc)
            .expect("open CapsuleHarnessAdapter over Firecracker vsock FIFOs");

        let prompt = Prompt {
            text: "probe Firecracker guest hardening and run Code Mode".to_owned(),
            provider: None,
            model_hint: Some("gpt-6-luna".into()),
            effort_hint: None,
            output_schema: None,
            credential: Some(HarnessCredential::new(WorkerAuth::api_key(
                AdapterKind::NanocodeOpenai,
                "sk-fc-s4-mock".to_owned(),
            ))),
        };

        let outcome = tokio::time::timeout(
            Duration::from_secs(60),
            session.prompt(&prompt, &CancelToken::new()),
        )
        .await
        .expect("Firecracker S4 turn finished within 60s");
        let stderr_text = String::from_utf8_lossy(&stderr_buf.lock().unwrap()).into_owned();
        let TurnOutcome::Completed { response, .. } = &outcome else {
            panic!("expected Completed inside Firecracker microVM, got {outcome:?}\nstderr:\n{stderr_text}");
        };
        assert_eq!(response, "fc_s4_complete");

        let requests = mock.requests();
        assert_eq!(
            requests.len(),
            3,
            "expected 3 model calls (shell probe, Code Mode JS, final)"
        );
        let req3 = requests[2].to_string();
        assert!(
            req3.contains("FC_CM_SUM=1275"),
            "Code Mode JS inside KVM guest must return FC_CM_SUM=1275: {req3}"
        );

        let close_report = session.close().await;
        assert!(
            close_report.teardown().is_confirmed(),
            "Firecracker VMM must exit cleanly on Shutdown: {close_report:?}"
        );
        let _ = stderr_task.await;

        // Independently verify synced /work files on host disk after clean VMM exit.
        assert_eq!(
            fs::read_to_string(work_dir.join("fc-s4-proof.txt")).expect("read fc-s4-proof.txt"),
            "FC_S4_KVM_PROOF_OK\n"
        );
        let probe =
            fs::read_to_string(work_dir.join("fc-s4-probe.txt")).expect("read fc-s4-probe.txt");
        let mut fields = std::collections::BTreeMap::new();
        for line in probe.lines() {
            if let Some((k, v)) = line.split_once('=') {
                fields.insert(k.to_owned(), v.to_owned());
            }
        }
        let nics_raw = fields.get("NICS").map_or("", String::as_str);
        let nic_list: Vec<&str> = nics_raw.split(',').filter(|s| !s.is_empty()).collect();
        assert!(
            nic_list.contains(&"lo")
                && nic_list.iter().all(|iface| *iface == "lo" || *iface == "sit0"),
            "Firecracker microVM must have ZERO eth0/virtio NIC (only lo/sit0):\n{probe}"
        );
        assert_eq!(
            fields.get("HW_NICS").map(String::as_str),
            Some("0"),
            "Firecracker microVM must have ZERO hardware/virtio /sys/class/net/*/device NICs:\n{probe}"
        );
        assert_eq!(
            fields.get("MEM_OPEN").map(String::as_str),
            Some("EACCES"),
            "/proc/<harness_pid>/mem must fail EACCES inside KVM guest:\n{probe}"
        );
        assert_eq!(
            fields.get("HARNESS_CAP_EFF").map(String::as_str),
            Some("0000000000000000"),
            "kata-harness CapEff must be 0 inside KVM guest:\n{probe}"
        );
        assert_eq!(
            fields.get("SELF_CAP_EFF").map(String::as_str),
            Some("0000000000000000"),
            "tool shell CapEff must be 0 inside KVM guest:\n{probe}"
        );
        assert!(
            fields
                .get("KERNEL")
                .is_some_and(|k| k.contains("6.18.53")),
            "expected pinned Firecracker guest kernel 6.18.53:\n{probe}"
        );
        assert!(
            !Path::new(&format!("/proc/{vmm_pid}")).exists(),
            "Firecracker VMM pid {vmm_pid} must be reaped after clean exit"
        );
    });
}

#[test]
#[ignore = "live KVM Firecracker microVM build_cache over virtio-vsock proof"]
fn firecracker_build_cache_vsock_live() {
    use std::collections::BTreeMap;

    use kata_content_plane::build_cache::{
        BuildCacheKey, BuildCacheNamespace, BuildCacheStore as _, LocalBuildCacheStore,
    };
    use kata_content_plane::r2_sigv4::sha256_hex;
    use kata_program::execution_program::{
        compile_starlark_execution_program, lower_stage_operation,
    };
    use kata_types::error::KataResult;
    use kata_types::execution_contract::{
        ArtifactId, ArtifactPrivacy, BuildCacheMode, Capsule, EnvironmentId, GuestPath,
        OccurrenceId, PlatformRef,
    };
    use kata_types::nix_environment::{
        ClosureEntry, IntegrityPolicy, NarVerification, NixEnvironmentManifest, Provenance,
        RetentionClass, RetentionIntent, StorePath,
    };
    use kata_types::primitives::{ContentHash, ObjectId};
    use kata_types::sandbox::{ExecBackend, FsPolicy, NetPolicy, SandboxDirective};
    use kata_types::tree_artifact::TreeManifest;
    use kata_types::workflow::StageId;
    use kata_worker::build_cache_bridge::{
        BUILD_CACHE_GUEST_PORT, KATA_BUILD_CACHE_URL_ENV, SCCACHE_WEBDAV_ENDPOINT_ENV,
        SCCACHE_WEBDAV_RW_MODE_ENV,
    };
    use kata_worker::firecracker_driver::{FirecrackerBinaries, FirecrackerStageDriver};
    use kata_worker::firecracker_snapshot::WarmSnapshotConfig;
    use kata_worker::materialize::{BlobSource, StorePathProbe, TreeResolver};
    use kata_worker::oci_driver::{CapsuleDriver as _, OciStageRequest};
    use kata_workflow::capsule_assembly::{
        NodeBudgetDefaults, RenderedCommand, assemble_capsule, empty_tree_artifact,
    };
    use smol_str::SmolStr;

    const BUSYBOX_NAR_HASH: &str = "sha256-d7JNm1d4Wo1oSA2pvoRLt1vqyAhSlIsjE0GckcLiSeA=";
    const BUSYBOX_NAR_SIZE: u64 = 1_495_056;
    const SCOPE: &str = "fc-vsock-proj";
    const CAS_PAYLOAD: &str = "kata-firecracker-vsock-cas-rlib-v1:0123456789abcdef\n";
    const WEBDAV_PAYLOAD: &str = "kata-firecracker-vsock-webdav-rlib-v1:fedcba9876543210\n";

    struct EmptyTrees;
    impl TreeResolver for EmptyTrees {
        fn tree_manifest(&self, _artifact: ArtifactId) -> KataResult<TreeManifest> {
            TreeManifest::new(vec![])
        }
        fn tree_reference(
            &self,
            artifact: ArtifactId,
        ) -> KataResult<kata_types::execution_contract::ArtifactRef> {
            panic!("empty-tree fixture resolves manifests only ({artifact:?})")
        }
    }

    struct BytesForbidden;
    impl BlobSource for BytesForbidden {
        fn read_verified(
            &self,
            object: ObjectId,
            _expected: u64,
            _maximum: u64,
        ) -> KataResult<Vec<u8>> {
            panic!("no blob reads expected ({object:?})")
        }
    }

    struct RealStore;
    impl StorePathProbe for RealStore {
        fn inspect(
            &self,
            path: &StorePath,
        ) -> KataResult<Option<kata_worker::materialize::StorePathKind>> {
            Ok(Path::new(path.as_str())
                .is_dir()
                .then_some(kata_worker::materialize::StorePathKind::Directory))
        }
    }

    assert!(
        Path::new(BUSYBOX_CLOSURE).is_dir(),
        "missing pinned busybox closure {BUSYBOX_CLOSURE}"
    );
    let init_bin = static_musl_bin("kata-vm-init");
    let bins = FirecrackerBinaries::resolve(Some(provider_bin()), Some(init_bin), None, None)
        .expect("resolve firecracker binaries");

    let dir = tempfile::tempdir().expect("tempdir");
    let store_dir = dir.path().join("build-cache-store");
    let store = Arc::new(LocalBuildCacheStore::new(store_dir).expect("open LocalBuildCacheStore"));

    let port = BUILD_CACHE_GUEST_PORT;
    let cas_sha = sha256_hex(CAS_PAYLOAD.as_bytes());
    let wrong_sha = "0".repeat(64);
    let cas_len = CAS_PAYLOAD.len();
    let webdav_len = WEBDAV_PAYLOAD.len();

    let writer_script = format!(
        r#"set -eu
http_send() {{
    timeout 15 nc -w 15 127.0.0.1 {port} -e sh -c 'cat "$1"; exec cat > "$2"' _ "$1" "$2"
}}

tr '\000' '\n' < /proc/self/environ > /out/environ
for d in /sys/class/net/*; do
    [ -e "$d/device" ] && printf 'HW_NIC=%s\n' "$(basename "$d")"
done > /out/nics

printf '%s\n' '{cas_body}' > /tmp/cas.bin
printf '%s\n' '{webdav_body}' > /tmp/webdav.bin

# 1. Authentic CAS PUT -> 200 OK
{{ printf 'PUT /cas/{cas_sha} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {cas_len}\r\nConnection: close\r\n\r\n'; cat /tmp/cas.bin; }} > /tmp/req.http
http_send /tmp/req.http /out/cas-put.http

# 2. Poisoned CAS PUT (digest mismatch) -> 400 Bad Request
{{ printf 'PUT /cas/{wrong_sha} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {cas_len}\r\nConnection: close\r\n\r\n'; cat /tmp/cas.bin; }} > /tmp/req.http
http_send /tmp/req.http /out/cas-bad-put.http

# 3. WebDAV PUT /webdav/rust/lib.rlib -> 201 Created
{{ printf 'PUT /webdav/rust/lib.rlib HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {webdav_len}\r\nConnection: close\r\n\r\n'; cat /tmp/webdav.bin; }} > /tmp/req.http
http_send /tmp/req.http /out/webdav-put.http
"#,
        cas_body = CAS_PAYLOAD.trim_end_matches('\n'),
        webdav_body = WEBDAV_PAYLOAD.trim_end_matches('\n'),
    );

    let reader_script = format!(
        r#"set -eu
http_send() {{
    timeout 15 nc -w 15 127.0.0.1 {port} -e sh -c 'cat "$1"; exec cat > "$2"' _ "$1" "$2"
}}

tr '\000' '\n' < /proc/self/environ > /out/environ

# 1. CAS GET hit via $KATA_BUILD_CACHE_URL -> 200 OK + byte-exact SHA-256
wget -q -S -O /out/cas-hit.bin "$KATA_BUILD_CACHE_URL/cas/{cas_sha}" 2> /out/cas-hit.hdr
sha256sum /out/cas-hit.bin | awk '{{print $1}}' > /out/cas-hit-sha

# 2. WebDAV GET hit via $SCCACHE_WEBDAV_ENDPOINT -> 200 OK + byte-exact SHA-256
wget -q -S -O /out/webdav-hit.bin "$SCCACHE_WEBDAV_ENDPOINT/rust/lib.rlib" 2> /out/webdav-hit.hdr
sha256sum /out/webdav-hit.bin | awk '{{print $1}}' > /out/webdav-hit-sha

# 3. Read-only mutation refusals -> 403 Forbidden
printf 'PUT /cas/{wrong_sha} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 6\r\nConnection: close\r\n\r\npoison' > /tmp/req.http
http_send /tmp/req.http /out/ro-cas-put.http

printf 'MKCOL /webdav/evil/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n' > /tmp/req.http
http_send /tmp/req.http /out/ro-mkcol.http
"#,
    );

    let none_script = format!(
        r#"set -eu
tr '\000' '\n' < /proc/self/environ > /out/environ
if nc -n -w 2 127.0.0.1 {port} < /dev/null > /out/probe.out 2> /out/probe.err; then
    echo "UNEXPECTED_LISTENER" > /out/probe-rc
else
    echo "REFUSED:$?" > /out/probe-rc
fi
"#,
    );

    // Compile a real Starlark workflow declaring `sandbox_profile(isolation = "microvm")`
    // + `build_cache(...)` to prove the full Starlark -> IR -> Capsule -> Firecracker stack!
    let pack = format!(
        "vm_rw = stage(\n\
         \x20   id = \"vm_rw\",\n\
         \x20   agent = \"shell\",\n\
         \x20   run = {rw_run},\n\
         \x20   timeout_ms = 60000,\n\
         \x20   sandbox = sandbox_profile(isolation = \"microvm\"),\n\
         \x20   build_cache = build_cache(scope = \"{SCOPE}\", mode = \"read_write\", max_object_bytes = 1048576, max_write_bytes = 4194304),\n\
         )\n\
         vm_ro = stage(\n\
         \x20   id = \"vm_ro\",\n\
         \x20   agent = \"shell\",\n\
         \x20   run = {ro_run},\n\
         \x20   timeout_ms = 60000,\n\
         \x20   sandbox = sandbox_profile(isolation = \"microvm\"),\n\
         \x20   build_cache = build_cache(scope = \"{SCOPE}\", mode = \"read_only\"),\n\
         )\n\
         vm_none = stage(\n\
         \x20   id = \"vm_none\",\n\
         \x20   agent = \"shell\",\n\
         \x20   run = {none_run},\n\
         \x20   timeout_ms = 60000,\n\
         \x20   sandbox = sandbox_profile(isolation = \"microvm\"),\n\
         )\n\
         workflow(\"fc-bc-live\", root = [vm_rw, vm_ro, vm_none])\n",
        rw_run = serde_json::to_string(&writer_script).unwrap(),
        ro_run = serde_json::to_string(&reader_script).unwrap(),
        none_run = serde_json::to_string(&none_script).unwrap(),
    );
    let compiled = compile_starlark_execution_program(&pack, "fc-bc-live.star", &[])
        .expect("Starlark microvm + build_cache workflow must compile");

    let assemble = |stage_name: &str, occ_byte: u8| -> Capsule {
        let stage_id = StageId(SmolStr::new(stage_name));
        let stage = compiled.stages.get(&stage_id).expect("stage exists");
        let lowered = lower_stage_operation(&compiled, &stage_id).expect("lower stage");
        let empty_tree = empty_tree_artifact().expect("empty tree").id();
        let directive = SandboxDirective {
            exec: ExecBackend::Oci,
            fs: FsPolicy::WorkspaceRw,
            net: NetPolicy::Offline,
            env: BTreeMap::new(),
            secret_tokens: BTreeMap::new(),
            image: None,
            confine_to_declared_inputs: false,
            content_cacheable: false,
            read_closure: Vec::new(),
            write_closure: Vec::new(),
            determinism_pinned: false,
        };
        let command = RenderedCommand::rendered(stage.op.prompt_template.clone());
        let (_, capsule) = assemble_capsule(
            &lowered,
            OccurrenceId(ContentHash::new([occ_byte; 32])),
            stage,
            &directive,
            &command,
            EnvironmentId(ContentHash::new([0x33; 32])),
            PlatformRef::new("x86_64-linux", ContentHash::new([11; 32])).id(),
            empty_tree,
            NodeBudgetDefaults {
                memory_bytes: 128 * 1024 * 1024,
                process_count: 32,
            },
            None,
            None,
        )
        .expect("assemble_capsule for microvm + build_cache");
        capsule
    };

    let writer_cap = assemble("vm_rw", 1);
    let reader_cap = assemble("vm_ro", 2);
    let unpermitted_cap = assemble("vm_none", 3);
    assert_eq!(
        writer_cap.build_cache().map(|p| (p.scope(), p.mode())),
        Some((SCOPE, BuildCacheMode::ReadWrite))
    );
    assert_eq!(
        reader_cap.build_cache().map(|p| (p.scope(), p.mode())),
        Some((SCOPE, BuildCacheMode::ReadOnly))
    );
    assert_eq!(unpermitted_cap.build_cache(), None);

    let env_manifest = NixEnvironmentManifest::new(
        "fc-bc-busybox",
        PlatformRef::new("x86_64-linux", ContentHash::new([11; 32])),
        Provenance::StorePaths {
            nixpkgs_attribute: "nixpkgs#pkgsStatic.busybox".into(),
        },
        vec![StorePath::new(BUSYBOX_CLOSURE).expect("busybox store path")],
        vec![ClosureEntry {
            store_path: StorePath::new(BUSYBOX_CLOSURE).expect("busybox store path"),
            nar_hash: BUSYBOX_NAR_HASH.into(),
            nar_size: BUSYBOX_NAR_SIZE,
            references: vec![],
            ca: None,
        }],
        vec![GuestPath::new(format!("{BUSYBOX_CLOSURE}/bin")).expect("busybox bin path")],
        IntegrityPolicy {
            verify: NarVerification::NarHashAndSignatures,
            sigs_needed: 1,
            required_signers: vec!["cache.nixos.org-1".into()],
            allow_unsigned_content_addressed: false,
            verify_contents_at_declare: false,
        },
        ArtifactPrivacy::Public,
        RetentionIntent {
            class: RetentionClass::Cache,
        },
        "nix-store --realise",
    )
    .expect("busybox env manifest");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    // Cold-boot driver for VM 1 (proves cold execute_assignment path).
    let cold_driver =
        FirecrackerStageDriver::certify_and_new(dir.path().join("worker-cold"), bins.clone())
            .expect("certify cold driver")
            .with_build_cache_store(
                Arc::clone(&store) as Arc<dyn kata_content_plane::build_cache::BuildCacheStore>
            );

    // Warm-snapshot-enabled driver for VM 2 & VM 3 sharing the SAME LocalBuildCacheStore
    // (proves post-restore Configure{build_cache_enabled: true/false} + zero snapshot leakage!).
    let warm_driver = FirecrackerStageDriver::certify_and_new(dir.path().join("worker-warm"), bins)
        .expect("certify warm driver")
        .with_build_cache_store(
            Arc::clone(&store) as Arc<dyn kata_content_plane::build_cache::BuildCacheStore>
        )
        .with_default_warm_snapshots(WarmSnapshotConfig {
            max_entries: 4,
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            capture_on_miss: true,
        })
        .expect("attach warm snapshots");

    let run_vm = |driver: &FirecrackerStageDriver, tag: &str, cap: &Capsule| {
        let req = OciStageRequest {
            capsule: cap,
            environment: &env_manifest,
            network: NetPolicy::Offline,
            trees: &EmptyTrees,
            source: &BytesForbidden,
            probe: &RealStore,
            execution_id: ulid::Ulid::new(),
            intake: None,
        };
        let (_cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        rt.block_on(driver.drive_capsule(
            tag,
            &req,
            Instant::now() + Duration::from_secs(60),
            cancel_rx,
        ))
        .unwrap_or_else(|e| panic!("{tag}: drive_capsule failed: {e:?}"))
    };

    // --- VM 1: read_write (Offline, zero NIC, cold boot) ---
    let out1 = run_vm(&cold_driver, "fc-bc-rw", &writer_cap);
    let out1_dir = out1.attempt_root.path().join("out");
    let out1_stderr =
        fs::read_to_string(out1.attempt_root.path().join("capture/stderr")).unwrap_or_default();
    assert_eq!(out1.exit_code, Some(0), "VM 1 stderr={out1_stderr:?}");

    let env1 = fs::read_to_string(out1_dir.join("environ")).unwrap();
    assert!(
        env1.contains(&format!(
            "{KATA_BUILD_CACHE_URL_ENV}=http://127.0.0.1:{port}"
        )),
        "env1={env1:?}"
    );
    assert!(
        env1.contains(&format!(
            "{SCCACHE_WEBDAV_ENDPOINT_ENV}=http://127.0.0.1:{port}/webdav"
        )),
        "env1={env1:?}"
    );
    assert!(
        env1.contains(&format!("{SCCACHE_WEBDAV_RW_MODE_ENV}=READ_WRITE")),
        "env1={env1:?}"
    );
    assert!(
        fs::read_to_string(out1_dir.join("nics"))
            .unwrap()
            .trim()
            .is_empty(),
        "Offline Firecracker microVM with build_cache must still have ZERO hardware NICs"
    );
    let cas_put = fs::read_to_string(out1_dir.join("cas-put.http")).unwrap();
    assert!(cas_put.starts_with("HTTP/1.1 200"), "cas_put={cas_put:?}");
    let cas_bad_put = fs::read_to_string(out1_dir.join("cas-bad-put.http")).unwrap();
    assert!(
        cas_bad_put.starts_with("HTTP/1.1 400"),
        "SHA-256 mismatch MUST return 400: {cas_bad_put:?}"
    );
    let webdav_put = fs::read_to_string(out1_dir.join("webdav-put.http")).unwrap();
    assert!(
        webdav_put.starts_with("HTTP/1.1 201") || webdav_put.starts_with("HTTP/1.1 200"),
        "webdav_put={webdav_put:?}"
    );
    // Independent host-store verification: both objects exist verbatim in LocalBuildCacheStore!
    let cas_key = BuildCacheKey::new(SCOPE, BuildCacheNamespace::Cas, &cas_sha).unwrap();
    let webdav_key =
        BuildCacheKey::new(SCOPE, BuildCacheNamespace::Webdav, "rust/lib.rlib").unwrap();
    let (stored_cas, stored_webdav) = rt.block_on(async {
        (
            store
                .get(&cas_key, 1024 * 1024)
                .await
                .expect("host store get cas"),
            store
                .get(&webdav_key, 1024 * 1024)
                .await
                .expect("host store get webdav"),
        )
    });
    assert_eq!(stored_cas.as_deref(), Some(CAS_PAYLOAD.as_bytes()));
    assert_eq!(stored_webdav.as_deref(), Some(WEBDAV_PAYLOAD.as_bytes()));

    // --- VM 2: read_only (Offline, warm-snapshot capture+restore with build_cache_enabled=true) ---
    let out2 = run_vm(&warm_driver, "fc-bc-ro", &reader_cap);
    let out2_dir = out2.attempt_root.path().join("out");
    let out2_stderr =
        fs::read_to_string(out2.attempt_root.path().join("capture/stderr")).unwrap_or_default();
    assert_eq!(out2.exit_code, Some(0), "VM 2 stderr={out2_stderr:?}");
    assert!(
        warm_driver
            .last_stage_telemetry()
            .is_some_and(|t| t.restored_from_snapshot),
        "VM 2 must execute via warm snapshot restore with post-restore build_cache vsock relay"
    );

    let env2 = fs::read_to_string(out2_dir.join("environ")).unwrap();
    assert!(
        env2.contains(&format!("{SCCACHE_WEBDAV_RW_MODE_ENV}=READ_ONLY")),
        "env2={env2:?}"
    );
    assert_eq!(
        fs::read_to_string(out2_dir.join("cas-hit-sha"))
            .unwrap()
            .trim(),
        cas_sha
    );
    assert_eq!(
        fs::read(out2_dir.join("cas-hit.bin")).unwrap(),
        CAS_PAYLOAD.as_bytes()
    );
    assert_eq!(
        fs::read_to_string(out2_dir.join("webdav-hit-sha"))
            .unwrap()
            .trim(),
        sha256_hex(WEBDAV_PAYLOAD.as_bytes())
    );
    assert_eq!(
        fs::read(out2_dir.join("webdav-hit.bin")).unwrap(),
        WEBDAV_PAYLOAD.as_bytes()
    );
    let ro_cas_put = fs::read_to_string(out2_dir.join("ro-cas-put.http")).unwrap();
    assert!(
        ro_cas_put.starts_with("HTTP/1.1 403"),
        "read_only PUT /cas MUST return 403: {ro_cas_put:?}"
    );
    let ro_mkcol = fs::read_to_string(out2_dir.join("ro-mkcol.http")).unwrap();
    assert!(
        ro_mkcol.starts_with("HTTP/1.1 403"),
        "read_only MKCOL /webdav MUST return 403: {ro_mkcol:?}"
    );
    let m2 = warm_driver
        .last_build_cache_metrics()
        .expect("VM 2 build cache metrics");
    assert_eq!(m2.hits, 2, "expected 2 byte-exact hits: {m2:?}");
    assert!(
        m2.refused_writes >= 2,
        "expected >= 2 refused writes: {m2:?}"
    );

    // --- VM 3: build_cache = None (same warm snapshot, build_cache_enabled=false -> port 19201 refused) ---
    let out3 = run_vm(&warm_driver, "fc-bc-none", &unpermitted_cap);
    let out3_dir = out3.attempt_root.path().join("out");
    let out3_stderr =
        fs::read_to_string(out3.attempt_root.path().join("capture/stderr")).unwrap_or_default();
    assert_eq!(out3.exit_code, Some(0), "VM 3 stderr={out3_stderr:?}");
    assert!(
        warm_driver
            .last_stage_telemetry()
            .is_some_and(|t| t.restored_from_snapshot && !t.snapshot_captured),
        "VM 3 must reuse VM 2's clean zero-leakage warm snapshot without re-capturing"
    );
    let env3 = fs::read_to_string(out3_dir.join("environ")).unwrap();
    assert!(
        !env3.contains(KATA_BUILD_CACHE_URL_ENV)
            && !env3.contains(SCCACHE_WEBDAV_ENDPOINT_ENV)
            && !env3.contains(SCCACHE_WEBDAV_RW_MODE_ENV),
        "build_cache=None microVM must NOT receive build-cache env vars: {env3:?}"
    );
    let probe_rc = fs::read_to_string(out3_dir.join("probe-rc")).unwrap();
    assert!(
        probe_rc.starts_with("REFUSED:"),
        "build_cache=None microVM MUST refuse TCP 127.0.0.1:19201: {probe_rc:?}"
    );
}
