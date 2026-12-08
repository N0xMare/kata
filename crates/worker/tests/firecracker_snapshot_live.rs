//! Unit tests and live `/dev/kvm` benchmark & isolation proofs for
//! digest-pinned Firecracker microVM warm snapshots (ADR 0006 §7).
//!
//! Host-free tests verify:
//! - `WarmSnapshotKey` determinism and 1-bit sensitivity on EVERY input axis.
//! - Atomic commit, `0700`/`0600`/`0444` permissions, and fail-closed refusal
//!   on 1-byte `vmstate.bin` / `mem.bin` tampering, writable backing files,
//!   symlinks, transplanted manifests, and unknown manifest fields.
//! - Bounded LRU eviction respecting active in-use `PinnedWarmSnapshot` pins
//!   and deferred eviction on pin drop.
//!
//! The live `/dev/kvm` proof boots the pinned `linux-6.18.53` kernel on pinned
//! `firecracker 1.16.1`, captures a clean pre-assignment warm snapshot for a
//! pinned `env.erofs`, benchmarks cold boot vs warm snapshot restore, restores
//! TWO CONCURRENT clones proving RAM/`/tmp`/`/work`/`/out` and kernel CRNG
//! (`/dev/urandom` + `/dev/hwrng`) isolation, and proves fail-closed refusal on
//! mutated `ExecutorTerm` and 1-byte `vmstate.bin` tampering.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Instant;

use kata_firecracker_protocol::{FirecrackerVmPlan, VmCaptureSpec, VmSnapshotPlan, VmStageMode};
use kata_types::firecracker_pin::FirecrackerPin;
use kata_worker::firecracker_runtime::{
    FirecrackerProviderHandle, certify_firecracker, firecracker_executor_term,
};
use kata_worker::firecracker_snapshot::{
    WarmSnapshotConfig, WarmSnapshotKey, WarmSnapshotKeyInputs, WarmSnapshotRefusal,
    WarmSnapshotStore, capture_warm_snapshot_for_plan, sha256_file,
};

const BUSYBOX_CLOSURE: &str =
    "/nix/store/qddzvnv6b0805nkvbqddbswddcfhx814-busybox-static-x86_64-unknown-linux-musl-1.37.0";

fn sample_inputs(tag: &str) -> WarmSnapshotKeyInputs {
    WarmSnapshotKeyInputs {
        executor_term_digest: format!("{tag:0>64}"),
        environment_id: format!("env-{tag}"),
        env_erofs_sha256: "1".repeat(64),
        kernel_sha256: "2".repeat(64),
        rootfs_erofs_sha256: "3".repeat(64),
        guest_init_sha256: "4".repeat(64),
        boot_args_sha256: "5".repeat(64),
        firecracker_sha256: "6".repeat(64),
        vcpu_count: 1,
        mem_size_mib: 128,
        host_arch: "x86_64".to_owned(),
        cpu_template: None,
        kvm_api_version: 12,
        sh_path: Some("/nix/store/aaa-busybox/bin/sh".to_owned()),
        busybox_path: Some("/nix/store/aaa-busybox/bin/busybox".to_owned()),
        env_path: Some("/nix/store/aaa-busybox/bin/env".to_owned()),
        ssl_cert_file: Some("/nix/store/bbb-cacert/etc/ssl/certs/ca-bundle.crt".to_owned()),
    }
}

fn create_fake_backing_drives(dir: &Path) -> (PathBuf, PathBuf) {
    let rootfs = dir.join("runtime.erofs");
    let env_img = dir.join("env.erofs");
    fs::write(&rootfs, b"fake-runtime-erofs").unwrap();
    fs::write(&env_img, b"fake-env-erofs").unwrap();
    (rootfs, env_img)
}

fn commit_synthetic_snapshot(
    store: &WarmSnapshotStore,
    inputs: WarmSnapshotKeyInputs,
    rootfs: &Path,
    env_img: &Path,
    vmstate_bytes: &[u8],
    mem_bytes: &[u8],
) -> kata_worker::firecracker_snapshot::PinnedWarmSnapshot {
    let key = inputs.derive_key();
    let staged = store.prepare_staging_dir(&key).expect("prepare staging");
    fs::write(staged.path().join("vmstate.bin"), vmstate_bytes).unwrap();
    fs::write(staged.path().join("mem.bin"), mem_bytes).unwrap();
    store
        .commit_staged(staged, inputs, rootfs, env_img)
        .expect("commit staged")
}

#[test]
fn warm_snapshot_key_is_deterministic_and_sensitive_to_every_input_axis() {
    let base = sample_inputs("a");
    let k0 = WarmSnapshotKey::derive(&base);
    assert_eq!(k0, WarmSnapshotKey::derive(&base));
    assert_eq!(k0.as_hex().len(), 64);

    let mutations: Vec<(&str, WarmSnapshotKeyInputs)> = vec![
        ("executor_term_digest", {
            let mut m = base.clone();
            m.executor_term_digest = "f".repeat(64);
            m
        }),
        ("environment_id", {
            let mut m = base.clone();
            m.environment_id = "env-other".into();
            m
        }),
        ("env_erofs_sha256", {
            let mut m = base.clone();
            m.env_erofs_sha256 = "e".repeat(64);
            m
        }),
        ("kernel_sha256", {
            let mut m = base.clone();
            m.kernel_sha256 = "d".repeat(64);
            m
        }),
        ("rootfs_erofs_sha256", {
            let mut m = base.clone();
            m.rootfs_erofs_sha256 = "c".repeat(64);
            m
        }),
        ("guest_init_sha256", {
            let mut m = base.clone();
            m.guest_init_sha256 = "b".repeat(64);
            m
        }),
        ("boot_args_sha256", {
            let mut m = base.clone();
            m.boot_args_sha256 = "9".repeat(64);
            m
        }),
        ("firecracker_sha256", {
            let mut m = base.clone();
            m.firecracker_sha256 = "8".repeat(64);
            m
        }),
        ("vcpu_count", {
            let mut m = base.clone();
            m.vcpu_count = 2;
            m
        }),
        ("mem_size_mib", {
            let mut m = base.clone();
            m.mem_size_mib = 256;
            m
        }),
        ("host_arch", {
            let mut m = base.clone();
            m.host_arch = "aarch64".into();
            m
        }),
        ("cpu_template", {
            let mut m = base.clone();
            m.cpu_template = Some("T2".into());
            m
        }),
        ("kvm_api_version", {
            let mut m = base.clone();
            m.kvm_api_version = 13;
            m
        }),
        ("sh_path", {
            let mut m = base.clone();
            m.sh_path = Some("/nix/store/other/bin/sh".into());
            m
        }),
        ("busybox_path", {
            let mut m = base.clone();
            m.busybox_path = None;
            m
        }),
        ("env_path", {
            let mut m = base.clone();
            m.env_path = None;
            m
        }),
        ("ssl_cert_file", {
            let mut m = base.clone();
            m.ssl_cert_file = None;
            m
        }),
    ];

    let mut seen = BTreeSet::new();
    seen.insert(k0.as_hex());
    for (axis, mutated) in mutations {
        let k = WarmSnapshotKey::derive(&mutated);
        assert_ne!(k, k0, "mutating `{axis}` MUST produce a distinct key");
        assert!(
            seen.insert(k.as_hex()),
            "mutating `{axis}` collided with another axis key"
        );
    }
}

#[test]
fn warm_snapshot_store_atomic_commit_permissions_and_tamper_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let (rootfs, env_img) = create_fake_backing_drives(dir.path());
    let store_root = dir.path().join("fc-snapshots");
    let store = WarmSnapshotStore::open(store_root.clone(), WarmSnapshotConfig::default())
        .expect("open store");

    // Root directory must be 0700 (owner-only).
    assert_eq!(fs::metadata(&store_root).unwrap().mode() & 0o777, 0o700);

    let inputs = sample_inputs("1");
    let pinned = commit_synthetic_snapshot(
        &store,
        inputs.clone(),
        &rootfs,
        &env_img,
        b"vmstate-golden-v1",
        b"mem-golden-v1-map-private",
    );

    // Check strict permissions: dir=0700, manifest=0600, vmstate=0444, mem=0444.
    let entry_dir = store_root.join(pinned.key().as_hex());
    assert_eq!(fs::metadata(&entry_dir).unwrap().mode() & 0o777, 0o700);
    assert_eq!(
        fs::metadata(pinned.manifest_path()).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(pinned.vmstate_path()).unwrap().mode() & 0o777,
        0o444
    );
    assert_eq!(
        fs::metadata(pinned.mem_path()).unwrap().mode() & 0o777,
        0o444
    );
    drop(pinned);

    // Valid hit returns Ok(Some).
    let hit = store
        .acquire_verified(&inputs)
        .expect("valid acquire")
        .expect("snapshot hit");
    assert_eq!(hit.manifest().inputs, inputs);
    drop(hit);

    // Different ExecutorTerm -> clean miss (Ok(None)).
    let mut other_term = inputs.clone();
    other_term.executor_term_digest = "9".repeat(64);
    assert!(
        store
            .acquire_verified(&other_term)
            .expect("miss not error")
            .is_none()
    );

    // 1. Tamper 1 byte in `vmstate.bin` (make writable temporarily, flip 1 byte, restore 0444).
    let vmstate_path = entry_dir.join("vmstate.bin");
    fs::set_permissions(&vmstate_path, fs::Permissions::from_mode(0o644)).unwrap();
    let mut bytes = fs::read(&vmstate_path).unwrap();
    bytes[0] ^= 0x01;
    fs::write(&vmstate_path, &bytes).unwrap();
    fs::set_permissions(&vmstate_path, fs::Permissions::from_mode(0o444)).unwrap();
    let refusal = store
        .acquire_verified(&inputs)
        .expect_err("1-byte vmstate tamper MUST refuse");
    assert!(
        matches!(
            refusal,
            WarmSnapshotRefusal::DigestMismatch {
                artifact: "vmstate.bin",
                ..
            }
        ),
        "unexpected refusal: {refusal:?}"
    );
    assert!(!entry_dir.exists(), "corrupted entry must be quarantined");

    // 2. Re-commit and tamper 1 byte in `mem.bin`.
    let pinned = commit_synthetic_snapshot(
        &store,
        inputs.clone(),
        &rootfs,
        &env_img,
        b"vmstate-golden-v2",
        b"mem-golden-v2-map-private",
    );
    let mem_path = pinned.mem_path().to_path_buf();
    drop(pinned);
    fs::set_permissions(&mem_path, fs::Permissions::from_mode(0o644)).unwrap();
    let mut mem_bytes = fs::read(&mem_path).unwrap();
    mem_bytes[5] ^= 0x80;
    fs::write(&mem_path, &mem_bytes).unwrap();
    fs::set_permissions(&mem_path, fs::Permissions::from_mode(0o444)).unwrap();
    let refusal = store
        .acquire_verified(&inputs)
        .expect_err("1-byte mem tamper MUST refuse");
    assert!(
        matches!(
            refusal,
            WarmSnapshotRefusal::DigestMismatch {
                artifact: "mem.bin",
                ..
            }
        ),
        "unexpected refusal: {refusal:?}"
    );

    // 3. Re-commit and make `mem.bin` writable (0644) -> refused before MAP_PRIVATE!
    let pinned = commit_synthetic_snapshot(
        &store,
        inputs.clone(),
        &rootfs,
        &env_img,
        b"vmstate-golden-v3",
        b"mem-golden-v3",
    );
    let mem_path = pinned.mem_path().to_path_buf();
    drop(pinned);
    fs::set_permissions(&mem_path, fs::Permissions::from_mode(0o644)).unwrap();
    let refusal = store
        .acquire_verified(&inputs)
        .expect_err("writable mem.bin MUST refuse");
    assert!(
        matches!(
            refusal,
            WarmSnapshotRefusal::BackingPermissionsWritable { .. }
        ),
        "unexpected refusal: {refusal:?}"
    );

    // 4. Re-commit and replace `vmstate.bin` with a symlink -> SymlinkRefused!
    let pinned = commit_synthetic_snapshot(
        &store,
        inputs.clone(),
        &rootfs,
        &env_img,
        b"vmstate-golden-v4",
        b"mem-golden-v4",
    );
    let vmstate_path = pinned.vmstate_path().to_path_buf();
    drop(pinned);
    let decoy = dir.path().join("decoy-vmstate.bin");
    fs::write(&decoy, b"vmstate-golden-v4").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o444)).unwrap();
    fs::remove_file(&vmstate_path).unwrap();
    symlink(&decoy, &vmstate_path).unwrap();
    let refusal = store
        .acquire_verified(&inputs)
        .expect_err("symlinked vmstate MUST refuse");
    assert!(
        matches!(refusal, WarmSnapshotRefusal::SymlinkRefused { .. }),
        "unexpected refusal: {refusal:?}"
    );

    // 5. Re-commit and inject unknown JSON field into `manifest.json` -> ManifestInvalid!
    let pinned = commit_synthetic_snapshot(
        &store,
        inputs.clone(),
        &rootfs,
        &env_img,
        b"vmstate-golden-v5",
        b"mem-golden-v5",
    );
    let manifest_path = pinned.manifest_path().to_path_buf();
    drop(pinned);
    let mut val: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    val["unexpected_field"] = serde_json::json!(true);
    fs::write(&manifest_path, serde_json::to_vec(&val).unwrap()).unwrap();
    let refusal = store
        .acquire_verified(&inputs)
        .expect_err("unknown manifest field MUST refuse");
    assert!(
        matches!(refusal, WarmSnapshotRefusal::ManifestInvalid { .. }),
        "unexpected refusal: {refusal:?}"
    );

    // 6. Transplanted manifest from a different ExecutorTerm into expected key dir -> KeyHashMismatch!
    let pinned = commit_synthetic_snapshot(
        &store,
        other_term.clone(),
        &rootfs,
        &env_img,
        b"vmstate-other",
        b"mem-other",
    );
    let src_dir = store_root.join(pinned.key().as_hex());
    drop(pinned);
    let dst_dir = store_root.join(inputs.derive_key().as_hex());
    fs::rename(&src_dir, &dst_dir).unwrap();
    let refusal = store
        .acquire_verified(&inputs)
        .expect_err("transplanted manifest MUST refuse");
    assert!(
        matches!(refusal, WarmSnapshotRefusal::KeyHashMismatch { .. }),
        "unexpected refusal: {refusal:?}"
    );
}

#[test]
fn warm_snapshot_store_lru_eviction_respects_active_in_use_pins() {
    let dir = tempfile::tempdir().unwrap();
    let (rootfs, env_img) = create_fake_backing_drives(dir.path());
    let store_root = dir.path().join("fc-snapshots");

    // Seed an abandoned staging dir to confirm `open()` sweeps it cleanly.
    fs::create_dir_all(store_root.join(".stage-abandoned-999-1")).unwrap();

    let store = WarmSnapshotStore::open(
        store_root.clone(),
        WarmSnapshotConfig {
            max_entries: 2,
            max_total_bytes: 1024 * 1024,
            capture_on_miss: false,
        },
    )
    .expect("open store");
    assert!(
        !store_root.join(".stage-abandoned-999-1").exists(),
        "abandoned staging dirs must be swept on open"
    );

    let i1 = sample_inputs("1");
    let i2 = sample_inputs("2");
    let i3 = sample_inputs("3");
    let i4 = sample_inputs("4");
    let k1 = i1.derive_key();
    let k2 = i2.derive_key();
    let k3 = i3.derive_key();
    let k4 = i4.derive_key();

    // Commit K1 and keep it PINNED (simulating active Firecracker clone).
    let pin1 = commit_synthetic_snapshot(&store, i1, &rootfs, &env_img, b"v1", b"m1");
    // Commit K2 and release its pin immediately.
    let pin2 = commit_synthetic_snapshot(&store, i2, &rootfs, &env_img, b"v2", b"m2");
    drop(pin2);
    assert_eq!(store.stats().entry_count, 2);
    assert_eq!(store.stats().pinned_count, 1);

    // Commit K3 while K1 is pinned: K2 (unpinned) MUST be evicted, K1 (pinned!) MUST survive!
    let pin3 = commit_synthetic_snapshot(&store, i3, &rootfs, &env_img, b"v3", b"m3");
    assert!(store.contains_key(&k1), "pinned K1 must NOT be evicted");
    assert!(
        !store.contains_key(&k2),
        "unpinned K2 must be evicted before pinned K1"
    );
    assert!(store.contains_key(&k3));
    assert_eq!(store.stats().eviction_count, 1);
    assert!(!store_root.join(k2.as_hex()).exists());

    // Commit K4 while BOTH K1 and K3 are pinned: neither pinned entry may be evicted!
    let pin4 = commit_synthetic_snapshot(&store, i4, &rootfs, &env_img, b"v4", b"m4");
    assert!(store.contains_key(&k1));
    assert!(store.contains_key(&k3));
    assert!(store.contains_key(&k4));
    assert_eq!(store.stats().entry_count, 3);
    assert_eq!(store.stats().pinned_count, 3);

    // Drop pin1 -> deferred LRU eviction immediately reaps K1 (oldest unpinned) to restore max_entries=2!
    drop(pin1);
    assert!(
        !store.contains_key(&k1),
        "dropping pin1 must trigger deferred LRU eviction of oldest unpinned entry"
    );
    assert!(!store_root.join(k1.as_hex()).exists());
    assert!(store.contains_key(&k3));
    assert!(store.contains_key(&k4));
    assert_eq!(store.stats().entry_count, 2);

    drop(pin3);
    drop(pin4);
    assert_eq!(store.stats().pinned_count, 0);

    // Re-open store from disk -> K3 and K4 survive cleanly across restart.
    let reopened = WarmSnapshotStore::open(
        store_root,
        WarmSnapshotConfig {
            max_entries: 2,
            max_total_bytes: 1024 * 1024,
            capture_on_miss: false,
        },
    )
    .expect("reopen");
    assert!(reopened.contains_key(&k3));
    assert!(reopened.contains_key(&k4));
    assert_eq!(reopened.stats().entry_count, 2);
}

// ---------------------------------------------------------------------------
// Live `/dev/kvm` benchmark & concurrent clone isolation proof
// ---------------------------------------------------------------------------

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

fn build_pinned_busybox_erofs(mkfs_erofs: &str, out_dir: &Path) -> (PathBuf, String) {
    assert!(
        Path::new(BUSYBOX_CLOSURE).is_dir(),
        "missing pinned busybox closure {BUSYBOX_CLOSURE}"
    );
    let stage = out_dir.join("busybox-stage");
    let dst = stage.join(
        Path::new(BUSYBOX_CLOSURE)
            .file_name()
            .expect("busybox basename"),
    );
    fs::create_dir_all(&dst).unwrap();
    let cp_status = Command::new("cp")
        .args(["-a"])
        .arg(format!("{BUSYBOX_CLOSURE}/bin"))
        .arg(&dst)
        .status()
        .expect("copy busybox bin");
    assert!(cp_status.success(), "cp busybox bin failed");

    let erofs_path = out_dir.join("busybox-env.erofs");
    let out = Command::new(mkfs_erofs)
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
        .arg(&erofs_path)
        .arg(&stage)
        .output()
        .expect("run pinned mkfs.erofs");
    assert!(
        out.status.success(),
        "mkfs.erofs failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_dir_all(&stage);
    let digest = sha256_file(&erofs_path).expect("sha256 busybox env.erofs");
    (erofs_path, digest)
}

fn us_to_ms(us: u64) -> f64 {
    std::time::Duration::from_micros(us).as_secs_f64() * 1000.0
}

struct AttemptDirs {
    work: PathBuf,
    out: PathBuf,
    spool: PathBuf,
    state: PathBuf,
}

impl AttemptDirs {
    fn create(root: &Path, name: &str) -> Self {
        let base = root.join(name);
        let dirs = Self {
            work: base.join("work"),
            out: base.join("out"),
            spool: base.join("spool"),
            state: base.join("state"),
        };
        fs::create_dir_all(&dirs.work).unwrap();
        fs::create_dir_all(&dirs.out).unwrap();
        fs::create_dir_all(&dirs.spool).unwrap();
        dirs
    }
}

#[test]
#[ignore = "live KVM Firecracker warm snapshot benchmark & isolation proof"]
fn firecracker_warm_snapshot_benchmark_concurrent_clone_isolation_and_tamper_refusal_live() {
    let init_bin = static_musl_bin("kata-vm-init");
    let basis = certify_firecracker(&init_bin, None).expect("certify_firecracker on /dev/kvm");
    let executor_term = firecracker_executor_term(&basis).expect("firecracker_executor_term");
    let pin = FirecrackerPin::embedded();
    let provider = provider_bin();

    let dir = tempfile::tempdir().expect("tempdir");
    let env_cache = dir.path().join("env-cache");
    let snap_root = dir.path().join("fc-snapshots");
    fs::create_dir_all(&env_cache).unwrap();

    // Build deterministic pinned `env.erofs` (read-only `/dev/vdb`).
    let (env_erofs_path, env_erofs_sha256) =
        build_pinned_busybox_erofs(&basis.mkfs_erofs.store_path, dir.path());
    let busybox_sh = format!("{BUSYBOX_CLOSURE}/bin/sh");
    let busybox_bin = format!("{BUSYBOX_CLOSURE}/bin/busybox");
    let busybox_env = format!("{BUSYBOX_CLOSURE}/bin/env");
    let path_prepend = vec![format!("{BUSYBOX_CLOSURE}/bin")];

    let make_base_plan = |vm_id: &str,
                          work_dir: &Path,
                          out_dir: &Path,
                          state_root: &Path,
                          script: &str,
                          snapshot: Option<VmSnapshotPlan>| {
        FirecrackerVmPlan {
            vm_id: vm_id.to_owned(),
            vcpu_count: 1,
            mem_size_mib: 128,
            work_tmpfs_mib: 32,
            environment_id: format!("pinned-busybox-{env_erofs_sha256}"),
            closure_store_paths: Vec::new(),
            env_erofs_path: Some(env_erofs_path.to_string_lossy().into_owned()),
            env_erofs_sha256: Some(env_erofs_sha256.clone()),
            sh_path: Some(busybox_sh.clone()),
            busybox_path: Some(busybox_bin.clone()),
            env_path: Some(busybox_env.clone()),
            ssl_cert_file: None,
            path_prepend: path_prepend.clone(),
            guest_init_path: init_bin.to_string_lossy().into_owned(),
            toolhost_path: None,
            env_cache_dir: env_cache.to_string_lossy().into_owned(),
            work_dir: work_dir.to_string_lossy().into_owned(),
            out_dir: Some(out_dir.to_string_lossy().into_owned()),
            work_max_bytes: 16 * 1024 * 1024,
            work_max_entries: 1024,
            state_root: state_root.to_string_lossy().into_owned(),
            cgroup_parent: None,
            boot_args: pin.kernel().boot_args().to_owned(),
            egress_allow: Vec::new(),
            measured_basis: basis.clone(),
            snapshot,
            mode: VmStageMode::Shell {
                argv: vec!["/bin/sh".into(), "-c".into(), script.to_owned()],
                env: Vec::new(),
                cwd: "/work".into(),
            },
        }
    };

    // -----------------------------------------------------------------------
    // 1. Cold boot benchmark (baseline on pinned `env.erofs`)
    // -----------------------------------------------------------------------
    let cold_work = dir.path().join("cold/work");
    let cold_out = dir.path().join("cold/out");
    let cold_spool = dir.path().join("cold/spool");
    let cold_state = dir.path().join("cold/state");
    fs::create_dir_all(&cold_work).unwrap();
    fs::create_dir_all(&cold_out).unwrap();
    fs::create_dir_all(&cold_spool).unwrap();
    fs::write(cold_work.join("seed.txt"), b"cold-input\n").unwrap();

    // Warm runtime rootfs EROFS once before timing so cold-boot measures pure VM boot, not mkfs.erofs.
    let cold_plan = make_base_plan(
        "fc-cold-bench",
        &cold_work,
        &cold_out,
        &cold_state,
        "set -e; printf 'KERNEL=%s\\n' \"$(uname -r)\"; cat /work/seed.txt; echo cold-ok > /work/cold_out.txt",
        None,
    );
    let cold_wall_start = Instant::now();
    let mut cold_handle = FirecrackerProviderHandle::spawn(&provider, basis.clone()).unwrap();
    let cold_pid = cold_handle
        .assign_and_wait_accepted(
            "assign-cold-1",
            cold_plan,
            VmCaptureSpec {
                spool_dir: cold_spool.to_string_lossy().into_owned(),
                limit_bytes: 65536,
            },
            None,
        )
        .expect("cold assign");
    let cold_outcome = cold_handle
        .wait_completed("assign-cold-1", cold_pid)
        .expect("cold completed");
    let cold_wall_ms = cold_wall_start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(cold_outcome.exit_code, Some(0));
    assert!(!cold_outcome.restored_from_snapshot);
    let cold_stdout = fs::read_to_string(cold_spool.join("stdout")).unwrap();
    assert!(cold_stdout.contains("KERNEL=6.18.53"), "{cold_stdout:?}");
    assert_eq!(
        fs::read_to_string(cold_work.join("cold_out.txt")).unwrap(),
        "cold-ok\n"
    );
    let cold_vmm_ready_ms = us_to_ms(cold_outcome.vmm_ready_us.expect("cold vmm_ready_us"));

    // -----------------------------------------------------------------------
    // 2. Capture warm snapshot for pinned `WarmSnapshotKey`
    // -----------------------------------------------------------------------
    let store =
        WarmSnapshotStore::open(snap_root.clone(), WarmSnapshotConfig::default()).expect("store");
    let cap_work = dir.path().join("cap/work");
    let cap_out = dir.path().join("cap/out");
    let cap_state = dir.path().join("cap/state");
    let cap_spool = dir.path().join("cap/spool");
    fs::create_dir_all(&cap_work).unwrap();
    fs::create_dir_all(&cap_out).unwrap();

    let cap_plan = make_base_plan("fc-cap-1", &cap_work, &cap_out, &cap_state, "true", None);
    let cap_start = Instant::now();
    let (pinned_cap, _cap_outcome) = capture_warm_snapshot_for_plan(
        &store,
        &provider,
        &basis,
        &executor_term,
        cap_plan,
        &cap_spool,
    )
    .expect("capture warm snapshot");
    let cap_wall_ms = cap_start.elapsed().as_secs_f64() * 1000.0;

    let key_inputs = pinned_cap.manifest().inputs.clone();
    let snap_key = pinned_cap.key();
    let mem_path = pinned_cap.mem_path().to_path_buf();
    let vmstate_path = pinned_cap.vmstate_path().to_path_buf();
    let manifest_path = pinned_cap.manifest_path().to_path_buf();
    let mem_sha_before = sha256_file(&mem_path).expect("hash mem.bin before clones");
    assert_eq!(mem_sha_before, pinned_cap.manifest().mem_sha256);
    assert_eq!(
        fs::metadata(&mem_path).unwrap().mode() & 0o777,
        0o444,
        "mem.bin MUST be strictly read-only (0444)"
    );
    assert_eq!(
        fs::metadata(&vmstate_path).unwrap().mode() & 0o777,
        0o444,
        "vmstate.bin MUST be strictly read-only (0444)"
    );
    assert_eq!(
        fs::metadata(&manifest_path).unwrap().mode() & 0o777,
        0o600,
        "manifest.json MUST be 0600"
    );
    drop(pinned_cap);

    // -----------------------------------------------------------------------
    // 3. CONCURRENT Clone A & Clone B restore + strict isolation proof
    // -----------------------------------------------------------------------
    let pin_a = store
        .acquire_verified(&key_inputs)
        .expect("verify clone A")
        .expect("hit clone A");
    let pin_b = store
        .acquire_verified(&key_inputs)
        .expect("verify clone B")
        .expect("hit clone B");
    assert_eq!(
        store.stats().pinned_count,
        2,
        "both concurrent clones must hold active pins simultaneously"
    );

    let first_dirs = AttemptDirs::create(dir.path(), "clone-a");
    fs::write(first_dirs.work.join("owner.txt"), b"clone-a-input\n").unwrap();

    let second_dirs = AttemptDirs::create(dir.path(), "clone-b");
    fs::write(second_dirs.work.join("owner.txt"), b"clone-b-input\n").unwrap();

    let first_script = "set -e; \
        echo 'CLONE_A_PRIVATE_RAM_SECRET' > /tmp/secret-a; \
        echo 'from-clone-a' > /work/from_a.txt; \
        echo 'out-clone-a' > /out/result_a.txt; \
        printf 'OWNER=%s\\n' \"$(cat /work/owner.txt)\"; \
        printf 'URANDOM=%s\\n' \"$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | od -An -tx1 | tr -d ' \\n')\"; \
        if [ -r /dev/hwrng ]; then \
            printf 'HWRNG=%s\\n' \"$(dd if=/dev/hwrng bs=16 count=1 2>/dev/null | od -An -tx1 | tr -d ' \\n')\"; \
        fi; \
        usleep 60000 2>/dev/null || sleep 0.06; \
        if [ -e /tmp/secret-b ]; then echo 'LEAK_SECRET_B=YES'; else echo 'SECRET_B_ABSENT=yes'; fi; \
        cat /tmp/secret-a";

    let second_script = "set -e; \
        echo 'CLONE_B_PRIVATE_RAM_SECRET' > /tmp/secret-b; \
        echo 'from-clone-b' > /work/from_b.txt; \
        echo 'out-clone-b' > /out/result_b.txt; \
        printf 'OWNER=%s\\n' \"$(cat /work/owner.txt)\"; \
        printf 'URANDOM=%s\\n' \"$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | od -An -tx1 | tr -d ' \\n')\"; \
        if [ -r /dev/hwrng ]; then \
            printf 'HWRNG=%s\\n' \"$(dd if=/dev/hwrng bs=16 count=1 2>/dev/null | od -An -tx1 | tr -d ' \\n')\"; \
        fi; \
        usleep 60000 2>/dev/null || sleep 0.06; \
        if [ -e /tmp/secret-a ]; then echo 'LEAK_SECRET_A=YES'; else echo 'SECRET_A_ABSENT=yes'; fi; \
        if [ -e /work/from_a.txt ]; then echo 'LEAK_WORK_A=YES'; else echo 'WORK_A_ABSENT=yes'; fi; \
        if [ -e /out/result_a.txt ]; then echo 'LEAK_OUT_A=YES'; else echo 'OUT_A_ABSENT=yes'; fi";

    let first_plan = make_base_plan(
        "fc-clone-a",
        &first_dirs.work,
        &first_dirs.out,
        &first_dirs.state,
        first_script,
        Some(pin_a.to_restore_plan()),
    );
    let second_plan = make_base_plan(
        "fc-clone-b",
        &second_dirs.work,
        &second_dirs.out,
        &second_dirs.state,
        second_script,
        Some(pin_b.to_restore_plan()),
    );

    let first_provider = provider.clone();
    let first_basis = basis.clone();
    let first_spool = first_dirs.spool.clone();
    let first_thread = thread::spawn(move || {
        let start = Instant::now();
        let mut h = FirecrackerProviderHandle::spawn(&first_provider, first_basis).unwrap();
        let pid = h
            .assign_and_wait_accepted(
                "assign-clone-a",
                first_plan,
                VmCaptureSpec {
                    spool_dir: first_spool.to_string_lossy().into_owned(),
                    limit_bytes: 65536,
                },
                None,
            )
            .expect("clone A assign");
        let out = h
            .wait_completed("assign-clone-a", pid)
            .expect("clone A completed");
        (out, start.elapsed().as_secs_f64() * 1000.0)
    });

    let second_provider = provider.clone();
    let second_basis = basis.clone();
    let second_spool = second_dirs.spool.clone();
    let second_thread = thread::spawn(move || {
        let start = Instant::now();
        let mut h = FirecrackerProviderHandle::spawn(&second_provider, second_basis).unwrap();
        let pid = h
            .assign_and_wait_accepted(
                "assign-clone-b",
                second_plan,
                VmCaptureSpec {
                    spool_dir: second_spool.to_string_lossy().into_owned(),
                    limit_bytes: 65536,
                },
                None,
            )
            .expect("clone B assign");
        let out = h
            .wait_completed("assign-clone-b", pid)
            .expect("clone B completed");
        (out, start.elapsed().as_secs_f64() * 1000.0)
    });

    let (first_outcome, first_wall_ms) = first_thread.join().expect("join clone A");
    let (second_outcome, second_wall_ms) = second_thread.join().expect("join clone B");
    drop(pin_a);
    drop(pin_b);
    assert_eq!(store.stats().pinned_count, 0);

    let first_stdout = fs::read_to_string(first_dirs.spool.join("stdout")).unwrap();
    let first_stderr = fs::read_to_string(first_dirs.spool.join("stderr")).unwrap();
    let second_stdout = fs::read_to_string(second_dirs.spool.join("stdout")).unwrap();
    let second_stderr = fs::read_to_string(second_dirs.spool.join("stderr")).unwrap();
    assert_eq!(
        first_outcome.exit_code,
        Some(0),
        "clone A failed: stdout={first_stdout:?} stderr={first_stderr:?}"
    );
    assert_eq!(
        second_outcome.exit_code,
        Some(0),
        "clone B failed: stdout={second_stdout:?} stderr={second_stderr:?}"
    );
    assert!(first_outcome.restored_from_snapshot);
    assert!(second_outcome.restored_from_snapshot);

    // Assert zero cross-clone RAM / `/tmp` / `/work` / `/out` leakage!
    assert!(
        first_stdout.contains("OWNER=clone-a-input"),
        "{first_stdout:?}"
    );
    assert!(
        first_stdout.contains("SECRET_B_ABSENT=yes"),
        "{first_stdout:?}"
    );
    assert!(
        first_stdout.contains("CLONE_A_PRIVATE_RAM_SECRET"),
        "{first_stdout:?}"
    );

    assert!(
        second_stdout.contains("OWNER=clone-b-input"),
        "{second_stdout:?}"
    );
    assert!(
        second_stdout.contains("SECRET_A_ABSENT=yes"),
        "{second_stdout:?}"
    );
    assert!(
        second_stdout.contains("WORK_A_ABSENT=yes"),
        "{second_stdout:?}"
    );
    assert!(
        second_stdout.contains("OUT_A_ABSENT=yes"),
        "{second_stdout:?}"
    );

    assert_eq!(
        fs::read_to_string(first_dirs.work.join("from_a.txt")).unwrap(),
        "from-clone-a\n"
    );
    assert!(!first_dirs.work.join("from_b.txt").exists());
    assert_eq!(
        fs::read_to_string(second_dirs.work.join("from_b.txt")).unwrap(),
        "from-clone-b\n"
    );
    assert!(!second_dirs.work.join("from_a.txt").exists());

    assert_eq!(
        fs::read_to_string(first_dirs.out.join("result_a.txt")).unwrap(),
        "out-clone-a\n"
    );
    assert!(!first_dirs.out.join("result_b.txt").exists());
    assert_eq!(
        fs::read_to_string(second_dirs.out.join("result_b.txt")).unwrap(),
        "out-clone-b\n"
    );
    assert!(!second_dirs.out.join("result_a.txt").exists());

    // Assert cryptographically distinct per-clone guest kernel CRNG `/dev/urandom` output!
    let first_urandom = first_stdout
        .lines()
        .find_map(|l| l.strip_prefix("URANDOM="))
        .expect("URANDOM in clone A");
    let second_urandom = second_stdout
        .lines()
        .find_map(|l| l.strip_prefix("URANDOM="))
        .expect("URANDOM in clone B");
    assert_eq!(first_urandom.len(), 64, "urandom_a={first_urandom:?}");
    assert_eq!(second_urandom.len(), 64, "urandom_b={second_urandom:?}");
    assert_ne!(
        first_urandom, second_urandom,
        "concurrent warm clones MUST produce distinct /dev/urandom bytes (CRNG reseeded!)"
    );
    if let (Some(first_hwrng), Some(second_hwrng)) = (
        first_stdout.lines().find_map(|l| l.strip_prefix("HWRNG=")),
        second_stdout.lines().find_map(|l| l.strip_prefix("HWRNG=")),
    ) {
        assert_eq!(first_hwrng.len(), 32);
        assert_eq!(second_hwrng.len(), 32);
        assert_ne!(
            first_hwrng, second_hwrng,
            "virtio-rng /dev/hwrng must differ across clones"
        );
    }

    // Verify `mem.bin` was NEVER mutated on disk (`MAP_PRIVATE` CoW isolation proof).
    let mem_sha_after = sha256_file(&mem_path).expect("hash mem.bin after clones");
    assert_eq!(
        mem_sha_before, mem_sha_after,
        "mem.bin MUST remain byte-identical after concurrent clone RAM writes"
    );

    // -----------------------------------------------------------------------
    // 4. Clean sequential warm restore latency benchmark (Clone C)
    // -----------------------------------------------------------------------
    let seq_pin = store
        .acquire_verified(&key_inputs)
        .expect("verify clone C")
        .expect("hit clone C");
    let seq_dirs = AttemptDirs::create(dir.path(), "clone-c");

    let seq_plan = make_base_plan(
        "fc-clone-c",
        &seq_dirs.work,
        &seq_dirs.out,
        &seq_dirs.state,
        "printf 'CLONE_C_OK=%s\\n' \"$(uname -r)\"",
        Some(seq_pin.to_restore_plan()),
    );
    let seq_wall_start = Instant::now();
    let mut seq_handle = FirecrackerProviderHandle::spawn(&provider, basis.clone()).unwrap();
    let seq_vmm_pid = seq_handle
        .assign_and_wait_accepted(
            "assign-clone-c",
            seq_plan,
            VmCaptureSpec {
                spool_dir: seq_dirs.spool.to_string_lossy().into_owned(),
                limit_bytes: 65536,
            },
            None,
        )
        .expect("clone C assign");
    let seq_outcome = seq_handle
        .wait_completed("assign-clone-c", seq_vmm_pid)
        .expect("clone C completed");
    let seq_wall_ms = seq_wall_start.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(seq_outcome.exit_code, Some(0));
    assert!(seq_outcome.restored_from_snapshot);
    let seq_stdout = fs::read_to_string(seq_dirs.spool.join("stdout")).unwrap();
    assert!(seq_stdout.contains("CLONE_C_OK=6.18.53"), "{seq_stdout:?}");

    let first_load_ms = us_to_ms(first_outcome.snapshot_load_us.expect("load_a_us"));
    let first_ready_ms = us_to_ms(first_outcome.vmm_ready_us.expect("ready_a_us"));
    let second_load_ms = us_to_ms(second_outcome.snapshot_load_us.expect("load_b_us"));
    let second_ready_ms = us_to_ms(second_outcome.vmm_ready_us.expect("ready_b_us"));
    let seq_load_ms = us_to_ms(seq_outcome.snapshot_load_us.expect("load_c_us"));
    let seq_ready_ms = us_to_ms(seq_outcome.vmm_ready_us.expect("ready_c_us"));
    let speedup = cold_vmm_ready_ms / seq_ready_ms.max(0.001);

    eprintln!(
        "FC-WARM-SNAPSHOT-BENCHMARK key={}.. \
         cold_vmm_ready_ms={cold_vmm_ready_ms:.2} cold_wall_ms={cold_wall_ms:.2} \
         capture_wall_ms={cap_wall_ms:.2} \
         clone_a_load_ms={first_load_ms:.2} clone_a_vmm_ready_ms={first_ready_ms:.2} clone_a_wall_ms={first_wall_ms:.2} \
         clone_b_load_ms={second_load_ms:.2} clone_b_vmm_ready_ms={second_ready_ms:.2} clone_b_wall_ms={second_wall_ms:.2} \
         clone_c_load_ms={seq_load_ms:.2} clone_c_vmm_ready_ms={seq_ready_ms:.2} clone_c_wall_ms={seq_wall_ms:.2} \
         vmm_ready_speedup={speedup:.1}x \
         urandom_a={first_urandom} urandom_b={second_urandom}",
        &snap_key.as_hex()[..16],
    );

    assert!(
        seq_ready_ms < cold_vmm_ready_ms / 3.0,
        "warm snapshot VMM restore ({seq_ready_ms:.2} ms) must be >3x faster than cold boot ({cold_vmm_ready_ms:.2} ms)"
    );
    assert!(
        seq_load_ms < 50.0,
        "Firecracker PUT /snapshot/load ({seq_load_ms:.2} ms) unexpectedly slow"
    );

    // -----------------------------------------------------------------------
    // 5. Fail-closed refusal proofs (mutated ExecutorTerm + 1-byte vmstate flip)
    // -----------------------------------------------------------------------
    let mut mutated_term_inputs = key_inputs.clone();
    mutated_term_inputs.executor_term_digest = "0".repeat(64);
    assert!(
        store
            .acquire_verified(&mutated_term_inputs)
            .expect("mutated term miss")
            .is_none(),
        "mutated ExecutorTerm MUST NOT match warm snapshot"
    );

    // Direct provider fail-closed refusal when 1 byte of vmstate.bin is flipped.
    let tamper_dir = dir.path().join("tampered-copy");
    fs::create_dir_all(&tamper_dir).unwrap();
    let bad_vmstate = tamper_dir.join("vmstate.bin");
    let mut vmstate_bytes = fs::read(&vmstate_path).unwrap();
    vmstate_bytes[0] ^= 0xff;
    fs::write(&bad_vmstate, &vmstate_bytes).unwrap();
    fs::set_permissions(&bad_vmstate, fs::Permissions::from_mode(0o444)).unwrap();

    let tamper_dirs = AttemptDirs::create(dir.path(), "tamper");

    let tamper_plan = make_base_plan(
        "fc-tamper-snap",
        &tamper_dirs.work,
        &tamper_dirs.out,
        &tamper_dirs.state,
        "true",
        Some(VmSnapshotPlan::Restore {
            vmstate_path: bad_vmstate.to_string_lossy().into_owned(),
            vmstate_sha256: seq_pin.manifest().vmstate_sha256.clone(),
            mem_path: mem_path.to_string_lossy().into_owned(),
            mem_sha256: seq_pin.manifest().mem_sha256.clone(),
            snapshot_key: snap_key.as_hex(),
        }),
    );
    let mut tamper_handle = FirecrackerProviderHandle::spawn(&provider, basis).unwrap();
    let tamper_err = tamper_handle
        .assign_and_wait_accepted(
            "assign-tamper-snap",
            tamper_plan,
            VmCaptureSpec {
                spool_dir: tamper_dirs.spool.to_string_lossy().into_owned(),
                limit_bytes: 65536,
            },
            None,
        )
        .expect_err("1-byte flipped vmstate.bin MUST be refused fail-closed by provider");
    assert!(
        tamper_err.to_string().contains("snapshot_digest_mismatch"),
        "unexpected provider tamper refusal: {tamper_err}"
    );
    drop(seq_pin);

    // Store-level 1-byte flip in stored `vmstate.bin` -> refused fail-closed + quarantined!
    fs::set_permissions(&vmstate_path, fs::Permissions::from_mode(0o644)).unwrap();
    let mut stored_vmstate = fs::read(&vmstate_path).unwrap();
    stored_vmstate[0] ^= 0x01;
    fs::write(&vmstate_path, &stored_vmstate).unwrap();
    fs::set_permissions(&vmstate_path, fs::Permissions::from_mode(0o444)).unwrap();
    let store_refusal = store
        .acquire_verified(&key_inputs)
        .expect_err("store MUST refuse 1-byte tampered vmstate.bin");
    assert!(
        matches!(
            store_refusal,
            WarmSnapshotRefusal::DigestMismatch {
                artifact: "vmstate.bin",
                ..
            }
        ),
        "unexpected store refusal: {store_refusal:?}"
    );
}
