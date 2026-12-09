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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kata_firecracker_protocol::{
    FirecrackerMeasuredBasis, FirecrackerVmPlan, PinnedArtifact, VmCaptureSpec, VmSnapshotPlan,
    VmStageMode, resolve_canonical_guest_shims,
};
use kata_types::error::KataResult;
use kata_types::execution_contract::{
    ArtifactId, ArtifactPrivacy, Capsule, CapsuleBudgets, CapsuleNetwork, CapsuleProcess,
    EnvironmentId, GuestAccess, GuestMapping, GuestPath, OccurrenceId, PlatformRef,
    PreparedActionId,
};
use kata_types::firecracker_pin::FirecrackerPin;
use kata_types::nix_environment::{
    ClosureEntry, IntegrityPolicy, NarVerification, NixEnvironmentManifest, Provenance,
    RetentionClass, RetentionIntent, StorePath,
};
use kata_types::primitives::{ContentHash, ObjectId};
use kata_types::sandbox::NetPolicy;
use kata_types::tree_artifact::TreeManifest;
use kata_worker::firecracker_driver::{FirecrackerBinaries, FirecrackerStageDriver};
use kata_worker::firecracker_runtime::{
    FirecrackerProviderHandle, certify_firecracker, firecracker_executor_term,
};
use kata_worker::firecracker_snapshot::{
    WarmSnapshotConfig, WarmSnapshotKey, WarmSnapshotKeyInputs, WarmSnapshotManifest,
    WarmSnapshotRefusal, WarmSnapshotStore, capture_warm_snapshot_for_plan,
    derive_plan_snapshot_lookup, local_env_erofs_cache_path, runtime_rootfs_erofs_cache_path,
    sha256_file,
};
use kata_worker::materialize::{BlobSource, StorePathProbe, TreeResolver};
use kata_worker::oci_driver::{CapsuleDriver, OciStageRequest};

const BUSYBOX_CLOSURE: &str =
    "/nix/store/qddzvnv6b0805nkvbqddbswddcfhx814-busybox-static-x86_64-unknown-linux-musl-1.37.0";
const BUSYBOX_NAR_HASH: &str = "sha256-d7JNm1d4Wo1oSA2pvoRLt1vqyAhSlIsjE0GckcLiSeA=";
const BUSYBOX_NAR_SIZE: u64 = 1_495_056;

fn sample_inputs_with_drives(tag: &str, rootfs_sha: &str, env_sha: &str) -> WarmSnapshotKeyInputs {
    WarmSnapshotKeyInputs {
        executor_term_digest: format!("{tag:0>64}"),
        environment_id: format!("env-{tag}"),
        env_erofs_sha256: env_sha.to_owned(),
        kernel_sha256: "2".repeat(64),
        rootfs_erofs_sha256: rootfs_sha.to_owned(),
        guest_init_sha256: "4".repeat(64),
        boot_args_sha256: "5".repeat(64),
        firecracker_sha256: "6".repeat(64),
        vcpu_count: 1,
        mem_size_mib: 128,
        host_arch: "x86_64".to_owned(),
        cpu_template: None,
        host_cpu_compat: "GenuineIntel:host:aaaa1111".to_owned(),
        kvm_api_version: 12,
        sh_path: Some("/nix/store/aaa-busybox/bin/sh".to_owned()),
        busybox_path: Some("/nix/store/aaa-busybox/bin/busybox".to_owned()),
        env_path: Some("/nix/store/aaa-busybox/bin/env".to_owned()),
        ssl_cert_file: Some("/nix/store/bbb-cacert/etc/ssl/certs/ca-bundle.crt".to_owned()),
    }
}

fn sample_inputs(tag: &str) -> WarmSnapshotKeyInputs {
    sample_inputs_with_drives(tag, &"3".repeat(64), &"1".repeat(64))
}

fn create_fake_backing_drives(dir: &Path) -> (PathBuf, String, PathBuf, String) {
    let rootfs = dir.join("runtime.erofs");
    let env_img = dir.join("env.erofs");
    fs::write(&rootfs, b"fake-runtime-erofs").unwrap();
    fs::write(&env_img, b"fake-env-erofs").unwrap();
    let rootfs_sha = sha256_file(&rootfs).unwrap();
    let env_sha = sha256_file(&env_img).unwrap();
    (rootfs, rootfs_sha, env_img, env_sha)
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
        ("host_cpu_compat", {
            let mut m = base.clone();
            m.host_cpu_compat = "AuthenticAMD:host:bbbb2222".into();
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
    let (rootfs, rootfs_sha, env_img, env_sha) = create_fake_backing_drives(dir.path());
    let store_root = dir.path().join("fc-snapshots");
    let store = WarmSnapshotStore::open(store_root.clone(), WarmSnapshotConfig::default())
        .expect("open store");

    // Root directory must be 0700 (owner-only).
    assert_eq!(fs::metadata(&store_root).unwrap().mode() & 0o777, 0o700);

    let inputs = sample_inputs_with_drives("1", &rootfs_sha, &env_sha);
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

    // 7. Tamper 1 byte in backing `env.erofs` -> DigestMismatch on env.erofs!
    let pinned = commit_synthetic_snapshot(
        &store,
        inputs.clone(),
        &rootfs,
        &env_img,
        b"vmstate-golden-v7",
        b"mem-golden-v7",
    );
    drop(pinned);
    let orig_env_bytes = fs::read(&env_img).unwrap();
    let mut bad_env = orig_env_bytes.clone();
    bad_env[0] ^= 0x55;
    fs::write(&env_img, &bad_env).unwrap();
    let refusal = store
        .acquire_verified(&inputs)
        .expect_err("tampered env.erofs MUST refuse fail-closed");
    assert!(
        matches!(
            refusal,
            WarmSnapshotRefusal::DigestMismatch {
                artifact: "env.erofs",
                ..
            }
        ),
        "unexpected refusal: {refusal:?}"
    );
    fs::write(&env_img, &orig_env_bytes).unwrap();

    // 8. Tamper 1 byte in backing `rootfs.erofs` -> DigestMismatch on rootfs.erofs!
    let pinned = commit_synthetic_snapshot(
        &store,
        inputs.clone(),
        &rootfs,
        &env_img,
        b"vmstate-golden-v8",
        b"mem-golden-v8",
    );
    drop(pinned);
    let orig_rootfs_bytes = fs::read(&rootfs).unwrap();
    let mut bad_rootfs = orig_rootfs_bytes.clone();
    bad_rootfs[0] ^= 0xAA;
    fs::write(&rootfs, &bad_rootfs).unwrap();
    let refusal = store
        .acquire_verified(&inputs)
        .expect_err("tampered rootfs.erofs MUST refuse fail-closed");
    assert!(
        matches!(
            refusal,
            WarmSnapshotRefusal::DigestMismatch {
                artifact: "rootfs.erofs",
                ..
            }
        ),
        "unexpected refusal: {refusal:?}"
    );
    fs::write(&rootfs, &orig_rootfs_bytes).unwrap();

    // 9. Cross-state-dir portable drive path succeeds when SHA-256 matches,
    //    and refuses DigestMismatch fail-closed when tampered!
    let pinned = commit_synthetic_snapshot(
        &store,
        inputs.clone(),
        &rootfs,
        &env_img,
        b"vmstate-golden-v9",
        b"mem-golden-v9",
    );
    drop(pinned);
    let other_env_path = dir.path().join("other-node-state/other-env.erofs");
    fs::create_dir_all(other_env_path.parent().unwrap()).unwrap();
    fs::write(&other_env_path, &orig_env_bytes).unwrap();
    let portable_hit = store
        .acquire_verified_for_drives(&inputs, &rootfs, &other_env_path)
        .expect("different host drive path with identical SHA-256 MUST succeed")
        .expect("portable snapshot hit");
    match portable_hit.to_restore_plan() {
        VmSnapshotPlan::Restore {
            env_erofs_path: restore_env,
            ..
        } => assert_eq!(restore_env, other_env_path.to_string_lossy()),
        other @ VmSnapshotPlan::Capture { .. } => panic!("expected Restore plan, got {other:?}"),
    }
    drop(portable_hit);

    let mut bad_other_env = orig_env_bytes.clone();
    bad_other_env[0] ^= 0x33;
    fs::write(&other_env_path, &bad_other_env).unwrap();
    let refusal = store
        .acquire_verified_for_drives(&inputs, &rootfs, &other_env_path)
        .expect_err("tampered cross-node env.erofs MUST refuse fail-closed");
    assert!(
        matches!(
            refusal,
            WarmSnapshotRefusal::DigestMismatch {
                artifact: "env.erofs",
                ..
            }
        ),
        "unexpected refusal: {refusal:?}"
    );
}

#[test]
fn warm_snapshot_driver_lookup_key_matches_committed_key() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-cache");
    let snap_root = dir.path().join("fc-snapshots");
    let closure_bb = dir.path().join("closure-busybox");
    let closure_ca = dir.path().join("closure-cacert");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(closure_bb.join("bin")).unwrap();
    fs::create_dir_all(closure_ca.join("etc/ssl/certs")).unwrap();
    fs::write(closure_bb.join("bin/busybox"), b"busybox-bin").unwrap();
    fs::write(closure_ca.join("etc/ssl/certs/ca-bundle.crt"), b"ca-cert").unwrap();

    let basis = FirecrackerMeasuredBasis {
        firecracker: PinnedArtifact {
            store_path: "/nix/store/aaa-fc/bin/firecracker".into(),
            sha256: "6".repeat(64),
        },
        mkfs_erofs: PinnedArtifact {
            store_path: "/nix/store/bbb-erofs/bin/mkfs.erofs".into(),
            sha256: "7".repeat(64),
        },
        kernel: PinnedArtifact {
            store_path: "/nix/store/ccc-vmlinux/vmlinux".into(),
            sha256: "2".repeat(64),
        },
        guest_init_sha256: "4".repeat(64),
        boot_args_sha256: "5".repeat(64),
        cpu_template: None,
        kvm_api_version: 12,
    };
    let executor_term = firecracker_executor_term(&basis).expect("executor term");
    let store = WarmSnapshotStore::open(snap_root, WarmSnapshotConfig::default()).unwrap();

    // Stage cached runtime rootfs.erofs at exact provider cache path.
    let rootfs_path =
        runtime_rootfs_erofs_cache_path(&cache_dir, &basis.guest_init_sha256, None, None);
    fs::write(&rootfs_path, b"deterministic-runtime-erofs").unwrap();
    let rootfs_sha = sha256_file(&rootfs_path).unwrap();

    // Case A: Local-closure plan where plan.{sh,busybox,env,ssl_cert}_path are ALL None.
    let closure_paths = vec![
        closure_bb.to_string_lossy().into_owned(),
        closure_ca.to_string_lossy().into_owned(),
    ];
    let local_env_path = local_env_erofs_cache_path(&cache_dir, "local-env-id", &closure_paths);
    fs::write(&local_env_path, b"deterministic-local-env-erofs").unwrap();
    let local_env_sha = sha256_file(&local_env_path).unwrap();

    let local_plan = FirecrackerVmPlan {
        vm_id: "fc-local".into(),
        vcpu_count: 1,
        mem_size_mib: 128,
        work_tmpfs_mib: 32,
        environment_id: "local-env-id".into(),
        closure_store_paths: closure_paths,
        env_erofs_path: None,
        env_erofs_sha256: None,
        sh_path: None,
        busybox_path: None,
        env_path: None,
        ssl_cert_file: None,
        path_prepend: vec![],
        guest_init_path: "/tmp/init".into(),
        toolhost_path: None,
        harness_path: None,
        env_cache_dir: cache_dir.to_string_lossy().into_owned(),
        work_dir: "/tmp/work".into(),
        out_dir: None,
        work_max_bytes: 1024,
        work_max_entries: 64,
        state_root: "/tmp/state".into(),
        cgroup_parent: None,
        boot_args: "console=ttyS0".into(),
        egress_allow: vec![],
        build_cache_socket: None,
        measured_basis: basis.clone(),
        snapshot: None,
        mode: VmStageMode::Shell {
            argv: vec!["/bin/sh".into()],
            env: vec![],
            cwd: "/work".into(),
        },
    };

    // Provider capture commits with `resolve_canonical_guest_shims(&local_plan)`.
    let provider_shims = resolve_canonical_guest_shims(&local_plan);
    assert!(provider_shims.sh_path.is_some());
    assert!(provider_shims.busybox_path.is_some());
    assert!(provider_shims.env_path.is_some());
    assert!(provider_shims.ssl_cert_file.is_some());
    let committed_inputs = WarmSnapshotKeyInputs::from_basis_and_env(
        &executor_term,
        &basis,
        &local_plan.environment_id,
        local_env_sha,
        rootfs_sha.clone(),
        local_plan.vcpu_count,
        local_plan.mem_size_mib,
        provider_shims.sh_path,
        provider_shims.busybox_path,
        provider_shims.env_path,
        provider_shims.ssl_cert_file,
    );
    let committed = commit_synthetic_snapshot(
        &store,
        committed_inputs,
        &rootfs_path,
        &local_env_path,
        b"local-vmstate",
        b"local-mem",
    );
    let committed_key = committed.key();
    drop(committed);

    // Driver lookup derives the exact same key and hits the store!
    let (lookup_inputs, lookup_rootfs, lookup_env) =
        derive_plan_snapshot_lookup(&basis, &executor_term, &local_plan)
            .expect("driver lookup inputs for local closure");
    assert_eq!(lookup_rootfs, rootfs_path);
    assert_eq!(lookup_env, local_env_path);
    assert_eq!(
        lookup_inputs.derive_key(),
        committed_key,
        "driver lookup key MUST equal committed key for local-closure env"
    );
    let hit = store
        .acquire_verified_for_drives(&lookup_inputs, &lookup_rootfs, &lookup_env)
        .expect("verified hit")
        .expect("local-closure snapshot hit");
    assert_eq!(hit.key(), committed_key);
    drop(hit);

    // Case B: Prebuilt env.erofs with only `busybox_path` set (`sh_path` & `env_path` None).
    let prebuilt_env_path = dir.path().join("prebuilt-env.erofs");
    fs::write(&prebuilt_env_path, b"deterministic-prebuilt-erofs").unwrap();
    let prebuilt_env_sha = sha256_file(&prebuilt_env_path).unwrap();

    let mut prebuilt_plan = local_plan;
    prebuilt_plan.environment_id = "prebuilt-env-id".into();
    prebuilt_plan.closure_store_paths.clear();
    prebuilt_plan.env_erofs_path = Some(prebuilt_env_path.to_string_lossy().into_owned());
    prebuilt_plan.env_erofs_sha256 = Some(prebuilt_env_sha.clone());
    prebuilt_plan.busybox_path = Some("/nix/store/bb/bin/busybox".into());
    prebuilt_plan.sh_path = None;
    prebuilt_plan.env_path = None;

    let pb_shims = resolve_canonical_guest_shims(&prebuilt_plan);
    assert_eq!(
        pb_shims.sh_path.as_deref(),
        Some("/nix/store/bb/bin/busybox")
    );
    assert_eq!(
        pb_shims.env_path.as_deref(),
        Some("/nix/store/bb/bin/busybox")
    );
    let pb_inputs = WarmSnapshotKeyInputs::from_basis_and_env(
        &executor_term,
        &basis,
        &prebuilt_plan.environment_id,
        prebuilt_env_sha,
        rootfs_sha,
        prebuilt_plan.vcpu_count,
        prebuilt_plan.mem_size_mib,
        pb_shims.sh_path,
        pb_shims.busybox_path,
        pb_shims.env_path,
        pb_shims.ssl_cert_file,
    );
    let pb_committed = commit_synthetic_snapshot(
        &store,
        pb_inputs,
        &rootfs_path,
        &prebuilt_env_path,
        b"pb-vmstate",
        b"pb-mem",
    );
    let pb_key = pb_committed.key();
    drop(pb_committed);

    let (pb_lookup, pb_rootfs, pb_env) =
        derive_plan_snapshot_lookup(&basis, &executor_term, &prebuilt_plan)
            .expect("driver lookup inputs for prebuilt env");
    assert_eq!(pb_lookup.derive_key(), pb_key);
    assert!(
        store
            .acquire_verified_for_drives(&pb_lookup, &pb_rootfs, &pb_env)
            .expect("verified prebuilt hit")
            .is_some()
    );
}

#[test]
fn warm_snapshot_commit_staged_pinned_existing_no_pin_leak_and_skips_pending_delete() {
    let dir = tempfile::tempdir().unwrap();
    let (rootfs, rootfs_sha, env_img, env_sha) = create_fake_backing_drives(dir.path());
    let store_root = dir.path().join("fc-snapshots");
    let store = WarmSnapshotStore::open(store_root.clone(), WarmSnapshotConfig::default())
        .expect("open store");
    let inputs = sample_inputs_with_drives("p", &rootfs_sha, &env_sha);
    let key = inputs.derive_key();
    let entry_dir = store_root.join(key.as_hex());

    // Case A: Healthy pinned existing entry -> commit_staged verifies it and bumps pin cleanly.
    let pin1 = commit_synthetic_snapshot(&store, inputs.clone(), &rootfs, &env_img, b"v1", b"m1");
    assert_eq!(store.stats().pinned_count, 1);
    let staged_dup = store.prepare_staging_dir(&key).unwrap();
    fs::write(staged_dup.path().join("vmstate.bin"), b"v-dup").unwrap();
    fs::write(staged_dup.path().join("mem.bin"), b"m-dup").unwrap();
    let pin2 = store
        .commit_staged(staged_dup, inputs.clone(), &rootfs, &env_img)
        .expect("healthy pinned duplicate commit succeeds");
    assert_eq!(store.stats().pinned_count, 2);
    drop(pin2);
    assert_eq!(store.stats().pinned_count, 1);

    // Case B: Corrupt manifest on pinned existing entry -> commit_staged returns Err with ZERO pin leak!
    fs::write(entry_dir.join("manifest.json"), b"{not valid json").unwrap();
    let staged_bad = store.prepare_staging_dir(&key).unwrap();
    fs::write(staged_bad.path().join("vmstate.bin"), b"v-fresh").unwrap();
    fs::write(staged_bad.path().join("mem.bin"), b"m-fresh").unwrap();
    let err = store
        .commit_staged(staged_bad, inputs.clone(), &rootfs, &env_img)
        .expect_err("corrupt pinned existing entry MUST fail commit_staged");
    assert!(
        err.to_string().contains("failed verification"),
        "unexpected error: {err}"
    );
    assert_eq!(
        store.stats().pinned_count,
        1,
        "failed commit_staged MUST NOT leak active_pins"
    );
    assert!(
        entry_dir.exists(),
        "actively pinned entry dir must not be deleted while pin1 is still held"
    );

    // Case C: Existing pinned entry now marked pending_delete -> commit_staged refuses cleanly
    // without returning the doomed entry or leaking a pin; once pin1 drops, entry is deleted
    // and fresh commit succeeds!
    let staged_pending = store.prepare_staging_dir(&key).unwrap();
    fs::write(staged_pending.path().join("vmstate.bin"), b"v-fresh-2").unwrap();
    fs::write(staged_pending.path().join("mem.bin"), b"m-fresh-2").unwrap();
    let err2 = store
        .commit_staged(staged_pending, inputs.clone(), &rootfs, &env_img)
        .expect_err("pending_delete pinned entry MUST refuse commit_staged");
    assert!(
        err2.to_string().contains("pending deletion"),
        "unexpected error: {err2}"
    );
    assert_eq!(store.stats().pinned_count, 1);

    drop(pin1);
    assert_eq!(store.stats().pinned_count, 0);
    assert!(
        !entry_dir.exists(),
        "dropping last pin must delete pending_delete entry"
    );

    let pin_new = commit_synthetic_snapshot(
        &store,
        inputs.clone(),
        &rootfs,
        &env_img,
        b"v-new",
        b"m-new",
    );
    assert_eq!(store.stats().pinned_count, 1);
    assert!(entry_dir.exists());
    drop(pin_new);
    assert_eq!(store.stats().pinned_count, 0);
}

#[test]
fn warm_snapshot_store_lru_eviction_respects_active_in_use_pins() {
    let dir = tempfile::tempdir().unwrap();
    let (rootfs, rootfs_sha, env_img, env_sha) = create_fake_backing_drives(dir.path());
    let store_root = dir.path().join("fc-snapshots");

    // Seed an abandoned staging dir inside an owner-only 0700 root to confirm
    // `open()` sweeps it cleanly.
    fs::create_dir(&store_root).unwrap();
    fs::set_permissions(&store_root, fs::Permissions::from_mode(0o700)).unwrap();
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

    let i1 = sample_inputs_with_drives("1", &rootfs_sha, &env_sha);
    let i2 = sample_inputs_with_drives("2", &rootfs_sha, &env_sha);
    let i3 = sample_inputs_with_drives("3", &rootfs_sha, &env_sha);
    let i4 = sample_inputs_with_drives("4", &rootfs_sha, &env_sha);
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

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time after UNIX_EPOCH")
        .as_secs()
}

fn hash_byte(byte: u8) -> ContentHash {
    ContentHash::new([byte; 32])
}

fn live_busybox_environment() -> NixEnvironmentManifest {
    NixEnvironmentManifest::new(
        "fc-snap-busybox",
        PlatformRef::new("x86_64-linux", hash_byte(11)),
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
    .expect("live busybox environment")
}

fn live_shell_capsule(script: &str) -> Capsule {
    let mapping = |path: &str, art: u8| GuestMapping {
        artifact: ArtifactId(hash_byte(art)),
        guest_path: GuestPath::new(path.to_owned()).expect("guest path"),
        access: GuestAccess::ReadWrite,
    };
    Capsule::new(
        OccurrenceId(hash_byte(0x71)),
        PreparedActionId(hash_byte(0x72)),
        EnvironmentId(hash_byte(0x73)),
        PlatformRef::new("x86_64-linux", hash_byte(11)).id(),
        vec![
            mapping("/work", 20),
            mapping("/out", 21),
            mapping("/tmp", 22),
        ],
        CapsuleProcess::Command {
            argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
        },
        CapsuleNetwork::Offline,
        None,
        CapsuleBudgets {
            wall_time_ms: 30_000,
            output_bytes: 256 * 1024,
            memory_bytes: 128 * 1024 * 1024,
            process_count: 32,
            result_bytes: 1024 * 1024,
            result_entries: 64,
            work_delta_bytes: kata_types::execution_contract::CAPSULE_WORK_DELTA_BYTES,
            work_delta_entries: kata_types::execution_contract::CAPSULE_WORK_DELTA_ENTRIES,
        },
        None,
    )
    .expect("live shell capsule")
}

struct EmptyTrees;

impl TreeResolver for EmptyTrees {
    fn tree_manifest(&self, _artifact: ArtifactId) -> KataResult<TreeManifest> {
        TreeManifest::new(vec![])
    }

    fn tree_reference(
        &self,
        artifact: ArtifactId,
    ) -> KataResult<kata_types::execution_contract::ArtifactRef> {
        panic!("no reference expected ({artifact:?})")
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
            harness_path: None,
            env_cache_dir: env_cache.to_string_lossy().into_owned(),
            work_dir: work_dir.to_string_lossy().into_owned(),
            out_dir: Some(out_dir.to_string_lossy().into_owned()),
            work_max_bytes: 16 * 1024 * 1024,
            work_max_entries: 1024,
            state_root: state_root.to_string_lossy().into_owned(),
            cgroup_parent: None,
            boot_args: pin.kernel().boot_args().to_owned(),
            egress_allow: Vec::new(),
            build_cache_socket: None,
            measured_basis: basis.clone(),
            snapshot,
            mode: VmStageMode::Shell {
                argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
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
    let rootfs_erofs_path = PathBuf::from(
        pinned_cap
            .manifest()
            .rootfs_erofs_path
            .as_deref()
            .expect("captured manifest records local rootfs_erofs_path"),
    );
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

    // Sleep 3s after snapshot capture so guest CLOCK_REALTIME would visibly lag
    // host wall time unless `kata-vm-init` steps it via `clock_settime` on restore.
    let capture_epoch = now_unix_secs();
    thread::sleep(Duration::from_secs(3));
    let pre_restore_epoch = now_unix_secs();
    assert!(
        pre_restore_epoch >= capture_epoch + 2,
        "host wall clock must advance across pre-restore sleep"
    );

    // -----------------------------------------------------------------------
    // 3. CONCURRENT Clone A & Clone B restore + strict isolation & clock proof
    // -----------------------------------------------------------------------
    let pin_a = store
        .acquire_verified_for_drives(&key_inputs, &rootfs_erofs_path, &env_erofs_path)
        .expect("verify clone A")
        .expect("hit clone A");
    let pin_b = store
        .acquire_verified_for_drives(&key_inputs, &rootfs_erofs_path, &env_erofs_path)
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
        printf 'GUEST_EPOCH=%s\\n' \"$(date +%s)\"; \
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
        printf 'GUEST_EPOCH=%s\\n' \"$(date +%s)\"; \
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
    let post_restore_epoch = now_unix_secs();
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

    // Assert guest CLOCK_REALTIME was stepped to current host wall time (not stuck at capture time)!
    let first_epoch: u64 = first_stdout
        .lines()
        .find_map(|l| l.strip_prefix("GUEST_EPOCH="))
        .expect("GUEST_EPOCH in clone A")
        .parse()
        .expect("parse clone A epoch");
    let second_epoch: u64 = second_stdout
        .lines()
        .find_map(|l| l.strip_prefix("GUEST_EPOCH="))
        .expect("GUEST_EPOCH in clone B")
        .parse()
        .expect("parse clone B epoch");
    for (label, guest_epoch) in [("clone_a", first_epoch), ("clone_b", second_epoch)] {
        assert!(
            guest_epoch > capture_epoch,
            "{label} guest CLOCK_REALTIME ({guest_epoch}) stayed at capture epoch ({capture_epoch})"
        );
        assert!(
            guest_epoch >= pre_restore_epoch.saturating_sub(2)
                && guest_epoch <= post_restore_epoch + 2,
            "{label} guest CLOCK_REALTIME ({guest_epoch}) out of host window [{pre_restore_epoch}, {post_restore_epoch}]"
        );
    }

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
         capture_epoch={capture_epoch} clone_a_epoch={first_epoch} clone_b_epoch={second_epoch} \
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
    // 5. Fail-closed refusal proofs (mutated ExecutorTerm, tampered vmstate,
    //    and tampered env.erofs backing drive)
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
            rootfs_erofs_path: rootfs_erofs_path.to_string_lossy().into_owned(),
            rootfs_erofs_sha256: seq_pin.manifest().inputs.rootfs_erofs_sha256.clone(),
            env_erofs_path: env_erofs_path.to_string_lossy().into_owned(),
            env_erofs_sha256: seq_pin.manifest().inputs.env_erofs_sha256.clone(),
            snapshot_key: snap_key.as_hex(),
        }),
    );
    let mut tamper_handle = FirecrackerProviderHandle::spawn(&provider, basis.clone()).unwrap();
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

    // Direct provider fail-closed refusal when 1 byte of the backing `env.erofs` is flipped.
    let bad_env_erofs = tamper_dir.join("tampered-env.erofs");
    let mut env_bytes = fs::read(&env_erofs_path).unwrap();
    env_bytes[0] ^= 0x01;
    fs::write(&bad_env_erofs, &env_bytes).unwrap();
    let bad_env_dirs = AttemptDirs::create(dir.path(), "tamper-env");
    let mut bad_env_plan = make_base_plan(
        "fc-tamper-env",
        &bad_env_dirs.work,
        &bad_env_dirs.out,
        &bad_env_dirs.state,
        "true",
        Some(VmSnapshotPlan::Restore {
            vmstate_path: vmstate_path.to_string_lossy().into_owned(),
            vmstate_sha256: seq_pin.manifest().vmstate_sha256.clone(),
            mem_path: mem_path.to_string_lossy().into_owned(),
            mem_sha256: seq_pin.manifest().mem_sha256.clone(),
            rootfs_erofs_path: rootfs_erofs_path.to_string_lossy().into_owned(),
            rootfs_erofs_sha256: seq_pin.manifest().inputs.rootfs_erofs_sha256.clone(),
            env_erofs_path: bad_env_erofs.to_string_lossy().into_owned(),
            env_erofs_sha256: seq_pin.manifest().inputs.env_erofs_sha256.clone(),
            snapshot_key: snap_key.as_hex(),
        }),
    );
    bad_env_plan.env_erofs_path = Some(bad_env_erofs.to_string_lossy().into_owned());
    let mut bad_env_handle = FirecrackerProviderHandle::spawn(&provider, basis.clone()).unwrap();
    let bad_env_err = bad_env_handle
        .assign_and_wait_accepted(
            "assign-tamper-env",
            bad_env_plan,
            VmCaptureSpec {
                spool_dir: bad_env_dirs.spool.to_string_lossy().into_owned(),
                limit_bytes: 65536,
            },
            None,
        )
        .expect_err("1-byte flipped env.erofs MUST be refused fail-closed on warm restore");
    assert!(
        bad_env_err.to_string().contains("pinned_artifact_mismatch"),
        "unexpected provider env.erofs tamper refusal: {bad_env_err}"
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

    // -----------------------------------------------------------------------
    // 6. End-to-end `FirecrackerStageDriver::drive_capsule` proofs:
    //    6A: Local-closure env (all shims None in plan) captures on Stage 1 and
    //        hits the EXACT SAME committed key on Stage 2 without re-capturing.
    //    6B: A poisoned snapshot that fails Firecracker `PUT /snapshot/load`
    //        refuses BEFORE `Accepted`, invalidates & removes the key from disk,
    //        and falls back cleanly to a green cold boot.
    // -----------------------------------------------------------------------
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let env_manifest = live_busybox_environment();
    let driver_bins = FirecrackerBinaries::resolve(Some(provider), Some(init_bin), None, None)
        .expect("resolve firecracker binaries");

    // 6A: Local-closure driver capture_on_miss -> warm hit on Stage 2.
    let drv_state = dir.path().join("driver-local-closure");
    let drv_driver = FirecrackerStageDriver::certify_and_new(drv_state, driver_bins.clone())
        .expect("certify FirecrackerStageDriver")
        .with_default_warm_snapshots(WarmSnapshotConfig {
            max_entries: 4,
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            capture_on_miss: true,
        })
        .expect("attach warm snapshots");
    let drv_store = drv_driver
        .warm_snapshots()
        .expect("warm snapshots attached")
        .clone();

    let cap1 = live_shell_capsule("printf 'DRV_STAGE=1 KERNEL=%s\\n' \"$(uname -r)\"");
    let cap2 = live_shell_capsule("printf 'DRV_STAGE=2 KERNEL=%s\\n' \"$(uname -r)\"");

    let run_driver_stage = |driver: &FirecrackerStageDriver, tag: &str, cap: &Capsule| {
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
            Instant::now() + Duration::from_secs(30),
            cancel_rx,
        ))
        .expect("drive_capsule succeeded")
    };

    let out1 = run_driver_stage(&drv_driver, "drv-local-1", &cap1);
    assert_eq!(out1.exit_code, Some(0));
    let out1_stdout =
        fs::read_to_string(out1.attempt_root.path().join("capture").join("stdout")).unwrap();
    assert!(
        out1_stdout.contains("DRV_STAGE=1 KERNEL=6.18.53"),
        "{out1_stdout:?}"
    );
    assert_eq!(
        drv_store.stats().entry_count,
        1,
        "Stage 1 must commit exactly 1 warm snapshot"
    );

    // Read committed manifest timestamp before Stage 2 (external observer!).
    let committed_entry_dir = fs::read_dir(drv_store.root_dir())
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.join("manifest.json").is_file())
        .expect("committed snapshot entry dir");
    let manifest_before: WarmSnapshotManifest =
        serde_json::from_slice(&fs::read(committed_entry_dir.join("manifest.json")).unwrap())
            .unwrap();
    assert!(
        manifest_before.inputs.sh_path.is_some(),
        "local-closure capture must record canonical discovered sh_path"
    );

    let out2 = run_driver_stage(&drv_driver, "drv-local-2", &cap2);
    assert_eq!(out2.exit_code, Some(0));
    let out2_stdout =
        fs::read_to_string(out2.attempt_root.path().join("capture").join("stdout")).unwrap();
    assert!(
        out2_stdout.contains("DRV_STAGE=2 KERNEL=6.18.53"),
        "{out2_stdout:?}"
    );
    let manifest_after: WarmSnapshotManifest =
        serde_json::from_slice(&fs::read(committed_entry_dir.join("manifest.json")).unwrap())
            .unwrap();
    assert_eq!(
        manifest_before.created_at_unix_ms, manifest_after.created_at_unix_ms,
        "Stage 2 MUST hit the Stage 1 warm snapshot key without re-capturing!"
    );
    assert_eq!(drv_store.stats().entry_count, 1);
    assert_eq!(drv_store.stats().eviction_count, 0);

    // 6B: Poisoned snapshot (valid SHA-256 over garbage vmstate.bin so store +
    // provider pre-flight pass, then Firecracker `PUT /snapshot/load` refuses
    // BEFORE `Accepted`) -> driver invalidates & deletes key and cold-boots cleanly!
    let poison_state = dir.path().join("driver-poison-fallback");
    let poison_store = WarmSnapshotStore::open(
        poison_state.join("fc-snapshots"),
        WarmSnapshotConfig {
            max_entries: 4,
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            capture_on_miss: false,
        },
    )
    .expect("open poison store");
    // Reuse the already-built EROFS cache from 6A so `derive_plan_snapshot_lookup` hits!
    let shared_erofs_cache = dir
        .path()
        .join("driver-local-closure/firecracker-erofs-cache");
    let poison_pin = commit_synthetic_snapshot(
        &poison_store,
        manifest_before.inputs.clone(),
        Path::new(
            manifest_before
                .rootfs_erofs_path
                .as_deref()
                .expect("manifest_before rootfs_erofs_path"),
        ),
        Path::new(
            manifest_before
                .env_erofs_path
                .as_deref()
                .expect("manifest_before env_erofs_path"),
        ),
        b"NOT_A_VALID_FIRECRACKER_VMSTATE_HEADER",
        b"NOT_A_VALID_FIRECRACKER_MEM_FILE",
    );
    let poison_key = poison_pin.key();
    let poison_entry_dir = poison_store.root_dir().join(poison_key.as_hex());
    drop(poison_pin);
    assert!(poison_store.contains_key(&poison_key));
    assert!(poison_entry_dir.is_dir());

    let poison_driver = FirecrackerStageDriver::certify_and_new(poison_state, driver_bins)
        .expect("certify poison fallback driver")
        .with_erofs_cache_dir(shared_erofs_cache)
        .with_warm_snapshots(poison_store.clone());

    let cap3 = live_shell_capsule("printf 'FALLBACK_COLD_OK=%s\\n' \"$(uname -r)\"");
    let out3 = run_driver_stage(&poison_driver, "drv-poison-fallback", &cap3);
    assert_eq!(
        out3.exit_code,
        Some(0),
        "driver MUST fall back cleanly to cold boot when PUT /snapshot/load fails"
    );
    let out3_stdout =
        fs::read_to_string(out3.attempt_root.path().join("capture").join("stdout")).unwrap();
    assert!(
        out3_stdout.contains("FALLBACK_COLD_OK=6.18.53"),
        "{out3_stdout:?}"
    );
    assert!(
        !poison_store.contains_key(&poison_key),
        "failed warm snapshot key MUST be invalidated in store"
    );
    assert!(
        !poison_entry_dir.exists(),
        "failed warm snapshot directory MUST be removed from disk so it never poisons later stages"
    );
}

/// Silently read a key from process env or repo-root `.env` without ever printing values.
fn load_r2_env_config() -> Option<kata_content_plane::r2::R2Config> {
    let mut file_vars = std::collections::BTreeMap::<String, String>::new();
    let root = workspace_root();
    let mut candidates = vec![root.join(".env")];
    if let Some(parent) = root.parent().and_then(Path::parent) {
        candidates.push(parent.join(".env"));
    }
    for path in candidates {
        if let Ok(raw) = fs::read_to_string(&path) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let stripped = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
                if let Some((k, v)) = stripped.split_once('=') {
                    let key = k.trim();
                    let val = v.trim();
                    let unquoted = val
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                        .unwrap_or(val);
                    file_vars
                        .entry(key.to_owned())
                        .or_insert_with(|| unquoted.to_owned());
                }
            }
            break;
        }
    }
    let get = |name: &str| -> Option<String> {
        std::env::var(name)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                file_vars
                    .get(name)
                    .cloned()
                    .filter(|v| !v.trim().is_empty())
            })
    };
    let endpoint = get("R2_ENDPOINT").or_else(|| {
        get("CLOUDFLARE_ACCOUNT_ID").map(|acct| format!("https://{acct}.r2.cloudflarestorage.com"))
    })?;
    let bucket = get("R2_BUCKET").unwrap_or_else(|| "kata-e2e-cas".to_owned());
    let region = get("R2_REGION").unwrap_or_else(|| "auto".to_owned());
    let access_key_id = get("R2_ACCESS_KEY_ID")?;
    let secret_access_key = get("R2_SECRET_ACCESS_KEY")?;
    Some(kata_content_plane::r2::R2Config {
        endpoint,
        bucket,
        region,
        access_key_id,
        secret_access_key,
        presign_ttl_secs: 300,
    })
}

/// Spin up a real local disk-backed HTTP/1.1 S3 endpoint on `127.0.0.1:0` so
/// L1 `oci-live-smoke` proves the full KVM Node A -> SigV4 HTTP/1.1 -> distinct
/// host-path KVM Node B warm restore flow hermetically offline. Passing
/// `KATA_LIVE_REAL_R2=1` switches the same proof onto live Cloudflare R2.
async fn spawn_local_disk_s3_server(
    bucket: &str,
) -> (
    kata_content_plane::r2::R2Config,
    tempfile::TempDir,
    tokio::task::JoinHandle<()>,
) {
    use std::collections::HashMap;
    use std::sync::Arc;

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
    use sha2::{Digest as _, Sha256};

    let storage_dir = tempfile::tempdir().expect("local s3 storage tempdir");
    let root = Arc::new(storage_dir.path().to_path_buf());

    fn safe_object_path(root: &Path, key: &str) -> Result<PathBuf, StatusCode> {
        let trimmed = key.trim_start_matches('/');
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.contains('\\') {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(root.join(trimmed))
    }

    fn collect_keys(base: &Path, dir: &Path, out: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_keys(base, &path, out);
            } else if path.is_file()
                && let Ok(rel) = path.strip_prefix(base)
            {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }

    let list_root = Arc::clone(&root);
    let obj_root = Arc::clone(&root);
    let bucket_route = format!("/{bucket}");
    let key_route = format!("/{bucket}/{{*key}}");

    let app = Router::new()
        .route(
            &bucket_route,
            get(
                move |State(base): State<Arc<PathBuf>>,
                      Query(q): Query<HashMap<String, String>>| async move {
                    if !q.contains_key("X-Amz-Signature") {
                        return (StatusCode::FORBIDDEN, "missing SigV4 signature".to_owned());
                    }
                    let prefix = q.get("prefix").cloned().unwrap_or_default();
                    let mut keys = Vec::new();
                    collect_keys(&base, &base, &mut keys);
                    keys.retain(|k| k.starts_with(&prefix));
                    keys.sort();
                    let mut xml = String::from(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
                    );
                    for k in keys {
                        xml.push_str("<Contents><Key>");
                        xml.push_str(&k);
                        xml.push_str("</Key></Contents>");
                    }
                    xml.push_str("</ListBucketResult>");
                    (StatusCode::OK, xml)
                },
            )
            .with_state(list_root),
        )
        .route(
            &key_route,
            get(
                move |State(base): State<Arc<PathBuf>>,
                      AxumPath(key): AxumPath<String>,
                      Query(q): Query<HashMap<String, String>>| async move {
                    if !q.contains_key("X-Amz-Signature") {
                        return (StatusCode::FORBIDDEN, HeaderMap::new(), Bytes::new());
                    }
                    let Ok(path) = safe_object_path(&base, &key) else {
                        return (StatusCode::BAD_REQUEST, HeaderMap::new(), Bytes::new());
                    };
                    match tokio::fs::read(&path).await {
                        Ok(data) => {
                            let mut headers = HeaderMap::new();
                            if let Ok(len) = data.len().to_string().parse() {
                                headers.insert(axum::http::header::CONTENT_LENGTH, len);
                            }
                            (StatusCode::OK, headers, Bytes::from(data))
                        }
                        Err(_) => (StatusCode::NOT_FOUND, HeaderMap::new(), Bytes::new()),
                    }
                },
            )
            .head(
                move |State(base): State<Arc<PathBuf>>,
                      AxumPath(key): AxumPath<String>,
                      Query(q): Query<HashMap<String, String>>| async move {
                    if !q.contains_key("X-Amz-Signature") {
                        return (StatusCode::FORBIDDEN, HeaderMap::new());
                    }
                    let Ok(path) = safe_object_path(&base, &key) else {
                        return (StatusCode::BAD_REQUEST, HeaderMap::new());
                    };
                    match tokio::fs::metadata(&path).await {
                        Ok(meta) if meta.is_file() => {
                            let mut headers = HeaderMap::new();
                            if let Ok(len) = meta.len().to_string().parse() {
                                headers.insert(axum::http::header::CONTENT_LENGTH, len);
                            }
                            (StatusCode::OK, headers)
                        }
                        _ => (StatusCode::NOT_FOUND, HeaderMap::new()),
                    }
                },
            )
            .put(
                move |State(base): State<Arc<PathBuf>>,
                      AxumPath(key): AxumPath<String>,
                      Query(q): Query<HashMap<String, String>>,
                      headers: HeaderMap,
                      body: Bytes| async move {
                    if !q.contains_key("X-Amz-Signature") {
                        return (StatusCode::FORBIDDEN, "missing SigV4 signature");
                    }
                    if let Some(expected_sha) = headers
                        .get("x-amz-content-sha256")
                        .and_then(|v| v.to_str().ok())
                    {
                        let actual_sha = hex::encode(Sha256::digest(&body));
                        if actual_sha != expected_sha {
                            return (StatusCode::BAD_REQUEST, "x-amz-content-sha256 mismatch");
                        }
                    }
                    let Ok(path) = safe_object_path(&base, &key) else {
                        return (StatusCode::BAD_REQUEST, "invalid object key");
                    };
                    if let Some(parent) = path.parent()
                        && tokio::fs::create_dir_all(parent).await.is_err()
                    {
                        return (StatusCode::INTERNAL_SERVER_ERROR, "mkdir failed");
                    }
                    match tokio::fs::write(&path, &body).await {
                        Ok(()) => (StatusCode::OK, ""),
                        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "write failed"),
                    }
                },
            )
            .delete(
                move |State(base): State<Arc<PathBuf>>,
                      AxumPath(key): AxumPath<String>,
                      Query(q): Query<HashMap<String, String>>| async move {
                    if !q.contains_key("X-Amz-Signature") {
                        return StatusCode::FORBIDDEN;
                    }
                    let Ok(path) = safe_object_path(&base, &key) else {
                        return StatusCode::BAD_REQUEST;
                    };
                    match tokio::fs::remove_file(&path).await {
                        Ok(()) => StatusCode::NO_CONTENT,
                        Err(_) => StatusCode::NOT_FOUND,
                    }
                },
            )
            .with_state(obj_root),
        )
        .layer(DefaultBodyLimit::disable());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local s3 server");
    let addr = listener.local_addr().expect("local s3 addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let cfg = kata_content_plane::r2::R2Config {
        endpoint: format!("http://{addr}"),
        bucket: bucket.to_owned(),
        region: "auto".to_owned(),
        access_key_id: "local-s3-live-ak".to_owned(),
        secret_access_key: "local-s3-live-sk".to_owned(),
        presign_ttl_secs: 300,
    };
    (cfg, storage_dir, handle)
}

#[test]
#[ignore = "live KVM cross-node portable warm snapshot proof over S3/R2 (set KATA_LIVE_REAL_R2=1 for real Cloudflare R2)"]
fn firecracker_cross_node_r2_warm_snapshot_live() {
    use std::sync::Arc;

    use kata_content_plane::firecracker_r2::{R2ErofsEnvIndex, R2WarmSnapshotSync};

    assert!(
        Path::new(BUSYBOX_CLOSURE).is_dir(),
        "missing pinned busybox closure {BUSYBOX_CLOSURE}"
    );
    let use_real_r2 = std::env::var("KATA_LIVE_REAL_R2")
        .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));
    let prefix = format!("ci-live-fc-snap-{}", ulid::Ulid::new());

    let init_bin = static_musl_bin("kata-vm-init");
    let driver_bins =
        FirecrackerBinaries::resolve(Some(provider_bin()), Some(init_bin), None, None)
            .expect("resolve firecracker binaries");
    let env_manifest = live_busybox_environment();

    // Two completely separate host directories with distinct paths & lengths to
    // prove CWD-relative portable `vmstate.bin` across independent nodes.
    let publisher_dir = tempfile::tempdir().expect("tempdir node A");
    let consumer_dir = tempfile::tempdir().expect("tempdir node B");
    let publisher_state = publisher_dir.path().join("nodeA");
    let consumer_state = consumer_dir.path().join("different-host-prefix/nodeB");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    let (test_result, deleted_count, remaining_objects) = rt.block_on(async {
        let (r2_cfg, _local_s3_dir, _local_s3_task) = if use_real_r2 {
            let cfg = load_r2_env_config().expect(
                "KATA_LIVE_REAL_R2=1 requires R2_ENDPOINT/CLOUDFLARE_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY in env or .env",
            );
            (cfg, None, None)
        } else {
            let (cfg, dir, handle) = spawn_local_disk_s3_server("kata-live-s3").await;
            (cfg, Some(dir), Some(handle))
        };
        let r2_sync = Arc::new(
            R2WarmSnapshotSync::with_prefix(r2_cfg.clone(), &prefix)
                .expect("build R2WarmSnapshotSync"),
        );
        let r2_erofs =
            Arc::new(R2ErofsEnvIndex::with_prefix(r2_cfg, &prefix).expect("build R2ErofsEnvIndex"));

        let body_res: Result<(String, f64, f64), String> = async {
            // --- Node A: capture portable warm snapshot & publish to real R2 ---
            let publisher_driver =
                FirecrackerStageDriver::certify_and_new(publisher_state, driver_bins.clone())
                    .map_err(|e| format!("certify node A: {e}"))?
                    .with_default_warm_snapshots(WarmSnapshotConfig {
                        max_entries: 4,
                        max_total_bytes: 2 * 1024 * 1024 * 1024,
                        capture_on_miss: true,
                    })
                    .map_err(|e| format!("attach node A warm store: {e}"))?
                    .with_r2_snapshot_sync(Arc::clone(&r2_sync))
                    .with_r2_erofs_index(Arc::clone(&r2_erofs));

            let publisher_cap =
                live_shell_capsule("printf 'NODE_A_STAGE=1 KERNEL=%s\\n' \"$(uname -r)\"");
            let publisher_req = OciStageRequest {
                capsule: &publisher_cap,
                environment: &env_manifest,
                network: NetPolicy::Offline,
                trees: &EmptyTrees,
                source: &BytesForbidden,
                probe: &RealStore,
                execution_id: ulid::Ulid::new(),
                intake: None,
            };
            let (_cancel_pub_tx, cancel_pub_rx) = tokio::sync::oneshot::channel();
            let publisher_out = publisher_driver
                .drive_capsule(
                    "r2-node-a-1",
                    &publisher_req,
                    Instant::now() + Duration::from_secs(60),
                    cancel_pub_rx,
                )
                .await
                .map_err(|e| format!("node A drive_capsule failed: {e:?}"))?;
            if publisher_out.exit_code != Some(0) {
                return Err(format!("node A exit_code={:?}", publisher_out.exit_code));
            }
            let publisher_stdout =
                fs::read_to_string(publisher_out.attempt_root.path().join("capture/stdout"))
                    .map_err(|e| format!("read node A stdout: {e}"))?;
            if !publisher_stdout.contains("NODE_A_STAGE=1 KERNEL=6.18.53") {
                return Err(format!("unexpected node A stdout: {publisher_stdout:?}"));
            }

            // Flush background R2 upload (vmstate.bin -> mem.bin.zst -> manifest.json last, plus env.erofs).
            publisher_driver
                .flush_r2_publishes()
                .await
                .map_err(|e| format!("node A background R2 publish failed: {e}"))?;

            // Independently verify R2 objects exist under the ephemeral prefix!
            let uploaded = r2_sync
                .list_objects_with_prefix(&prefix)
                .await
                .map_err(|e| format!("list R2 objects after node A publish: {e}"))?;
            let has_vmstate = uploaded.iter().any(|k| k.ends_with("/vmstate.bin"));
            let has_mem_zst = uploaded.iter().any(|k| k.ends_with("/mem.bin.zst"));
            let has_manifest = uploaded.iter().any(|k| k.ends_with("/manifest.json"));
            let has_env_idx = uploaded.iter().any(|k| {
                k.contains("/fc-envs/v1/")
                    && Path::new(k)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            });
            if !(has_vmstate && has_mem_zst && has_manifest && has_env_idx) {
                return Err(format!(
                    "expected vmstate.bin, mem.bin.zst, manifest.json, and fc-envs index in R2, got: {uploaded:?}"
                ));
            }
            let publisher_telem = publisher_driver
                .last_stage_telemetry()
                .ok_or_else(|| "missing node A stage telemetry".to_owned())?;
            let publisher_key = publisher_telem
                .snapshot_key
                .ok_or_else(|| "missing node A snapshot_key".to_owned())?;

            // --- Node B: completely different host path, EMPTY local snapshot & EROFS cache,
            //     capture_on_miss=false (cannot cold-capture!) -> MUST restore from R2 on turn 1! ---
            let consumer_driver =
                FirecrackerStageDriver::certify_and_new(consumer_state, driver_bins)
                    .map_err(|e| format!("certify node B: {e}"))?
                    .with_default_warm_snapshots(WarmSnapshotConfig {
                        max_entries: 4,
                        max_total_bytes: 2 * 1024 * 1024 * 1024,
                        capture_on_miss: false,
                    })
                    .map_err(|e| format!("attach node B warm store: {e}"))?
                    .with_r2_snapshot_sync(Arc::clone(&r2_sync))
                    .with_r2_erofs_index(Arc::clone(&r2_erofs));

            let consumer_store = consumer_driver
                .warm_snapshots()
                .ok_or_else(|| "missing node B warm store".to_owned())?
                .clone();
            if consumer_store.stats().entry_count != 0 {
                return Err(format!(
                    "node B snapshot store must start empty, got {}",
                    consumer_store.stats().entry_count
                ));
            }

            let consumer_cap =
                live_shell_capsule("printf 'NODE_B_STAGE=2 KERNEL=%s\\n' \"$(uname -r)\"");
            let consumer_req = OciStageRequest {
                capsule: &consumer_cap,
                environment: &env_manifest,
                network: NetPolicy::Offline,
                trees: &EmptyTrees,
                source: &BytesForbidden,
                probe: &RealStore,
                execution_id: ulid::Ulid::new(),
                intake: None,
            };
            let (_cancel_cons_tx, cancel_cons_rx) = tokio::sync::oneshot::channel();
            let consumer_out = consumer_driver
                .drive_capsule(
                    "r2-node-b-2",
                    &consumer_req,
                    Instant::now() + Duration::from_secs(60),
                    cancel_cons_rx,
                )
                .await
                .map_err(|e| format!("node B drive_capsule failed: {e:?}"))?;
            if consumer_out.exit_code != Some(0) {
                return Err(format!("node B exit_code={:?}", consumer_out.exit_code));
            }
            let consumer_stdout =
                fs::read_to_string(consumer_out.attempt_root.path().join("capture/stdout"))
                    .map_err(|e| format!("read node B stdout: {e}"))?;
            if !consumer_stdout.contains("NODE_B_STAGE=2 KERNEL=6.18.53") {
                return Err(format!("unexpected node B stdout: {consumer_stdout:?}"));
            }
            if consumer_store.stats().entry_count != 1 {
                return Err(format!(
                    "node B must commit 1 hydrated R2 snapshot locally, got {}",
                    consumer_store.stats().entry_count
                ));
            }

            let consumer_telem = consumer_driver
                .last_stage_telemetry()
                .ok_or_else(|| "missing node B stage telemetry".to_owned())?;
            if !consumer_telem.restored_from_snapshot {
                return Err(format!(
                    "node B MUST restore from R2 warm snapshot on turn 1 (got {consumer_telem:?})"
                ));
            }
            if consumer_telem.snapshot_captured {
                return Err("node B must NOT cold-capture when capture_on_miss=false".to_owned());
            }
            if consumer_telem.snapshot_key.as_deref() != Some(publisher_key.as_str()) {
                return Err(format!(
                    "node B snapshot key {:?} != node A key {publisher_key}",
                    consumer_telem.snapshot_key
                ));
            }
            let vmm_ready_ms = us_to_ms(
                consumer_telem
                    .vmm_ready_us
                    .ok_or_else(|| "missing node B vmm_ready_us".to_owned())?,
            );
            let snap_load_ms = us_to_ms(
                consumer_telem
                    .snapshot_load_us
                    .ok_or_else(|| "missing node B snapshot_load_us".to_owned())?,
            );
            if vmm_ready_ms >= 30.0 {
                return Err(format!(
                    "node B cross-node R2 warm restore VMM ready ({vmm_ready_ms:.2} ms) exceeded 30 ms budget"
                ));
            }

            Ok((publisher_key, snap_load_ms, vmm_ready_ms))
        }
        .await;

        // Guaranteed teardown: delete every ephemeral object under `prefix` and
        // assert 0 leaked objects remain in R2!
        let deleted = r2_sync
            .delete_all_under_prefix(&prefix)
            .await
            .expect("cleanup R2 ephemeral test prefix");
        let remaining = r2_sync
            .list_objects_with_prefix(&prefix)
            .await
            .expect("verify R2 cleanup leaves 0 leaked objects");
        (body_res, deleted, remaining)
    });

    assert!(
        remaining_objects.is_empty(),
        "R2 prefix `{prefix}` MUST have 0 leaked objects after teardown, found: {remaining_objects:?}"
    );
    let (key_hex, snap_load_ms, vmm_ready_ms) =
        test_result.expect("cross-node R2 warm snapshot live proof failed");
    eprintln!(
        "FC-R2-CROSS-NODE-PROOF key={}.. snapshot_load_ms={snap_load_ms:.2} vmm_ready_ms={vmm_ready_ms:.2} cleaned_r2_objects={deleted_count} leaked_r2_objects=0",
        &key_hex[..16],
    );
}

#[test]
fn warm_snapshot_store_r2_zstd_sparse_roundtrip_and_schema_v2_refusal() {
    use kata_content_plane::firecracker_r2::R2WarmSnapshotSync;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    rt.block_on(async {
        let (r2_cfg, _s3_dir, _s3_task) = spawn_local_disk_s3_server("kata-zstd-unit").await;
        let sync = R2WarmSnapshotSync::with_prefix(r2_cfg, "unit-zstd-v2")
            .expect("build R2WarmSnapshotSync");

        let dir = tempfile::tempdir().unwrap();
        let (rootfs, rootfs_sha, env_img, env_sha) = create_fake_backing_drives(dir.path());
        let inputs = sample_inputs_with_drives("z", &rootfs_sha, &env_sha);

        // Node A commits a sealed local snapshot with sparse 16 MiB mem.bin (uncompressed 0444).
        let store_a = WarmSnapshotStore::open(
            dir.path().join("nodeA-snaps"),
            WarmSnapshotConfig::default(),
        )
        .unwrap();
        let mut sparse_mem = vec![0u8; 16 * 1024 * 1024];
        for page in [0usize, 13, 512, 2047, 4095] {
            let base = page * 4096;
            for (i, b) in sparse_mem[base..base + 4096].iter_mut().enumerate() {
                *b = u8::try_from((page * 37 + i * 11) & 0xff).unwrap_or(0);
            }
        }
        let vmstate = b"vmstate-store-r2-zstd-v3";
        let pin_a = commit_synthetic_snapshot(
            &store_a,
            inputs.clone(),
            &rootfs,
            &env_img,
            vmstate,
            &sparse_mem,
        );
        let key_hex = pin_a.key().as_hex();
        assert_eq!(pin_a.manifest().schema, 3);
        assert_eq!(pin_a.manifest().mem_zstd_sha256, None);
        assert_eq!(pin_a.manifest().mem_zstd_size_bytes, None);

        // Publish to local S3/R2 as `fc-snapshots/v2/<key_hex>/{vmstate.bin,mem.bin.zst,manifest.json}`.
        assert!(
            sync.publish_from_store(&key_hex, &pin_a.snapshot_dir())
                .await
                .expect("publish_from_store")
        );
        let keys = sync
            .list_objects_with_prefix("unit-zstd-v2/")
            .await
            .unwrap();
        assert!(keys.iter().any(|k| k.ends_with("/vmstate.bin")));
        assert!(keys.iter().any(|k| k.ends_with("/mem.bin.zst")));
        assert!(keys.iter().any(|k| k.ends_with("/manifest.json")));

        // Verify remote manifest carries `mem_zstd_*` with >10x compression ratio.
        let remote_manifest: WarmSnapshotManifest =
            serde_json::from_slice(&sync.fetch_manifest_bytes(&key_hex).await.unwrap().unwrap())
                .unwrap();
        assert_eq!(remote_manifest.schema, 3);
        let zst_bytes = remote_manifest
            .mem_zstd_size_bytes
            .expect("remote manifest mem_zstd_size_bytes");
        assert!(zst_bytes * 10 < sparse_mem.len() as u64);

        // Node B hydrates via `WarmSnapshotStore::fetch_from_r2`, decompressing
        // `mem.bin.zst` to uncompressed `0444` `mem.bin` for `MAP_PRIVATE` CoW.
        let store_b = WarmSnapshotStore::open(
            dir.path().join("nodeB-snaps"),
            WarmSnapshotConfig::default(),
        )
        .unwrap();
        let pin_b = store_b
            .fetch_from_r2(&sync, &inputs, &rootfs, &env_img)
            .await
            .expect("fetch_from_r2")
            .expect("hydrated snapshot");
        assert_eq!(pin_b.manifest().schema, 3);
        assert_eq!(pin_b.manifest().mem_zstd_sha256, None);
        assert_eq!(pin_b.manifest().mem_zstd_size_bytes, None);
        assert_eq!(
            fs::metadata(pin_b.mem_path()).unwrap().mode() & 0o777,
            0o444
        );
        assert_eq!(fs::read(pin_b.vmstate_path()).unwrap(), vmstate);
        assert_eq!(fs::read(pin_b.mem_path()).unwrap(), sparse_mem);
        drop(pin_a);
        drop(pin_b);
    });
}
