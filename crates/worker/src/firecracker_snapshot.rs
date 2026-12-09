//! Digest-pinned Firecracker microVM warm snapshot key & atomic LRU store
//! (ADR 0006 §7).
//!
//! # Security & Isolation Invariants
//! - **Domain-separated BLAKE3 key**: [`WarmSnapshotKey`] commits over EVERY
//!   execution-relevant axis (`ExecutorTerm`, `EnvironmentId`, `env.erofs`
//!   SHA-256, `vmlinux` SHA-256, runtime `rootfs.erofs` SHA-256, `kata-vm-init`
//!   SHA-256, `boot_args` SHA-256, `firecracker` binary SHA-256, `vcpu_count`,
//!   `mem_size_mib`, `host_arch`, `cpu_template`, `kvm_api_version`, and guest
//!   shim paths). Moving ANY axis misses the cache and never aliases an older
//!   snapshot.
//! - **Atomic publish (`manifest.json` written LAST)**: snapshots are captured
//!   into `<root>/.stage-*` (`0700`), `vmstate.bin` and `mem.bin` are sealed
//!   strictly read-only (`0444`, zero write bits so concurrent Firecracker
//!   clones map `mem.bin` `O_RDONLY` + `MAP_PRIVATE` CoW with zero cross-clone
//!   RAM visibility), `manifest.json` (`0600`) is written and fsynced last, and
//!   the directory is atomically renamed to `<root>/<key_hex>/` (`0700`).
//! - **Fail-closed verification**: [`WarmSnapshotStore::acquire_verified`]
//!   refuses symlinks, malformed manifests, key/input mismatches, writable
//!   backing files, size mismatches, and 1-byte SHA-256 tampering on either
//!   `vmstate.bin` or `mem.bin`, quarantining corrupt unpinned entries so the
//!   driver falls back cleanly to a cold boot.
//! - **Pinned bounded LRU eviction**: every live clone holds a
//!   [`PinnedWarmSnapshot`] RAII guard; LRU eviction skips active pinned
//!   snapshots and retries automatically when the last pin drops.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use kata_content_plane::firecracker_r2::{FC_SNAPSHOTS_PREFIX, R2WarmSnapshotSync};
use kata_firecracker_protocol::{
    FirecrackerMeasuredBasis, FirecrackerVmPlan, VmCaptureSpec, VmSnapshotPlan,
    resolve_canonical_guest_shims,
};
use kata_types::error::{KataError, KataResult};
use kata_types::execution_platform::ExecutorTerm;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::firecracker_runtime::{FirecrackerProviderHandle, FirecrackerStageOutcome};

/// Domain separator for [`WarmSnapshotKey`] BLAKE3 derivation.
const WARM_SNAPSHOT_KEY_DOMAIN: &[u8] = b"kata.firecracker.warm-snapshot-key.v2\0";

/// Current on-disk `manifest.json` schema version (v3 adds zstd-compressed
/// `mem.bin.zst` R2 transport fields under `fc-snapshots/v2/` while keeping
/// local sealed `mem.bin` uncompressed for `O_RDONLY` + `MAP_PRIVATE` CoW).
pub const WARM_SNAPSHOT_MANIFEST_SCHEMA: u16 = 3;

/// Default maximum warm snapshot entries retained per worker.
pub const DEFAULT_WARM_SNAPSHOT_MAX_ENTRIES: usize = 8;

/// Default maximum aggregate disk bytes (`vmstate.bin` + `mem.bin`) retained per worker (4 GiB).
pub const DEFAULT_WARM_SNAPSHOT_MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// All execution-relevant inputs folded into [`WarmSnapshotKey`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmSnapshotKeyInputs {
    /// Hex digest of the Firecracker node's [`ExecutorTerm`].
    pub executor_term_digest: String,
    /// Declared environment identity (e.g., `EnvironmentId` hex or label).
    pub environment_id: String,
    /// Exact SHA-256 hex digest of the pinned read-only `/dev/vdb` `env.erofs`.
    pub env_erofs_sha256: String,
    /// Exact SHA-256 hex digest of the pinned `vmlinux` kernel image.
    pub kernel_sha256: String,
    /// Exact SHA-256 hex digest of the pinned `/dev/vda` runtime `rootfs.erofs`.
    pub rootfs_erofs_sha256: String,
    /// Exact SHA-256 hex digest of the static musl `kata-vm-init` guest PID 1.
    pub guest_init_sha256: String,
    /// Exact SHA-256 hex digest of the canonical kernel command line.
    pub boot_args_sha256: String,
    /// Exact SHA-256 hex digest of the pinned `firecracker` VMM binary.
    pub firecracker_sha256: String,
    /// Guest vCPU count.
    pub vcpu_count: u8,
    /// Guest RAM allocation in MiB.
    pub mem_size_mib: u32,
    /// Host CPU architecture (`std::env::consts::ARCH`, e.g. `"x86_64"`).
    pub host_arch: String,
    /// Optional Firecracker CPU template (`"T2"`, `"C3"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_template: Option<String>,
    /// Deterministic host CPU compatibility tag preventing cross-CPU snapshot
    /// corruption (`<vendor>:template:<tmpl>` when a CPU template is pinned, or
    /// `<vendor>:host:<blake3_hex>` over `/proc/cpuinfo` vendor/family/model/
    /// stepping/sorted-flags when untemplated).
    pub host_cpu_compat: String,
    /// Verified KVM API version (`12`).
    pub kvm_api_version: u32,
    /// Optional guest `/bin/sh` symlink target installed before snapshot capture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sh_path: Option<String>,
    /// Optional guest `/bin/busybox` symlink target installed before snapshot capture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busybox_path: Option<String>,
    /// Optional guest `/usr/bin/env` symlink target installed before snapshot capture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_path: Option<String>,
    /// Optional CA bundle path inside `/nix/store`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssl_cert_file: Option<String>,
}

impl WarmSnapshotKeyInputs {
    /// Construct canonical key inputs from a certified [`FirecrackerMeasuredBasis`],
    /// [`ExecutorTerm`], pinned EROFS image digests, VM dimensions, and guest shims.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn from_basis_and_env(
        executor_term: &ExecutorTerm,
        basis: &FirecrackerMeasuredBasis,
        environment_id: impl Into<String>,
        env_erofs_sha256: impl Into<String>,
        rootfs_erofs_sha256: impl Into<String>,
        vcpu_count: u8,
        mem_size_mib: u32,
        sh_path: Option<String>,
        busybox_path: Option<String>,
        env_path: Option<String>,
        ssl_cert_file: Option<String>,
    ) -> Self {
        Self {
            executor_term_digest: executor_term.digest().to_string(),
            environment_id: environment_id.into(),
            env_erofs_sha256: env_erofs_sha256.into(),
            kernel_sha256: basis.kernel.sha256.clone(),
            rootfs_erofs_sha256: rootfs_erofs_sha256.into(),
            guest_init_sha256: basis.guest_init_sha256.clone(),
            boot_args_sha256: basis.boot_args_sha256.clone(),
            firecracker_sha256: basis.firecracker.sha256.clone(),
            vcpu_count,
            mem_size_mib,
            host_arch: std::env::consts::ARCH.to_owned(),
            cpu_template: basis.cpu_template.clone(),
            host_cpu_compat: derive_host_cpu_compat(basis.cpu_template.as_deref()),
            kvm_api_version: basis.kvm_api_version,
            sh_path,
            busybox_path,
            env_path,
            ssl_cert_file,
        }
    }

    /// Derive the deterministic BLAKE3 [`WarmSnapshotKey`] for these inputs.
    #[must_use]
    pub fn derive_key(&self) -> WarmSnapshotKey {
        WarmSnapshotKey::derive(self)
    }

    /// Return the first disagreeing field name and `(expected, actual)` values,
    /// or `None` when both input structs match identically.
    #[must_use]
    pub fn first_mismatch(&self, actual: &Self) -> Option<(&'static str, String, String)> {
        macro_rules! check_field {
            ($name:ident) => {
                if self.$name != actual.$name {
                    return Some((
                        stringify!($name),
                        format!("{:?}", self.$name),
                        format!("{:?}", actual.$name),
                    ));
                }
            };
        }
        check_field!(executor_term_digest);
        check_field!(environment_id);
        check_field!(env_erofs_sha256);
        check_field!(kernel_sha256);
        check_field!(rootfs_erofs_sha256);
        check_field!(guest_init_sha256);
        check_field!(boot_args_sha256);
        check_field!(firecracker_sha256);
        check_field!(vcpu_count);
        check_field!(mem_size_mib);
        check_field!(host_arch);
        check_field!(cpu_template);
        check_field!(host_cpu_compat);
        check_field!(kvm_api_version);
        check_field!(sh_path);
        check_field!(busybox_path);
        check_field!(env_path);
        check_field!(ssl_cert_file);
        None
    }
}

/// Deterministic, domain-separated 32-byte BLAKE3 warm snapshot key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WarmSnapshotKey([u8; 32]);

impl WarmSnapshotKey {
    /// Derive a domain-separated BLAKE3 key with length-prefixed labeled fields
    /// over every field of [`WarmSnapshotKeyInputs`].
    #[must_use]
    pub fn derive(inputs: &WarmSnapshotKeyInputs) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(WARM_SNAPSHOT_KEY_DOMAIN);
        update_field(
            &mut h,
            "executor_term_digest",
            inputs.executor_term_digest.as_bytes(),
        );
        update_field(&mut h, "environment_id", inputs.environment_id.as_bytes());
        update_field(
            &mut h,
            "env_erofs_sha256",
            inputs.env_erofs_sha256.as_bytes(),
        );
        update_field(&mut h, "kernel_sha256", inputs.kernel_sha256.as_bytes());
        update_field(
            &mut h,
            "rootfs_erofs_sha256",
            inputs.rootfs_erofs_sha256.as_bytes(),
        );
        update_field(
            &mut h,
            "guest_init_sha256",
            inputs.guest_init_sha256.as_bytes(),
        );
        update_field(
            &mut h,
            "boot_args_sha256",
            inputs.boot_args_sha256.as_bytes(),
        );
        update_field(
            &mut h,
            "firecracker_sha256",
            inputs.firecracker_sha256.as_bytes(),
        );
        update_field(&mut h, "vcpu_count", &[inputs.vcpu_count]);
        update_field(&mut h, "mem_size_mib", &inputs.mem_size_mib.to_le_bytes());
        update_field(&mut h, "host_arch", inputs.host_arch.as_bytes());
        update_opt_field(&mut h, "cpu_template", inputs.cpu_template.as_deref());
        update_field(&mut h, "host_cpu_compat", inputs.host_cpu_compat.as_bytes());
        update_field(
            &mut h,
            "kvm_api_version",
            &inputs.kvm_api_version.to_le_bytes(),
        );
        update_opt_field(&mut h, "sh_path", inputs.sh_path.as_deref());
        update_opt_field(&mut h, "busybox_path", inputs.busybox_path.as_deref());
        update_opt_field(&mut h, "env_path", inputs.env_path.as_deref());
        update_opt_field(&mut h, "ssl_cert_file", inputs.ssl_cert_file.as_deref());
        Self(*h.finalize().as_bytes())
    }

    /// Lowercase 64-character hex encoding of the 32-byte BLAKE3 key.
    #[must_use]
    pub fn as_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for WarmSnapshotKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WarmSnapshotKey({})", self.as_hex())
    }
}

impl fmt::Display for WarmSnapshotKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_hex())
    }
}

fn update_field(hasher: &mut blake3::Hasher, label: &str, bytes: &[u8]) {
    let label_len = u32::try_from(label.len()).unwrap_or(u32::MAX);
    let val_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&label_len.to_le_bytes());
    hasher.update(label.as_bytes());
    hasher.update(&val_len.to_le_bytes());
    hasher.update(bytes);
}

fn update_opt_field(hasher: &mut blake3::Hasher, label: &str, value: Option<&str>) {
    match value {
        Some(s) => {
            update_field(hasher, label, &[1u8]);
            update_field(hasher, label, s.as_bytes());
        }
        None => {
            update_field(hasher, label, &[0u8]);
        }
    }
}

/// Derive a deterministic host CPU compatibility tag for Firecracker warm
/// snapshots (ADR 0006 §7).
///
/// - When `cpu_template` is `Some(tmpl)` (e.g. `"T2"`, `"C3"`): returns
///   `"<vendor>:template:<tmpl>"`, portable across KVM hosts sharing the same
///   CPU vendor and Firecracker CPU template.
/// - When `cpu_template` is `None`: returns `"<vendor>:host:<blake3_hex>"`
///   over `(vendor_id, cpu family, model, stepping, sorted deduplicated flags)`
///   from `/proc/cpuinfo`, failing closed across incompatible bare-metal CPUs
///   so Firecracker never loads an incompatible `vmstate.bin`.
#[must_use]
pub fn derive_host_cpu_compat(cpu_template: Option<&str>) -> String {
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    derive_host_cpu_compat_from_cpuinfo(&cpuinfo, cpu_template)
}

/// Pure parser helper for [`derive_host_cpu_compat`], testable host-free with
/// synthetic `/proc/cpuinfo` fixtures.
#[must_use]
pub fn derive_host_cpu_compat_from_cpuinfo(cpuinfo: &str, cpu_template: Option<&str>) -> String {
    let mut vendor = String::new();
    let mut family = String::new();
    let mut model = String::new();
    let mut stepping = String::new();
    let mut flags: BTreeSet<String> = BTreeSet::new();
    let mut seen_any = false;

    for line in cpuinfo.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if seen_any {
                break;
            }
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        seen_any = true;
        let key = k.trim();
        let val = v.trim();
        match key {
            "vendor_id" | "CPU implementer" => val.clone_into(&mut vendor),
            "cpu family" | "CPU architecture" => val.clone_into(&mut family),
            "model" | "CPU part" => val.clone_into(&mut model),
            "stepping" | "CPU revision" => val.clone_into(&mut stepping),
            "flags" | "Features" => {
                for flag in val.split_whitespace() {
                    flags.insert(flag.to_owned());
                }
            }
            _ => {}
        }
    }
    if vendor.is_empty() {
        std::env::consts::ARCH.clone_into(&mut vendor);
    }
    if let Some(tmpl) = cpu_template.map(str::trim).filter(|s| !s.is_empty()) {
        return format!("{vendor}:template:{tmpl}");
    }
    let mut h = blake3::Hasher::new();
    h.update(b"kata.firecracker.host-cpu-compat.v1\0");
    update_field(&mut h, "vendor", vendor.as_bytes());
    update_field(&mut h, "family", family.as_bytes());
    update_field(&mut h, "model", model.as_bytes());
    update_field(&mut h, "stepping", stepping.as_bytes());
    for flag in &flags {
        update_field(&mut h, "flag", flag.as_bytes());
    }
    format!("{vendor}:host:{}", hex::encode(h.finalize().as_bytes()))
}

/// On-disk `manifest.json` written LAST in `<worker_state>/fc-snapshots/<key_hex>/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmSnapshotManifest {
    pub schema: u16,
    pub key_hex: String,
    pub inputs: WarmSnapshotKeyInputs,
    pub vmstate_sha256: String,
    pub vmstate_size_bytes: u64,
    pub mem_sha256: String,
    pub mem_size_bytes: u64,
    /// SHA-256 hex digest of zstd-compressed `mem.bin.zst` stored in R2.
    /// `None` in the local sealed store (where `mem.bin` remains uncompressed
    /// for `O_RDONLY` + `MAP_PRIVATE` CoW); REQUIRED `Some(...)` in remote R2
    /// manifest verification ([`verify_remote_manifest_for_inputs`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_zstd_sha256: Option<String>,
    /// Exact compressed byte length of `mem.bin.zst` stored in R2.
    /// `None` in the local sealed store; REQUIRED `Some(...)` in remote R2
    /// manifest verification ([`verify_remote_manifest_for_inputs`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_zstd_size_bytes: Option<u64>,
    /// Node-local path recorded at capture/hydration time; advisory only
    /// because portable snapshots resolve drives via CWD-relative names and
    /// verify both EROFS images strictly by SHA-256 against `inputs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_erofs_path: Option<String>,
    /// Node-local path recorded at capture/hydration time (advisory only;
    /// verified strictly by SHA-256 against `inputs.env_erofs_sha256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_erofs_path: Option<String>,
    pub created_at_unix_ms: u64,
}

/// Configuration for [`WarmSnapshotStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarmSnapshotConfig {
    /// Maximum snapshot entries kept before LRU eviction (unpinned entries only).
    pub max_entries: usize,
    /// Maximum total bytes (`vmstate.bin` + `mem.bin`) kept before LRU eviction.
    pub max_total_bytes: u64,
    /// When `true`, `FirecrackerStageDriver` automatically captures a warm
    /// snapshot on a verified miss before restoring.
    pub capture_on_miss: bool,
}

impl Default for WarmSnapshotConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_WARM_SNAPSHOT_MAX_ENTRIES,
            max_total_bytes: DEFAULT_WARM_SNAPSHOT_MAX_TOTAL_BYTES,
            capture_on_miss: false,
        }
    }
}

/// Typed fail-closed refusal returned when an on-disk warm snapshot fails
/// integrity, permissions, or key verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WarmSnapshotRefusal {
    SymlinkRefused {
        path: PathBuf,
    },
    ManifestInvalid {
        path: PathBuf,
        reason: String,
    },
    KeyHashMismatch {
        expected: String,
        actual: String,
    },
    KeyInputsMismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },
    BackingPermissionsWritable {
        path: PathBuf,
        mode: u32,
    },
    SizeMismatch {
        artifact: &'static str,
        expected: u64,
        actual: u64,
    },
    DigestMismatch {
        artifact: &'static str,
        expected: String,
        actual: String,
    },
    MissingArtifact {
        artifact: &'static str,
        path: PathBuf,
    },
    Io(String),
}

impl fmt::Display for WarmSnapshotRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SymlinkRefused { path } => {
                write!(f, "warm snapshot symlink refused at `{}`", path.display())
            }
            Self::ManifestInvalid { path, reason } => {
                write!(
                    f,
                    "warm snapshot manifest `{}` invalid: {reason}",
                    path.display()
                )
            }
            Self::KeyHashMismatch { expected, actual } => {
                write!(
                    f,
                    "warm snapshot key hash mismatch: expected `{expected}`, manifest had `{actual}`"
                )
            }
            Self::KeyInputsMismatch {
                field,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "warm snapshot input `{field}` mismatch: expected {expected}, manifest had {actual}"
                )
            }
            Self::BackingPermissionsWritable { path, mode } => {
                write!(
                    f,
                    "warm snapshot backing file `{}` has writable mode {mode:#05o}; must be strictly read-only",
                    path.display()
                )
            }
            Self::SizeMismatch {
                artifact,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "warm snapshot `{artifact}` size mismatch: expected {expected} B, got {actual} B"
                )
            }
            Self::DigestMismatch {
                artifact,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "warm snapshot `{artifact}` SHA-256 mismatch: expected `{expected}`, got `{actual}`"
                )
            }
            Self::MissingArtifact { artifact, path } => {
                write!(
                    f,
                    "warm snapshot missing `{artifact}` at `{}`",
                    path.display()
                )
            }
            Self::Io(msg) => write!(f, "warm snapshot I/O error: {msg}"),
        }
    }
}

impl std::error::Error for WarmSnapshotRefusal {}

/// Snapshot of [`WarmSnapshotStore`] occupancy and eviction counters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarmSnapshotStoreStats {
    pub entry_count: usize,
    pub total_bytes: u64,
    pub pinned_count: usize,
    pub eviction_count: u64,
}

#[derive(Clone, Debug)]
struct StoreEntry {
    key_hex: String,
    total_bytes: u64,
    last_used_seq: u64,
    active_pins: usize,
    pending_delete: bool,
}

#[derive(Debug)]
struct StoreInner {
    root_dir: PathBuf,
    config: WarmSnapshotConfig,
    next_lru_seq: u64,
    eviction_count: u64,
    entries: BTreeMap<String, StoreEntry>,
}

impl StoreInner {
    fn entry_dir(&self, key_hex: &str) -> PathBuf {
        self.root_dir.join(key_hex)
    }

    fn total_bytes(&self) -> u64 {
        self.entries
            .values()
            .filter(|e| !e.pending_delete)
            .map(|e| e.total_bytes)
            .sum()
    }

    fn live_entry_count(&self) -> usize {
        self.entries.values().filter(|e| !e.pending_delete).count()
    }

    fn bump_lru(&mut self) -> u64 {
        self.next_lru_seq = self.next_lru_seq.saturating_add(1);
        self.next_lru_seq
    }

    /// Evict oldest unpinned entries until both `max_entries` and
    /// `max_total_bytes` hold, PLUS delete any `pending_delete` entries whose
    /// pin count reached zero. NEVER touches any entry with `active_pins > 0`.
    fn evict_lru_locked(&mut self) {
        let ready_deleted: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| e.pending_delete && e.active_pins == 0)
            .map(|(k, _)| k.clone())
            .collect();
        for key in ready_deleted {
            let dir = self.entry_dir(&key);
            let _ = fs::remove_dir_all(&dir);
            self.entries.remove(&key);
        }

        loop {
            let over_entries =
                self.config.max_entries > 0 && self.live_entry_count() > self.config.max_entries;
            let over_bytes =
                self.config.max_total_bytes > 0 && self.total_bytes() > self.config.max_total_bytes;
            if !over_entries && !over_bytes {
                break;
            }
            let victim = self
                .entries
                .values()
                .filter(|e| !e.pending_delete && e.active_pins == 0)
                .min_by_key(|e| (e.last_used_seq, e.key_hex.clone()))
                .map(|e| e.key_hex.clone());
            let Some(victim_key) = victim else {
                // Every remaining entry is actively pinned; eviction will retry on pin Drop.
                break;
            };
            let dir = self.entry_dir(&victim_key);
            let _ = fs::remove_dir_all(&dir);
            self.entries.remove(&victim_key);
            self.eviction_count = self.eviction_count.saturating_add(1);
        }
    }
}

/// RAII pin holding a verified warm snapshot immune from LRU eviction while a
/// Firecracker clone is restoring or running against its `MAP_PRIVATE` `mem.bin`.
#[derive(Debug)]
pub struct PinnedWarmSnapshot {
    key: WarmSnapshotKey,
    manifest: WarmSnapshotManifest,
    vmstate_path: PathBuf,
    mem_path: PathBuf,
    manifest_path: PathBuf,
    rootfs_erofs_path: PathBuf,
    env_erofs_path: PathBuf,
    store: Arc<Mutex<StoreInner>>,
}

impl PinnedWarmSnapshot {
    #[must_use]
    pub const fn key(&self) -> WarmSnapshotKey {
        self.key
    }

    #[must_use]
    pub const fn manifest(&self) -> &WarmSnapshotManifest {
        &self.manifest
    }

    #[must_use]
    pub fn vmstate_path(&self) -> &Path {
        &self.vmstate_path
    }

    #[must_use]
    pub fn mem_path(&self) -> &Path {
        &self.mem_path
    }

    #[must_use]
    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    /// Directory containing this pinned snapshot's `vmstate.bin`, `mem.bin`,
    /// and `manifest.json`.
    #[must_use]
    pub fn snapshot_dir(&self) -> PathBuf {
        self.manifest_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    }

    /// Verified node-local path to `/dev/vda` runtime `rootfs.erofs`.
    #[must_use]
    pub fn rootfs_erofs_path(&self) -> &Path {
        &self.rootfs_erofs_path
    }

    /// Verified node-local path to `/dev/vdb` `/nix/store` `env.erofs`.
    #[must_use]
    pub fn env_erofs_path(&self) -> &Path {
        &self.env_erofs_path
    }

    /// Acquire a second independent RAII pin for the same warm snapshot (e.g.,
    /// to keep its directory immune from LRU eviction across an async R2 upload).
    #[must_use]
    pub fn re_pin(&self) -> Self {
        if let Ok(mut inner) = self.store.lock() {
            let key_hex = self.key.as_hex();
            if let Some(entry) = inner.entries.get_mut(&key_hex) {
                entry.active_pins = entry.active_pins.saturating_add(1);
            }
        }
        Self {
            key: self.key,
            manifest: self.manifest.clone(),
            vmstate_path: self.vmstate_path.clone(),
            mem_path: self.mem_path.clone(),
            manifest_path: self.manifest_path.clone(),
            rootfs_erofs_path: self.rootfs_erofs_path.clone(),
            env_erofs_path: self.env_erofs_path.clone(),
            store: Arc::clone(&self.store),
        }
    }

    /// Build the [`VmSnapshotPlan::Restore`] payload for `kata-provider-firecracker`,
    /// pointing at this node's verified local EROFS drive paths.
    #[must_use]
    pub fn to_restore_plan(&self) -> VmSnapshotPlan {
        VmSnapshotPlan::Restore {
            vmstate_path: self.vmstate_path.to_string_lossy().into_owned(),
            vmstate_sha256: self.manifest.vmstate_sha256.clone(),
            mem_path: self.mem_path.to_string_lossy().into_owned(),
            mem_sha256: self.manifest.mem_sha256.clone(),
            rootfs_erofs_path: self.rootfs_erofs_path.to_string_lossy().into_owned(),
            rootfs_erofs_sha256: self.manifest.inputs.rootfs_erofs_sha256.clone(),
            env_erofs_path: self.env_erofs_path.to_string_lossy().into_owned(),
            env_erofs_sha256: self.manifest.inputs.env_erofs_sha256.clone(),
            snapshot_key: self.key.as_hex(),
        }
    }
}

impl Drop for PinnedWarmSnapshot {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.store.lock() {
            let key_hex = self.key.as_hex();
            if let Some(entry) = inner.entries.get_mut(&key_hex) {
                entry.active_pins = entry.active_pins.saturating_sub(1);
            }
            inner.evict_lru_locked();
        }
    }
}

/// Private staging directory for an in-flight warm snapshot capture.
/// Automatically deleted on `Drop` unless committed via [`WarmSnapshotStore::commit_staged`].
#[derive(Debug)]
pub struct StagedSnapshotDir {
    path: PathBuf,
    committed: bool,
}

impl StagedSnapshotDir {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagedSnapshotDir {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;

    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                None | Some(Component::ParentDir | Component::CurDir) => {
                    out.push(comp.as_os_str());
                }
            },
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() && !path.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Walk every existing component prefix of `path` and refuse any symlink or
/// non-directory component (including leaf symlinks, trailing slashes, and
/// symlinked ancestors beneath non-existent leaves).
fn verify_no_symlink_or_nondir_components(label: &str, path: &Path) -> KataResult<()> {
    let check_walk = |walk_path: &Path| -> KataResult<()> {
        let mut cur = PathBuf::new();
        for comp in walk_path.components() {
            cur.push(comp.as_os_str());
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if !meta.file_type().is_dir() {
                        return Err(KataError::Validation(format!(
                            "{label} `{}` has symlink or non-directory component `{}` \
                             (not a real directory)",
                            path.display(),
                            cur.display()
                        )));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(KataError::Internal(format!(
                        "stat {label} component `{}`: {err}",
                        cur.display()
                    )));
                }
            }
        }
        Ok(())
    };

    check_walk(path)?;
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        check_walk(&lexical_normalize_path(path))?;
    }
    Ok(())
}

/// Verify that an existing directory is a real, non-symlink directory owned by
/// the current effective UID with no group or world permissions (`mode & 0o077
/// == 0`). Never follows symlinks and never silently `chmod`s a loose directory.
fn verify_owner_only_dir_meta(label: &str, dir: &Path, meta: &fs::Metadata) -> KataResult<()> {
    if !meta.file_type().is_dir() {
        return Err(KataError::Validation(format!(
            "{label} `{}` is not a real directory (symlink or non-directory refused)",
            dir.display()
        )));
    }
    let euid = rustix::process::geteuid().as_raw();
    let mode = meta.mode() & 0o7777;
    if meta.uid() != euid || (mode & 0o077) != 0 {
        return Err(KataError::Validation(format!(
            "{label} `{}` must be an owner-only (0700) directory owned by uid {euid}; \
             got uid {} mode {mode:04o} (refusing to silently chmod)",
            dir.display(),
            meta.uid()
        )));
    }
    Ok(())
}

/// Fail-closed pre-flight check for a dedicated owner-only directory: refuses
/// empty paths, symlinks (leaf or existing ancestor), non-directories, wrong
/// owner UID, or group/world permissions (`mode & 0o077 != 0`), never following
/// symlinks or modifying permissions. Absent paths with clean existing
/// ancestors return `Ok(())`.
pub fn verify_owner_only_dir_if_exists(label: &str, dir: &Path) -> KataResult<()> {
    if dir.as_os_str().is_empty() {
        return Err(KataError::Validation(format!(
            "{label} path must not be empty"
        )));
    }
    verify_no_symlink_or_nondir_components(label, dir)?;
    let target = lexical_normalize_path(dir);
    match fs::symlink_metadata(&target) {
        Ok(meta) => verify_owner_only_dir_meta(label, dir, &meta),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(KataError::Internal(format!(
            "stat {label} `{}`: {err}",
            dir.display()
        ))),
    }
}

/// Fail-closed check + `0700` creation for a dedicated owner-only directory:
/// refuses empty paths, symlinks (leaf or existing ancestor), non-directories,
/// wrong owner UID, or group/world permissions (`mode & 0o077 != 0`), never
/// following symlinks or silently `chmod`ing an existing directory.
pub fn ensure_owner_only_dir(label: &str, dir: &Path) -> KataResult<()> {
    use std::os::unix::fs::DirBuilderExt as _;

    if dir.as_os_str().is_empty() {
        return Err(KataError::Validation(format!(
            "{label} path must not be empty"
        )));
    }
    verify_no_symlink_or_nondir_components(label, dir)?;
    let target = lexical_normalize_path(dir);
    let meta = match fs::symlink_metadata(&target) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Err(create_err) = fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&target)
                && create_err.kind() != io::ErrorKind::AlreadyExists
            {
                return Err(KataError::Internal(format!(
                    "create {label} `{}`: {create_err}",
                    dir.display()
                )));
            }
            fs::symlink_metadata(&target).map_err(|e| {
                KataError::Internal(format!(
                    "stat {label} `{}` after create: {e}",
                    dir.display()
                ))
            })?
        }
        Err(e) => {
            return Err(KataError::Internal(format!(
                "stat {label} `{}`: {e}",
                dir.display()
            )));
        }
    };
    verify_owner_only_dir_meta(label, dir, &meta)
}

/// Fail-closed pre-flight check for a warm snapshot root path: refuses symlinks
/// (leaf or existing ancestor), non-directories, wrong owner UID, or loose
/// permissions (`mode & 0o077 != 0`), never following symlinks or modifying
/// permissions. Absent paths with clean ancestors return `Ok(())` and will be
/// created `0700` by [`WarmSnapshotStore::open`].
pub fn verify_warm_snapshot_root_if_exists(root_dir: &Path) -> KataResult<()> {
    verify_owner_only_dir_if_exists("warm snapshot root", root_dir)
}

/// Atomic, fail-closed, bounded-LRU Firecracker warm snapshot store rooted at
/// `<state_dir>/fc-snapshots/` (or `<worker_state>/fc-snapshots/`).
#[derive(Clone, Debug)]
pub struct WarmSnapshotStore {
    inner: Arc<Mutex<StoreInner>>,
}

impl WarmSnapshotStore {
    /// Open (or create with `0700` permissions) a warm snapshot store at `root_dir`,
    /// sweeping abandoned `.stage-*` directories and indexing any valid committed
    /// snapshots already on disk.
    ///
    /// Fails closed if `root_dir` (or any existing ancestor) is a symlink,
    /// non-directory, wrong owner, or group/world-accessible directory
    /// (`mode & 0o077 != 0`), without following symlinks, mutating permissions,
    /// or sweeping entries.
    pub fn open(root_dir: PathBuf, config: WarmSnapshotConfig) -> KataResult<Self> {
        ensure_owner_only_dir("warm snapshot root", &root_dir)?;
        let root_dir = lexical_normalize_path(&root_dir);

        let mut inner = StoreInner {
            root_dir: root_dir.clone(),
            config,
            next_lru_seq: 0,
            eviction_count: 0,
            entries: BTreeMap::new(),
        };

        // Sweep abandoned staging directories and index committed entries.
        let mut discovered: Vec<(u64, String, u64)> = Vec::new();
        for dir_entry in fs::read_dir(&root_dir).map_err(|e| {
            KataError::Internal(format!(
                "read warm snapshot root `{}`: {e}",
                root_dir.display()
            ))
        })? {
            let Ok(dir_entry) = dir_entry else { continue };
            let name = dir_entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let path = dir_entry.path();
            if name_str.starts_with(".stage-") {
                let _ = fs::remove_dir_all(&path);
                continue;
            }
            if name_str.len() != 64 || !name_str.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let manifest_path = path.join("manifest.json");
            let Ok(bytes) = fs::read(&manifest_path) else {
                let _ = fs::remove_dir_all(&path);
                continue;
            };
            let Ok(manifest) = serde_json::from_slice::<WarmSnapshotManifest>(&bytes) else {
                let _ = fs::remove_dir_all(&path);
                continue;
            };
            if manifest.schema != WARM_SNAPSHOT_MANIFEST_SCHEMA || manifest.key_hex != name_str {
                let _ = fs::remove_dir_all(&path);
                continue;
            }
            let total_bytes = manifest
                .vmstate_size_bytes
                .saturating_add(manifest.mem_size_bytes);
            discovered.push((
                manifest.created_at_unix_ms,
                name_str.to_owned(),
                total_bytes,
            ));
        }

        discovered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, key_hex, total_bytes) in discovered {
            let seq = inner.bump_lru();
            inner.entries.insert(
                key_hex.clone(),
                StoreEntry {
                    key_hex,
                    total_bytes,
                    last_used_seq: seq,
                    active_pins: 0,
                    pending_delete: false,
                },
            );
        }
        inner.evict_lru_locked();

        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
        })
    }

    /// Root directory hosting `<key_hex>/` warm snapshot entries.
    #[must_use]
    pub fn root_dir(&self) -> PathBuf {
        self.inner
            .lock()
            .map(|g| g.root_dir.clone())
            .unwrap_or_default()
    }

    /// Active store configuration.
    #[must_use]
    pub fn config(&self) -> WarmSnapshotConfig {
        self.inner
            .lock()
            .map(|g| g.config.clone())
            .unwrap_or_default()
    }

    /// Allocate a private `0700` staging directory under `<root>/.stage-*` for
    /// an in-flight snapshot capture.
    pub fn prepare_staging_dir(&self, key: &WarmSnapshotKey) -> KataResult<StagedSnapshotDir> {
        let root_dir = self.root_dir();
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let key_hex = key.as_hex();
        let stage_path = root_dir.join(format!(
            ".stage-{}-{}-{}",
            &key_hex[..16],
            std::process::id(),
            seq
        ));
        fs::create_dir(&stage_path).map_err(|e| {
            KataError::Internal(format!(
                "create warm snapshot staging dir `{}`: {e}",
                stage_path.display()
            ))
        })?;
        fs::set_permissions(&stage_path, fs::Permissions::from_mode(0o700)).map_err(|e| {
            let _ = fs::remove_dir_all(&stage_path);
            KataError::Internal(format!(
                "chmod 0700 staging dir `{}`: {e}",
                stage_path.display()
            ))
        })?;
        Ok(StagedSnapshotDir {
            path: stage_path,
            committed: false,
        })
    }

    /// Seal `vmstate.bin` and `mem.bin` read-only (`0444`), write and fsync
    /// `manifest.json` (`0600`) LAST, atomically publish into `<root>/<key_hex>/`
    /// (`0700`), pin the entry, enforce bounded LRU eviction over unpinned
    /// entries, and return a [`PinnedWarmSnapshot`].
    pub fn commit_staged(
        &self,
        mut staged: StagedSnapshotDir,
        inputs: WarmSnapshotKeyInputs,
        rootfs_erofs_path: &Path,
        env_erofs_path: &Path,
    ) -> KataResult<PinnedWarmSnapshot> {
        let key = WarmSnapshotKey::derive(&inputs);
        let key_hex = key.as_hex();
        let stage_dir = staged.path.clone();

        let staged_vmstate = stage_dir.join("vmstate.bin");
        let staged_mem = stage_dir.join("mem.bin");
        let (vmstate_sha256, vmstate_size_bytes) =
            seal_staged_artifact("vmstate.bin", &staged_vmstate)?;
        let (mem_sha256, mem_size_bytes) = seal_staged_artifact("mem.bin", &staged_mem)?;

        // Remove optional provider sidecar metadata so committed dirs hold only
        // vmstate.bin, mem.bin, and manifest.json.
        let _ = fs::remove_file(stage_dir.join("capture-meta.json"));

        let created_at_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0);

        let manifest = WarmSnapshotManifest {
            schema: WARM_SNAPSHOT_MANIFEST_SCHEMA,
            key_hex: key_hex.clone(),
            inputs,
            vmstate_sha256,
            vmstate_size_bytes,
            mem_sha256,
            mem_size_bytes,
            mem_zstd_sha256: None,
            mem_zstd_size_bytes: None,
            rootfs_erofs_path: Some(rootfs_erofs_path.to_string_lossy().into_owned()),
            env_erofs_path: Some(env_erofs_path.to_string_lossy().into_owned()),
            created_at_unix_ms,
        };

        // Write `manifest.json` LAST with `0600` permissions and fsync before atomic publish.
        write_manifest_atomic(&stage_dir, &manifest)?;
        fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            KataError::Internal(format!(
                "chmod 0700 staged snapshot dir `{}`: {e}",
                stage_dir.display()
            ))
        })?;

        let mut inner = self
            .inner
            .lock()
            .map_err(|_| KataError::Internal("warm snapshot store lock poisoned".to_owned()))?;
        let final_dir = inner.entry_dir(&key_hex);
        let total_bytes = vmstate_size_bytes.saturating_add(mem_size_bytes);

        if final_dir.exists() {
            // If an existing entry sits at `final_dir` (e.g. a concurrent
            // capture for the exact same key), replace cleanly only when
            // unpinned. Never delete an actively pinned directory, never return
            // a `pending_delete` entry, and never bump `active_pins` until full
            // on-disk verification succeeds (zero pin leak on error).
            let existing_state = inner
                .entries
                .get(&key_hex)
                .map(|e| (e.active_pins > 0, e.pending_delete));
            match existing_state {
                Some((true, true)) => {
                    return Err(KataError::Internal(format!(
                        "warm snapshot `{key_hex}` is pending deletion while previous clones hold \
                         active pins; deferring replacement"
                    )));
                }
                Some((true, false)) => {
                    match verify_entry_on_disk(
                        &final_dir,
                        key,
                        &manifest.inputs,
                        Some((rootfs_erofs_path, env_erofs_path)),
                    ) {
                        Ok((
                            live_manifest,
                            vmstate_path,
                            mem_path,
                            manifest_path,
                            resolved_rootfs,
                            resolved_env,
                        )) => {
                            drop(staged);
                            let seq = inner.bump_lru();
                            if let Some(entry) = inner.entries.get_mut(&key_hex) {
                                entry.last_used_seq = seq;
                                entry.active_pins = entry.active_pins.saturating_add(1);
                                entry.total_bytes = live_manifest
                                    .vmstate_size_bytes
                                    .saturating_add(live_manifest.mem_size_bytes);
                            }
                            return Ok(PinnedWarmSnapshot {
                                key,
                                manifest: live_manifest,
                                vmstate_path,
                                mem_path,
                                manifest_path,
                                rootfs_erofs_path: resolved_rootfs,
                                env_erofs_path: resolved_env,
                                store: Arc::clone(&self.inner),
                            });
                        }
                        Err(refusal) => {
                            if let Some(entry) = inner.entries.get_mut(&key_hex) {
                                entry.pending_delete = true;
                            }
                            return Err(KataError::Validation(format!(
                                "existing pinned warm snapshot `{key_hex}` failed verification: {refusal}"
                            )));
                        }
                    }
                }
                Some((false, _)) | None => {
                    let _ = fs::remove_dir_all(&final_dir);
                }
            }
        }

        fs::rename(&stage_dir, &final_dir).map_err(|e| {
            KataError::Internal(format!(
                "atomic publish warm snapshot `{}` -> `{}`: {e}",
                stage_dir.display(),
                final_dir.display()
            ))
        })?;
        staged.committed = true;

        let seq = inner.bump_lru();
        inner.entries.insert(
            key_hex.clone(),
            StoreEntry {
                key_hex,
                total_bytes,
                last_used_seq: seq,
                active_pins: 1,
                pending_delete: false,
            },
        );
        inner.evict_lru_locked();

        Ok(PinnedWarmSnapshot {
            key,
            manifest,
            vmstate_path: final_dir.join("vmstate.bin"),
            mem_path: final_dir.join("mem.bin"),
            manifest_path: final_dir.join("manifest.json"),
            rootfs_erofs_path: rootfs_erofs_path.to_path_buf(),
            env_erofs_path: env_erofs_path.to_path_buf(),
            store: Arc::clone(&self.inner),
        })
    }

    /// Fetch a portable warm snapshot from Cloudflare R2 (`fc-snapshots/v2/<key_hex>/`),
    /// fail-closed verifying `schema == 3`, `key_hex`, `inputs` (including
    /// `host_cpu_compat` and drive digests), and required `mem_zstd_*` fields
    /// BEFORE streaming `vmstate.bin` and zstd-compressed `mem.bin.zst` (decompressed
    /// on the fly to uncompressed `mem.bin`) into a private [`StagedSnapshotDir`],
    /// sealing `0444`/`0600`, and committing atomically into this local store.
    ///
    /// Returns `Ok(None)` when the snapshot does not exist in R2.
    pub async fn fetch_from_r2(
        &self,
        r2: &R2WarmSnapshotSync,
        expected_inputs: &WarmSnapshotKeyInputs,
        local_rootfs_path: &Path,
        local_env_path: &Path,
    ) -> Result<Option<PinnedWarmSnapshot>, WarmSnapshotRefusal> {
        let expected_key = WarmSnapshotKey::derive(expected_inputs);
        let key_hex = expected_key.as_hex();

        let Some(manifest_bytes) = r2
            .fetch_manifest_bytes(&key_hex)
            .await
            .map_err(|e| WarmSnapshotRefusal::Io(format!("R2 fetch manifest `{key_hex}`: {e}")))?
        else {
            return Ok(None);
        };

        // Fail-closed BEFORE streaming compressed `mem.bin.zst`: verify
        // schema == 3, exact key_hex, required mem_zstd_* fields, and every
        // field in `inputs` (including `host_cpu_compat` and both EROFS digests).
        let remote_manifest = verify_remote_manifest_for_inputs(&manifest_bytes, expected_inputs)?;
        let (Some(mem_zstd_sha256), Some(mem_zstd_size_bytes)) = (
            remote_manifest.mem_zstd_sha256.as_deref(),
            remote_manifest.mem_zstd_size_bytes,
        ) else {
            return Err(WarmSnapshotRefusal::ManifestInvalid {
                path: PathBuf::from(format!(
                    "r2://{FC_SNAPSHOTS_PREFIX}/{key_hex}/manifest.json"
                )),
                reason: "remote manifest missing required mem_zstd_sha256 / mem_zstd_size_bytes"
                    .to_owned(),
            });
        };

        // Verify local node's EROFS drives match the expected SHA-256 digests.
        verify_drive_digest(
            "rootfs.erofs",
            local_rootfs_path,
            &expected_inputs.rootfs_erofs_sha256,
        )?;
        verify_drive_digest(
            "env.erofs",
            local_env_path,
            &expected_inputs.env_erofs_sha256,
        )?;

        let staged = self
            .prepare_staging_dir(&expected_key)
            .map_err(|e| WarmSnapshotRefusal::Io(e.to_string()))?;
        let blobs_present = r2
            .fetch_snapshot_blobs_to_dir(
                &key_hex,
                staged.path(),
                &remote_manifest.vmstate_sha256,
                remote_manifest.vmstate_size_bytes,
                mem_zstd_sha256,
                mem_zstd_size_bytes,
                &remote_manifest.mem_sha256,
                remote_manifest.mem_size_bytes,
            )
            .await
            .map_err(|e| {
                WarmSnapshotRefusal::Io(format!("R2 fetch snapshot blobs `{key_hex}`: {e}"))
            })?;
        if !blobs_present {
            return Ok(None);
        }

        let pinned = self
            .commit_staged(
                staged,
                expected_inputs.clone(),
                local_rootfs_path,
                local_env_path,
            )
            .map_err(|e| WarmSnapshotRefusal::Io(e.to_string()))?;
        if pinned.manifest().vmstate_sha256 != remote_manifest.vmstate_sha256 {
            return Err(WarmSnapshotRefusal::DigestMismatch {
                artifact: "vmstate.bin",
                expected: remote_manifest.vmstate_sha256,
                actual: pinned.manifest().vmstate_sha256.clone(),
            });
        }
        if pinned.manifest().mem_sha256 != remote_manifest.mem_sha256 {
            return Err(WarmSnapshotRefusal::DigestMismatch {
                artifact: "mem.bin",
                expected: remote_manifest.mem_sha256,
                actual: pinned.manifest().mem_sha256.clone(),
            });
        }
        Ok(Some(pinned))
    }

    /// Look up and fail-closed verify the warm snapshot for `inputs`, including
    /// re-hashing the recorded `rootfs.erofs` and `env.erofs` backing drives on disk.
    ///
    /// Returns:
    /// - `Ok(Some(pinned))`: verified intact, pinned against LRU eviction.
    /// - `Ok(None)`: no snapshot stored for this [`WarmSnapshotKey`].
    /// - `Err(refusal)`: snapshot failed digest, permission, symlink, drive, or
    ///   input verification (quarantined if unpinned so caller falls back to cold boot).
    pub fn acquire_verified(
        &self,
        inputs: &WarmSnapshotKeyInputs,
    ) -> Result<Option<PinnedWarmSnapshot>, WarmSnapshotRefusal> {
        self.acquire_verified_inner(inputs, None)
    }

    /// Look up and fail-closed verify the warm snapshot for `inputs`, verifying
    /// the current node's `expected_rootfs_erofs_path` and `expected_env_erofs_path`
    /// strictly by SHA-256 (host-path-independent across `--state-dir`s).
    pub fn acquire_verified_for_drives(
        &self,
        inputs: &WarmSnapshotKeyInputs,
        expected_rootfs_erofs_path: &Path,
        expected_env_erofs_path: &Path,
    ) -> Result<Option<PinnedWarmSnapshot>, WarmSnapshotRefusal> {
        self.acquire_verified_inner(
            inputs,
            Some((expected_rootfs_erofs_path, expected_env_erofs_path)),
        )
    }

    fn acquire_verified_inner(
        &self,
        inputs: &WarmSnapshotKeyInputs,
        expected_drives: Option<(&Path, &Path)>,
    ) -> Result<Option<PinnedWarmSnapshot>, WarmSnapshotRefusal> {
        let expected_key = WarmSnapshotKey::derive(inputs);
        let key_hex = expected_key.as_hex();

        let entry_dir = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| WarmSnapshotRefusal::Io("warm snapshot store lock poisoned".into()))?;
            let dir = inner.entry_dir(&key_hex);
            if fs::symlink_metadata(&dir).is_err() {
                inner.entries.remove(&key_hex);
                return Ok(None);
            }
            let seq = inner.bump_lru();
            let entry = inner.entries.entry(key_hex.clone()).or_insert(StoreEntry {
                key_hex: key_hex.clone(),
                total_bytes: 0,
                last_used_seq: seq,
                active_pins: 0,
                pending_delete: false,
            });
            if entry.pending_delete {
                return Ok(None);
            }
            entry.active_pins = entry.active_pins.saturating_add(1);
            entry.last_used_seq = seq;
            dir
        };

        // Run full verification outside the mutex so concurrent clones do not
        // serialize behind each other's disk SHA-256 verification.
        match verify_entry_on_disk(&entry_dir, expected_key, inputs, expected_drives) {
            Ok((
                manifest,
                vmstate_path,
                mem_path,
                manifest_path,
                rootfs_erofs_path,
                env_erofs_path,
            )) => {
                if let Ok(mut inner) = self.inner.lock()
                    && let Some(entry) = inner.entries.get_mut(&key_hex)
                {
                    entry.total_bytes = manifest
                        .vmstate_size_bytes
                        .saturating_add(manifest.mem_size_bytes);
                }
                Ok(Some(PinnedWarmSnapshot {
                    key: expected_key,
                    manifest,
                    vmstate_path,
                    mem_path,
                    manifest_path,
                    rootfs_erofs_path,
                    env_erofs_path,
                    store: Arc::clone(&self.inner),
                }))
            }
            Err(refusal) => {
                if let Ok(mut inner) = self.inner.lock() {
                    if let Some(entry) = inner.entries.get_mut(&key_hex) {
                        entry.active_pins = entry.active_pins.saturating_sub(1);
                        entry.pending_delete = true;
                    }
                    inner.evict_lru_locked();
                }
                Err(refusal)
            }
        }
    }

    /// Explicitly invalidate a snapshot key (deleting immediately when unpinned,
    /// or scheduling deletion once the last active clone drops its pin).
    pub fn invalidate(&self, key: &WarmSnapshotKey) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        let key_hex = key.as_hex();
        let Some(entry) = inner.entries.get_mut(&key_hex) else {
            return false;
        };
        entry.pending_delete = true;
        inner.evict_lru_locked();
        true
    }

    /// Return whether `key` is currently present and live in the store index.
    #[must_use]
    pub fn contains_key(&self, key: &WarmSnapshotKey) -> bool {
        let Ok(inner) = self.inner.lock() else {
            return false;
        };
        inner
            .entries
            .get(&key.as_hex())
            .is_some_and(|e| !e.pending_delete)
    }

    /// Current store occupancy, active pins, and eviction count.
    #[must_use]
    pub fn stats(&self) -> WarmSnapshotStoreStats {
        let Ok(inner) = self.inner.lock() else {
            return WarmSnapshotStoreStats {
                entry_count: 0,
                total_bytes: 0,
                pinned_count: 0,
                eviction_count: 0,
            };
        };
        WarmSnapshotStoreStats {
            entry_count: inner.live_entry_count(),
            total_bytes: inner.total_bytes(),
            pinned_count: inner.entries.values().map(|e| e.active_pins).sum(),
            eviction_count: inner.eviction_count,
        }
    }
}

/// Sidecar metadata written by `kata-provider-firecracker` during capture.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderCaptureSidecarMeta {
    rootfs_erofs_path: String,
    rootfs_erofs_sha256: String,
    env_erofs_path: String,
    env_erofs_sha256: String,
    #[serde(default)]
    sh_path: Option<String>,
    #[serde(default)]
    busybox_path: Option<String>,
    #[serde(default)]
    env_path: Option<String>,
    #[serde(default)]
    ssl_cert_file: Option<String>,
}

/// Capture a clean pre-assignment Firecracker warm snapshot through
/// `kata-provider-firecracker` and commit it atomically into `store`.
///
/// The guest boots into `kata-vm-init`, mounts read-only `/nix/store`, installs
/// `/bin` & `/usr/bin` shims, brings `lo` UP, binds the post-restore vsock
/// listener, pauses with ZERO `/work` or stage state, dumps `vmstate.bin` +
/// `mem.bin`, and seals the snapshot into `store` under the exact measured
/// [`WarmSnapshotKey`].
pub fn capture_warm_snapshot_for_plan(
    store: &WarmSnapshotStore,
    provider_bin: &Path,
    basis: &FirecrackerMeasuredBasis,
    executor_term: &ExecutorTerm,
    mut plan: FirecrackerVmPlan,
    capture_spool_dir: &Path,
) -> KataResult<(PinnedWarmSnapshot, FirecrackerStageOutcome)> {
    fs::create_dir_all(capture_spool_dir).map_err(|e| {
        KataError::Internal(format!(
            "create capture spool dir `{}`: {e}",
            capture_spool_dir.display()
        ))
    })?;

    // Placeholder staging key before measured rootfs/env SHA-256 is finalized;
    // `commit_staged` publishes under the exact derived `WarmSnapshotKey`.
    let placeholder_key = WarmSnapshotKey(*blake3::hash(plan.vm_id.as_bytes()).as_bytes());
    let staged = store.prepare_staging_dir(&placeholder_key)?;
    plan.snapshot = Some(VmSnapshotPlan::Capture {
        output_dir: staged.path().to_string_lossy().into_owned(),
    });

    let assignment_id = format!("fc-snap-cap-{}", plan.vm_id);
    let mut handle = FirecrackerProviderHandle::spawn(provider_bin, basis.clone())?;
    let vmm_pid = handle.assign_and_wait_accepted(
        &assignment_id,
        plan.clone(),
        VmCaptureSpec {
            spool_dir: capture_spool_dir.to_string_lossy().into_owned(),
            limit_bytes: 65536,
        },
        None,
    )?;
    let outcome = handle.wait_completed(&assignment_id, vmm_pid)?;
    if outcome.exit_code != Some(0) {
        return Err(KataError::Internal(format!(
            "warm snapshot capture exited with {:?} (signal {:?})",
            outcome.exit_code, outcome.signal
        )));
    }

    let meta_path = staged.path().join("capture-meta.json");
    let meta_bytes = fs::read(&meta_path).map_err(|e| {
        KataError::Internal(format!(
            "read provider capture-meta `{}`: {e}",
            meta_path.display()
        ))
    })?;
    let meta: ProviderCaptureSidecarMeta = serde_json::from_slice(&meta_bytes).map_err(|e| {
        KataError::Internal(format!(
            "parse provider capture-meta `{}`: {e}",
            meta_path.display()
        ))
    })?;

    let rootfs_path = PathBuf::from(&meta.rootfs_erofs_path);
    let env_path = PathBuf::from(&meta.env_erofs_path);
    // Re-verify the measured backing EROFS digests independently on the worker side.
    let verified_rootfs_sha = sha256_file(&rootfs_path).map_err(|e| {
        KataError::Internal(format!(
            "hash captured rootfs `{}`: {e}",
            rootfs_path.display()
        ))
    })?;
    if verified_rootfs_sha != meta.rootfs_erofs_sha256 {
        return Err(KataError::Validation(format!(
            "captured rootfs sha256 mismatch: worker={verified_rootfs_sha} provider={}",
            meta.rootfs_erofs_sha256
        )));
    }
    let verified_env_sha = sha256_file(&env_path).map_err(|e| {
        KataError::Internal(format!(
            "hash captured env.erofs `{}`: {e}",
            env_path.display()
        ))
    })?;
    if verified_env_sha != meta.env_erofs_sha256 {
        return Err(KataError::Validation(format!(
            "captured env.erofs sha256 mismatch: worker={verified_env_sha} provider={}",
            meta.env_erofs_sha256
        )));
    }

    let inputs = WarmSnapshotKeyInputs::from_basis_and_env(
        executor_term,
        basis,
        plan.environment_id,
        verified_env_sha,
        verified_rootfs_sha,
        plan.vcpu_count,
        plan.mem_size_mib,
        meta.sh_path,
        meta.busybox_path,
        meta.env_path,
        meta.ssl_cert_file,
    );
    let pinned = store.commit_staged(staged, inputs, &rootfs_path, &env_path)?;
    Ok((pinned, outcome))
}

/// Derive the canonical [`WarmSnapshotKeyInputs`] and expected backing
/// `(rootfs_erofs_path, env_erofs_path)` for `plan` when both EROFS images
/// exist on disk.
///
/// Uses [`resolve_canonical_guest_shims`] — the exact same shim-discovery and
/// `busybox` defaulting function used by `kata-provider-firecracker` during
/// snapshot capture — so driver lookup keys always match committed snapshot
/// keys (including for local-closure plans where `plan.{sh,busybox,env}_path`
/// are `None`).
#[must_use]
pub fn derive_plan_snapshot_lookup(
    basis: &FirecrackerMeasuredBasis,
    executor_term: &ExecutorTerm,
    plan: &FirecrackerVmPlan,
) -> Option<(WarmSnapshotKeyInputs, PathBuf, PathBuf)> {
    let cache_dir = Path::new(&plan.env_cache_dir);
    let toolhost_sha = match plan.toolhost_path.as_deref() {
        Some(path) => Some(sha256_file(Path::new(path)).ok()?),
        None => None,
    };
    let harness_sha = match plan.harness_path.as_deref() {
        Some(path) => Some(sha256_file(Path::new(path)).ok()?),
        None => None,
    };
    let rootfs_path = runtime_rootfs_erofs_cache_path(
        cache_dir,
        &basis.guest_init_sha256,
        toolhost_sha.as_deref(),
        harness_sha.as_deref(),
    );
    if !rootfs_path.is_file() {
        return None;
    }
    let rootfs_sha = sha256_file(&rootfs_path).ok()?;

    let (env_path, env_sha) = if let (Some(p), Some(sha)) = (
        plan.env_erofs_path.as_deref(),
        plan.env_erofs_sha256.as_deref(),
    ) {
        let path = PathBuf::from(p);
        if !path.is_file() {
            return None;
        }
        (path, sha.to_owned())
    } else {
        let path =
            local_env_erofs_cache_path(cache_dir, &plan.environment_id, &plan.closure_store_paths);
        if !path.is_file() {
            return None;
        }
        let sha = sha256_file(&path).ok()?;
        (path, sha)
    };

    let shims = resolve_canonical_guest_shims(plan);
    let inputs = WarmSnapshotKeyInputs::from_basis_and_env(
        executor_term,
        basis,
        &plan.environment_id,
        env_sha,
        rootfs_sha,
        plan.vcpu_count,
        plan.mem_size_mib,
        shims.sh_path,
        shims.busybox_path,
        shims.env_path,
        shims.ssl_cert_file,
    );
    Some((inputs, rootfs_path, env_path))
}

/// Ensure both deterministic EROFS drives (`runtime-*.erofs` and, when
/// `plan.env_erofs_path` is `None`, `env-*.erofs`) exist on local disk inside
/// `plan.env_cache_dir` BEFORE snapshot key derivation, so a fresh node can hit
/// an R2 warm snapshot on turn 1 with zero cold capture.
///
/// Mirrors `kata-provider-firecracker::ensure_runtime_rootfs_erofs` and
/// `ensure_env_store_erofs` byte-for-byte using the pinned `mkfs.erofs`.
pub fn ensure_local_erofs_for_plan(
    basis: &FirecrackerMeasuredBasis,
    plan: &FirecrackerVmPlan,
) -> KataResult<(PathBuf, PathBuf)> {
    let cache_dir = Path::new(&plan.env_cache_dir);
    fs::create_dir_all(cache_dir).map_err(|e| {
        KataError::Internal(format!(
            "create firecracker EROFS cache dir `{}`: {e}",
            cache_dir.display()
        ))
    })?;

    let toolhost_sha = match plan.toolhost_path.as_deref() {
        Some(p) => Some(
            sha256_file(Path::new(p))
                .map_err(|e| KataError::Internal(format!("hash toolhost `{p}`: {e}")))?,
        ),
        None => None,
    };
    let harness_sha = match plan.harness_path.as_deref() {
        Some(p) => Some(
            sha256_file(Path::new(p))
                .map_err(|e| KataError::Internal(format!("hash harness `{p}`: {e}")))?,
        ),
        None => None,
    };
    let rootfs_path = runtime_rootfs_erofs_cache_path(
        cache_dir,
        &basis.guest_init_sha256,
        toolhost_sha.as_deref(),
        harness_sha.as_deref(),
    );
    if !rootfs_path.is_file() {
        build_runtime_rootfs_erofs_local(basis, plan, cache_dir, &rootfs_path)?;
    }

    let env_path = if let Some(prebuilt) = plan.env_erofs_path.as_deref() {
        let p = PathBuf::from(prebuilt);
        if !p.is_file() {
            return Err(KataError::Validation(format!(
                "prebuilt env_erofs_path `{}` does not exist",
                p.display()
            )));
        }
        p
    } else {
        let env_path =
            local_env_erofs_cache_path(cache_dir, &plan.environment_id, &plan.closure_store_paths);
        if !env_path.is_file() {
            build_env_store_erofs_local(basis, plan, cache_dir, &env_path)?;
        }
        env_path
    };

    Ok((rootfs_path, env_path))
}

fn build_runtime_rootfs_erofs_local(
    basis: &FirecrackerMeasuredBasis,
    plan: &FirecrackerVmPlan,
    cache_dir: &Path,
    final_path: &Path,
) -> KataResult<()> {
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = cache_dir.join(format!(".stage-w-rt-{}-{seq}", std::process::id()));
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
            .map_err(|e| KataError::Internal(format!("mkdir runtime EROFS `{sub}`: {e}")))?;
    }
    let dst_init = stage_dir.join(".kata/kata-vm-init");
    fs::copy(&plan.guest_init_path, &dst_init)
        .map_err(|e| KataError::Internal(format!("copy kata-vm-init: {e}")))?;
    fs::set_permissions(&dst_init, fs::Permissions::from_mode(0o755))
        .map_err(|e| KataError::Internal(format!("chmod kata-vm-init: {e}")))?;
    if let Some(ref th) = plan.toolhost_path {
        let dst_th = stage_dir.join(".kata/kata-toolhost");
        fs::copy(th, &dst_th)
            .map_err(|e| KataError::Internal(format!("copy kata-toolhost: {e}")))?;
        fs::set_permissions(&dst_th, fs::Permissions::from_mode(0o755))
            .map_err(|e| KataError::Internal(format!("chmod kata-toolhost: {e}")))?;
    }
    if let Some(ref h) = plan.harness_path {
        let dst_h = stage_dir.join(".kata/kata-harness");
        fs::copy(h, &dst_h).map_err(|e| KataError::Internal(format!("copy kata-harness: {e}")))?;
        fs::set_permissions(&dst_h, fs::Permissions::from_mode(0o755))
            .map_err(|e| KataError::Internal(format!("chmod kata-harness: {e}")))?;
    }
    let _ = fs::write(
        stage_dir.join("etc/passwd"),
        "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/sh\n",
    );
    let _ = fs::write(stage_dir.join("etc/group"), "root:x:0:\nnogroup:x:65534:\n");
    let _ = fs::write(
        stage_dir.join("etc/hosts"),
        "127.0.0.1 localhost\n::1 localhost\n",
    );
    run_pinned_mkfs_erofs(
        &basis.mkfs_erofs.store_path,
        &stage_dir,
        cache_dir,
        final_path,
    )
}

fn build_env_store_erofs_local(
    basis: &FirecrackerMeasuredBasis,
    plan: &FirecrackerVmPlan,
    cache_dir: &Path,
    final_path: &Path,
) -> KataResult<()> {
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = cache_dir.join(format!(".stage-w-env-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&stage_dir);
    fs::create_dir_all(&stage_dir)
        .map_err(|e| KataError::Internal(format!("mkdir env EROFS stage: {e}")))?;
    for sp in &plan.closure_store_paths {
        let src = Path::new(sp);
        let base = src.file_name().ok_or_else(|| {
            KataError::Validation(format!("closure store path `{sp}` has no basename"))
        })?;
        copy_tree_preserving_links(src, &stage_dir.join(base))
            .map_err(|e| KataError::Internal(format!("copy closure `{sp}`: {e}")))?;
    }
    run_pinned_mkfs_erofs(
        &basis.mkfs_erofs.store_path,
        &stage_dir,
        cache_dir,
        final_path,
    )
}

fn run_pinned_mkfs_erofs(
    mkfs_erofs_bin: &str,
    stage_dir: &Path,
    cache_dir: &Path,
    final_path: &Path,
) -> KataResult<()> {
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_img = cache_dir.join(format!(".w-{}-{seq}.erofs.tmp", std::process::id()));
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
        .map_err(|e| KataError::Internal(format!("spawn pinned mkfs.erofs: {e}")))?;
    let _ = fs::remove_dir_all(stage_dir);
    if !out.status.success() {
        let _ = fs::remove_file(&tmp_img);
        return Err(KataError::Internal(format!(
            "pinned mkfs.erofs exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    if final_path.is_file() {
        let _ = fs::remove_file(&tmp_img);
        return Ok(());
    }
    fs::rename(&tmp_img, final_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_img);
        KataError::Internal(format!(
            "commit EROFS image `{}`: {e}",
            final_path.display()
        ))
    })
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

/// Fail-closed validation of a remote R2 `manifest.json` against local
/// `expected_inputs` (`schema == 3`, exact `key_hex`, identical `inputs`
/// including `host_cpu_compat`, and required `mem_zstd_sha256` +
/// `mem_zstd_size_bytes`) BEFORE downloading `vmstate.bin` or `mem.bin.zst`.
pub fn verify_remote_manifest_for_inputs(
    manifest_bytes: &[u8],
    expected_inputs: &WarmSnapshotKeyInputs,
) -> Result<WarmSnapshotManifest, WarmSnapshotRefusal> {
    let expected_key = WarmSnapshotKey::derive(expected_inputs);
    let expected_hex = expected_key.as_hex();
    let remote_path = PathBuf::from(format!(
        "r2://{FC_SNAPSHOTS_PREFIX}/{expected_hex}/manifest.json"
    ));
    let manifest: WarmSnapshotManifest = serde_json::from_slice(manifest_bytes).map_err(|e| {
        WarmSnapshotRefusal::ManifestInvalid {
            path: remote_path.clone(),
            reason: format!("parse JSON: {e}"),
        }
    })?;
    if manifest.schema != WARM_SNAPSHOT_MANIFEST_SCHEMA {
        return Err(WarmSnapshotRefusal::ManifestInvalid {
            path: remote_path,
            reason: format!(
                "unsupported schema {} (expected {WARM_SNAPSHOT_MANIFEST_SCHEMA})",
                manifest.schema
            ),
        });
    }
    if manifest.key_hex != expected_hex {
        return Err(WarmSnapshotRefusal::KeyHashMismatch {
            expected: expected_hex,
            actual: manifest.key_hex,
        });
    }
    let recomputed = WarmSnapshotKey::derive(&manifest.inputs);
    if recomputed != expected_key {
        return Err(WarmSnapshotRefusal::KeyHashMismatch {
            expected: expected_hex,
            actual: recomputed.as_hex(),
        });
    }
    if let Some((field, expected, actual)) = expected_inputs.first_mismatch(&manifest.inputs) {
        return Err(WarmSnapshotRefusal::KeyInputsMismatch {
            field,
            expected,
            actual,
        });
    }
    let Some(ref zstd_sha) = manifest.mem_zstd_sha256 else {
        return Err(WarmSnapshotRefusal::ManifestInvalid {
            path: remote_path,
            reason: "remote manifest missing required `mem_zstd_sha256`".to_owned(),
        });
    };
    if zstd_sha.len() != 64
        || !zstd_sha
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(WarmSnapshotRefusal::ManifestInvalid {
            path: remote_path,
            reason: format!("invalid `mem_zstd_sha256` `{zstd_sha}` (must be 64 lowercase hex)"),
        });
    }
    match manifest.mem_zstd_size_bytes {
        Some(0) => {
            return Err(WarmSnapshotRefusal::ManifestInvalid {
                path: remote_path,
                reason: "remote manifest `mem_zstd_size_bytes` must be > 0".to_owned(),
            });
        }
        Some(_) => {}
        None => {
            return Err(WarmSnapshotRefusal::ManifestInvalid {
                path: remote_path,
                reason: "remote manifest missing required `mem_zstd_size_bytes`".to_owned(),
            });
        }
    }
    Ok(manifest)
}

fn verify_drive_digest(
    label: &'static str,
    path: &Path,
    expected_sha: &str,
) -> Result<(), WarmSnapshotRefusal> {
    if !path.is_file() {
        return Err(WarmSnapshotRefusal::MissingArtifact {
            artifact: label,
            path: path.to_path_buf(),
        });
    }
    let actual_sha = sha256_file(path)
        .map_err(|e| WarmSnapshotRefusal::Io(format!("hash `{}`: {e}", path.display())))?;
    if actual_sha != expected_sha {
        return Err(WarmSnapshotRefusal::DigestMismatch {
            artifact: label,
            expected: expected_sha.to_owned(),
            actual: actual_sha,
        });
    }
    Ok(())
}

/// Deterministic runtime `/dev/vda` EROFS cache path matching
/// `kata-provider-firecracker::ensure_runtime_rootfs_erofs`.
#[must_use]
pub fn runtime_rootfs_erofs_cache_path(
    cache_dir: &Path,
    guest_init_sha256: &str,
    toolhost_sha256: Option<&str>,
    harness_sha256: Option<&str>,
) -> PathBuf {
    let mut key_hasher = Sha256::new();
    key_hasher.update(b"erofs-runtime-rootfs-v4\0");
    key_hasher.update(guest_init_sha256.as_bytes());
    key_hasher.update(b"\0");
    if let Some(th_sha) = toolhost_sha256 {
        key_hasher.update(th_sha.as_bytes());
    }
    key_hasher.update(b"\0");
    if let Some(h_sha) = harness_sha256 {
        key_hasher.update(h_sha.as_bytes());
    }
    key_hasher.update(b"\0");
    let cache_key = hex::encode(key_hasher.finalize());
    cache_dir.join(format!("runtime-{}.erofs", &cache_key[..32]))
}

/// Deterministic locally-packed `/dev/vdb` EROFS cache path matching
/// `kata-provider-firecracker::ensure_env_store_erofs`.
#[must_use]
pub fn local_env_erofs_cache_path(
    cache_dir: &Path,
    environment_id: &str,
    closure_store_paths: &[String],
) -> PathBuf {
    let mut key_hasher = Sha256::new();
    key_hasher.update(b"erofs-nixstore-v3\0");
    key_hasher.update(environment_id.as_bytes());
    key_hasher.update(b"\0");
    for sp in closure_store_paths {
        key_hasher.update(sp.as_bytes());
        key_hasher.update(b"\0");
    }
    let cache_key = hex::encode(key_hasher.finalize());
    cache_dir.join(format!("env-{}.erofs", &cache_key[..32]))
}

fn seal_staged_artifact(label: &'static str, path: &Path) -> KataResult<(String, u64)> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        KataError::Validation(format!(
            "warm snapshot capture missing `{label}` at `{}`: {e}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(KataError::Validation(format!(
            "warm snapshot `{label}` at `{}` must be a regular non-symlink file",
            path.display()
        )));
    }
    if meta.len() == 0 {
        return Err(KataError::Validation(format!(
            "warm snapshot `{label}` at `{}` is empty",
            path.display()
        )));
    }
    let digest = sha256_file(path)
        .map_err(|e| KataError::Internal(format!("hash `{}`: {e}", path.display())))?;
    // Strictly read-only (zero write bits) so concurrent Firecracker clones
    // map `mem.bin` `O_RDONLY` + `MAP_PRIVATE` CoW safely.
    fs::set_permissions(path, fs::Permissions::from_mode(0o444))
        .map_err(|e| KataError::Internal(format!("chmod 0444 `{}`: {e}", path.display())))?;
    Ok((digest, meta.len()))
}

fn write_manifest_atomic(dir: &Path, manifest: &WarmSnapshotManifest) -> KataResult<()> {
    let json = serde_json::to_vec_pretty(manifest)
        .map_err(|e| KataError::Internal(format!("serialize warm snapshot manifest: {e}")))?;
    let tmp = dir.join(".manifest.json.tmp");
    let final_path = dir.join("manifest.json");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| KataError::Internal(format!("create `{}`: {e}", tmp.display())))?;
        f.write_all(&json)
            .and_then(|()| f.sync_all())
            .map_err(|e| KataError::Internal(format!("write/fsync `{}`: {e}", tmp.display())))?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .map_err(|e| KataError::Internal(format!("chmod 0600 `{}`: {e}", tmp.display())))?;
    fs::rename(&tmp, &final_path).map_err(|e| {
        KataError::Internal(format!(
            "rename `{}` -> `{}`: {e}",
            tmp.display(),
            final_path.display()
        ))
    })?;
    Ok(())
}

fn verify_entry_on_disk(
    entry_dir: &Path,
    expected_key: WarmSnapshotKey,
    expected_inputs: &WarmSnapshotKeyInputs,
    expected_drives: Option<(&Path, &Path)>,
) -> Result<
    (
        WarmSnapshotManifest,
        PathBuf,
        PathBuf,
        PathBuf,
        PathBuf,
        PathBuf,
    ),
    WarmSnapshotRefusal,
> {
    let dir_meta = fs::symlink_metadata(entry_dir)
        .map_err(|e| WarmSnapshotRefusal::Io(format!("lstat `{}`: {e}", entry_dir.display())))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(WarmSnapshotRefusal::SymlinkRefused {
            path: entry_dir.to_path_buf(),
        });
    }

    let manifest_path = entry_dir.join("manifest.json");
    let manifest_meta =
        fs::symlink_metadata(&manifest_path).map_err(|_| WarmSnapshotRefusal::MissingArtifact {
            artifact: "manifest.json",
            path: manifest_path.clone(),
        })?;
    if manifest_meta.file_type().is_symlink() || !manifest_meta.file_type().is_file() {
        return Err(WarmSnapshotRefusal::SymlinkRefused {
            path: manifest_path,
        });
    }
    let manifest_bytes =
        fs::read(&manifest_path).map_err(|e| WarmSnapshotRefusal::ManifestInvalid {
            path: manifest_path.clone(),
            reason: format!("read error: {e}"),
        })?;
    let manifest: WarmSnapshotManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| {
        WarmSnapshotRefusal::ManifestInvalid {
            path: manifest_path.clone(),
            reason: format!("parse JSON: {e}"),
        }
    })?;

    if manifest.schema != WARM_SNAPSHOT_MANIFEST_SCHEMA {
        return Err(WarmSnapshotRefusal::ManifestInvalid {
            path: manifest_path,
            reason: format!(
                "unsupported schema {} (expected {WARM_SNAPSHOT_MANIFEST_SCHEMA})",
                manifest.schema
            ),
        });
    }

    let expected_hex = expected_key.as_hex();
    if manifest.key_hex != expected_hex {
        return Err(WarmSnapshotRefusal::KeyHashMismatch {
            expected: expected_hex,
            actual: manifest.key_hex,
        });
    }

    let recomputed = WarmSnapshotKey::derive(&manifest.inputs);
    if recomputed != expected_key {
        return Err(WarmSnapshotRefusal::KeyHashMismatch {
            expected: expected_hex,
            actual: recomputed.as_hex(),
        });
    }

    if let Some((field, expected, actual)) = expected_inputs.first_mismatch(&manifest.inputs) {
        return Err(WarmSnapshotRefusal::KeyInputsMismatch {
            field,
            expected,
            actual,
        });
    }

    let vmstate_path = entry_dir.join("vmstate.bin");
    let mem_path = entry_dir.join("mem.bin");
    verify_backing_file(
        "vmstate.bin",
        &vmstate_path,
        manifest.vmstate_size_bytes,
        &manifest.vmstate_sha256,
    )?;
    verify_backing_file(
        "mem.bin",
        &mem_path,
        manifest.mem_size_bytes,
        &manifest.mem_sha256,
    )?;

    // Verify both EROFS drives (`rootfs.erofs` and `env.erofs`) strictly by
    // SHA-256 against `expected_inputs` — host paths are independent across
    // `--state-dir`s because `vmstate.bin` embeds CWD-relative drive names.
    let (rootfs_path, env_path) = if let Some((expected_rootfs, expected_env)) = expected_drives {
        (expected_rootfs.to_path_buf(), expected_env.to_path_buf())
    } else {
        let rootfs = manifest
            .rootfs_erofs_path
            .as_deref()
            .map(PathBuf::from)
            .ok_or_else(|| WarmSnapshotRefusal::MissingArtifact {
                artifact: "rootfs.erofs",
                path: entry_dir.join("rootfs.erofs"),
            })?;
        let env = manifest
            .env_erofs_path
            .as_deref()
            .map(PathBuf::from)
            .ok_or_else(|| WarmSnapshotRefusal::MissingArtifact {
                artifact: "env.erofs",
                path: entry_dir.join("env.erofs"),
            })?;
        (rootfs, env)
    };
    verify_drive_digest(
        "rootfs.erofs",
        &rootfs_path,
        &expected_inputs.rootfs_erofs_sha256,
    )?;
    verify_drive_digest("env.erofs", &env_path, &expected_inputs.env_erofs_sha256)?;

    Ok((
        manifest,
        vmstate_path,
        mem_path,
        manifest_path,
        rootfs_path,
        env_path,
    ))
}

fn verify_backing_file(
    artifact: &'static str,
    path: &Path,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(), WarmSnapshotRefusal> {
    let meta = fs::symlink_metadata(path).map_err(|_| WarmSnapshotRefusal::MissingArtifact {
        artifact,
        path: path.to_path_buf(),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(WarmSnapshotRefusal::SymlinkRefused {
            path: path.to_path_buf(),
        });
    }
    let mode = meta.mode() & 0o777;
    if (mode & 0o222) != 0 {
        return Err(WarmSnapshotRefusal::BackingPermissionsWritable {
            path: path.to_path_buf(),
            mode,
        });
    }
    if meta.len() != expected_size {
        return Err(WarmSnapshotRefusal::SizeMismatch {
            artifact,
            expected: expected_size,
            actual: meta.len(),
        });
    }
    let actual_sha = sha256_file(path)
        .map_err(|e| WarmSnapshotRefusal::Io(format!("hash `{}`: {e}", path.display())))?;
    if actual_sha != expected_sha256 {
        return Err(WarmSnapshotRefusal::DigestMismatch {
            artifact,
            expected: expected_sha256.to_owned(),
            actual: actual_sha,
        });
    }
    Ok(())
}

/// Streaming SHA-256 hex digest of a local file (64 KiB buffer).
pub fn sha256_file(path: &Path) -> io::Result<String> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn open_refuses_symlink_and_preserves_target_contents_and_mode() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real-target");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        let marker = target.join(".stage-keep");
        fs::create_dir(&marker).unwrap();
        let link = dir.path().join("snap-symlink");
        symlink(&target, &link).unwrap();

        let err = WarmSnapshotStore::open(link, WarmSnapshotConfig::default())
            .expect_err("symlinked warm snapshot root must be refused fail-closed")
            .to_string();
        assert!(
            err.to_lowercase().contains("symlink") || err.contains("not a real directory"),
            "expected symlink refusal error, got: {err}"
        );
        assert_eq!(
            fs::metadata(&target).unwrap().mode() & 0o777,
            0o755,
            "target directory mode must remain untouched"
        );
        assert!(
            marker.is_dir(),
            "target contents must never be swept through a refused symlink"
        );
    }

    #[test]
    fn open_refuses_loose_existing_dir_without_chmodding_or_sweeping() {
        let dir = tempfile::tempdir().unwrap();
        let loose = dir.path().join("loose-snaps");
        fs::create_dir(&loose).unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
        let marker = loose.join(".stage-keep");
        fs::create_dir(&marker).unwrap();

        let err = WarmSnapshotStore::open(loose.clone(), WarmSnapshotConfig::default())
            .expect_err("group/world accessible warm snapshot root must be refused fail-closed")
            .to_string();
        assert!(
            err.contains("0700") || err.contains("owner-only"),
            "expected owner-only 0700 refusal error, got: {err}"
        );
        assert_eq!(
            fs::metadata(&loose).unwrap().mode() & 0o777,
            0o755,
            "loose directory must NEVER be silently chmod'ed"
        );
        assert!(
            marker.is_dir(),
            "refused directory contents must never be swept"
        );
    }

    #[test]
    fn open_refuses_regular_file_path() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-dir");
        fs::write(&file, b"plain").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();

        let err = WarmSnapshotStore::open(file, WarmSnapshotConfig::default())
            .expect_err("regular file path must be refused fail-closed")
            .to_string();
        assert!(
            err.contains("directory"),
            "expected non-directory refusal error, got: {err}"
        );
    }

    #[test]
    fn open_and_preflight_refuse_symlinked_ancestor_without_touching_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real-target");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.path().join("ancestor-link");
        symlink(&target, &link).unwrap();

        let nested = link.join("nested/snaps");
        let err = verify_warm_snapshot_root_if_exists(&nested)
            .expect_err("preflight must refuse symlinked ancestor")
            .to_string();
        assert!(err.contains("symlink"), "got: {err}");

        let err = WarmSnapshotStore::open(nested, WarmSnapshotConfig::default())
            .expect_err("open must refuse symlinked ancestor")
            .to_string();
        assert!(err.contains("symlink"), "got: {err}");
        assert!(!target.join("nested").exists());
        assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o755);

        let via_parent_dir = dir.path().join("absent/../ancestor-link");
        let err = verify_warm_snapshot_root_if_exists(&via_parent_dir)
            .expect_err("preflight must refuse symlink reached via `..`")
            .to_string();
        assert!(err.contains("symlink"), "got: {err}");

        // Missing intermediate segment collapsing onto an existing loose 0755 dir must still refuse.
        let loose_via_dotdot = target.join("ghost/..");
        let err = verify_warm_snapshot_root_if_exists(&loose_via_dotdot)
            .expect_err("preflight must refuse loose 0755 dir reached via ghost/..")
            .to_string();
        assert!(err.contains("0700"), "got: {err}");
        let err = WarmSnapshotStore::open(loose_via_dotdot, WarmSnapshotConfig::default())
            .expect_err("open must refuse loose 0755 dir reached via ghost/..")
            .to_string();
        assert!(err.contains("0700"), "got: {err}");
        assert!(!target.join("ghost").exists());

        // Valid absent path passes preflight; regular-file ancestor fails; 0000 parent fails;
        // read-only (0500) parent fails ensure_owner_only_dir on create.
        assert!(verify_warm_snapshot_root_if_exists(&dir.path().join("fresh-absent")).is_ok());

        let file = dir.path().join("plain-ancestor");
        fs::write(&file, b"f").unwrap();
        assert!(verify_warm_snapshot_root_if_exists(&file.join("nested")).is_err());

        let blocked = dir.path().join("blocked-parent");
        fs::create_dir(&blocked).unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
        let blocked_walk_res =
            verify_no_symlink_or_nondir_components("warm snapshot root", &blocked.join("child"));
        let blocked_res = verify_warm_snapshot_root_if_exists(&blocked.join("child"));
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(blocked_walk_res.is_err());
        assert!(blocked_res.is_err());

        let ro_parent = dir.path().join("ro-parent");
        fs::create_dir(&ro_parent).unwrap();
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o500)).unwrap();
        let ro_err = ensure_owner_only_dir("warm snapshot root", &ro_parent.join("child"))
            .expect_err("read-only parent must fail dir creation")
            .to_string();
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(ro_err.contains("create "), "got: {ro_err}");
    }

    fn test_inputs(tag: &str, rootfs_sha: &str, env_sha: &str) -> WarmSnapshotKeyInputs {
        WarmSnapshotKeyInputs {
            executor_term_digest: format!("term-{tag}"),
            environment_id: format!("env-{tag}"),
            env_erofs_sha256: env_sha.to_owned(),
            kernel_sha256: "k".repeat(64),
            rootfs_erofs_sha256: rootfs_sha.to_owned(),
            guest_init_sha256: "i".repeat(64),
            boot_args_sha256: "b".repeat(64),
            firecracker_sha256: "f".repeat(64),
            vcpu_count: 1,
            mem_size_mib: 128,
            host_arch: "x86_64".to_owned(),
            cpu_template: None,
            host_cpu_compat: "GenuineIntel:host:1111".to_owned(),
            kvm_api_version: 12,
            sh_path: None,
            busybox_path: None,
            env_path: None,
            ssl_cert_file: None,
        }
    }

    fn commit_dummy(
        store: &WarmSnapshotStore,
        inputs: WarmSnapshotKeyInputs,
        rootfs: &Path,
        env: &Path,
        payload_len: usize,
    ) -> PinnedWarmSnapshot {
        let key = inputs.derive_key();
        let staged = store.prepare_staging_dir(&key).unwrap();
        fs::write(staged.path().join("vmstate.bin"), vec![0x11; payload_len]).unwrap();
        fs::write(staged.path().join("mem.bin"), vec![0x22; payload_len]).unwrap();
        store.commit_staged(staged, inputs, rootfs, env).unwrap()
    }

    #[test]
    fn byte_budget_lru_eviction_and_open_sweep_and_unpinned_replacement_invariants() {
        let dir = tempfile::tempdir().unwrap();
        let rootfs = dir.path().join("rootfs.erofs");
        let env = dir.path().join("env.erofs");
        fs::write(&rootfs, b"rootfs-bytes").unwrap();
        fs::write(&env, b"env-bytes").unwrap();
        let rootfs_sha = sha256_file(&rootfs).unwrap();
        let env_sha = sha256_file(&env).unwrap();

        // 1. max_entries = 0 (unlimited count) + max_total_bytes = exact size of 1 entry (128 B):
        //    1st entry stays at exact boundary; 2nd entry evicts 1st.
        let byte_root = dir.path().join("byte-lru");
        let store = WarmSnapshotStore::open(
            byte_root.clone(),
            WarmSnapshotConfig {
                max_entries: 0,
                max_total_bytes: 128,
                capture_on_miss: false,
            },
        )
        .unwrap();
        let in1 = test_inputs("a", &rootfs_sha, &env_sha);
        let in2 = test_inputs("b", &rootfs_sha, &env_sha);
        let p1 = commit_dummy(&store, in1.clone(), &rootfs, &env, 64);
        drop(p1);
        assert!(store.contains_key(&in1.derive_key()));
        let p2 = commit_dummy(&store, in2.clone(), &rootfs, &env, 64);
        drop(p2);
        assert!(!store.contains_key(&in1.derive_key()));
        assert!(store.contains_key(&in2.derive_key()));

        // 2. max_total_bytes = 0 (disabled byte cap) retains multiple entries under max_entries.
        let nobyte_store = WarmSnapshotStore::open(
            dir.path().join("no-byte-cap"),
            WarmSnapshotConfig {
                max_entries: 4,
                max_total_bytes: 0,
                capture_on_miss: false,
            },
        )
        .unwrap();
        drop(commit_dummy(&nobyte_store, in1.clone(), &rootfs, &env, 64));
        drop(commit_dummy(&nobyte_store, in2.clone(), &rootfs, &env, 64));
        assert_eq!(nobyte_store.stats().entry_count, 2);

        // 3. commit_staged cleanly replaces an existing UNPINNED corrupt entry (active_pins == 0).
        let k2 = in2.derive_key();
        let k2_vmstate = byte_root.join(k2.as_hex()).join("vmstate.bin");
        fs::set_permissions(&k2_vmstate, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&k2_vmstate, b"corrupt-unpinned").unwrap();
        let replaced = commit_dummy(&store, in2.clone(), &rootfs, &env, 64);
        drop(replaced);
        assert!(store.acquire_verified(&in2).unwrap().is_some());

        // 4. WarmSnapshotStore::open ignores non-64-hex dirs (never deletes them) and sweeps
        //    both wrong-schema (matching key_hex) and wrong-key_hex (matching schema) entries.
        let short_hex = byte_root.join("deadbeef");
        let non_hex_64 = byte_root.join("z".repeat(64));
        fs::create_dir(&short_hex).unwrap();
        fs::create_dir(&non_hex_64).unwrap();

        let bad_schema_hex = "a".repeat(64);
        let bad_schema_dir = byte_root.join(&bad_schema_hex);
        fs::create_dir(&bad_schema_dir).unwrap();
        let bad_schema_manifest = WarmSnapshotManifest {
            schema: WARM_SNAPSHOT_MANIFEST_SCHEMA + 1,
            key_hex: bad_schema_hex.clone(),
            inputs: in1.clone(),
            vmstate_sha256: "0".repeat(64),
            vmstate_size_bytes: 1,
            mem_sha256: "0".repeat(64),
            mem_size_bytes: 1,
            mem_zstd_sha256: None,
            mem_zstd_size_bytes: None,
            rootfs_erofs_path: Some(rootfs.to_string_lossy().into_owned()),
            env_erofs_path: Some(env.to_string_lossy().into_owned()),
            created_at_unix_ms: 1,
        };
        write_manifest_atomic(&bad_schema_dir, &bad_schema_manifest).unwrap();

        let bad_key_hex = "b".repeat(64);
        let bad_key_dir = byte_root.join(&bad_key_hex);
        fs::create_dir(&bad_key_dir).unwrap();
        let bad_key_manifest = WarmSnapshotManifest {
            schema: WARM_SNAPSHOT_MANIFEST_SCHEMA,
            key_hex: "c".repeat(64),
            ..bad_schema_manifest
        };
        write_manifest_atomic(&bad_key_dir, &bad_key_manifest).unwrap();

        let reopened = WarmSnapshotStore::open(byte_root, WarmSnapshotConfig::default()).unwrap();
        assert!(short_hex.is_dir(), "short hex dir must not be deleted");
        assert!(
            non_hex_64.is_dir(),
            "non-hex 64-char dir must not be deleted"
        );
        assert!(!bad_schema_dir.exists(), "wrong-schema entry must be swept");
        assert!(
            !bad_key_dir.exists(),
            "mismatched key_hex entry must be swept"
        );
        assert!(reopened.contains_key(&k2));
    }

    #[test]
    fn non_file_and_non_dir_substitutions_refused_in_seal_and_verify() {
        let dir = tempfile::tempdir().unwrap();
        let rootfs = dir.path().join("rootfs.erofs");
        let env = dir.path().join("env.erofs");
        fs::write(&rootfs, b"r").unwrap();
        fs::write(&env, b"e").unwrap();
        let inputs = test_inputs(
            "sub",
            &sha256_file(&rootfs).unwrap(),
            &sha256_file(&env).unwrap(),
        );
        let key = inputs.derive_key();

        // 1. seal_staged_artifact refuses a directory named `vmstate.bin`.
        let store =
            WarmSnapshotStore::open(dir.path().join("store"), WarmSnapshotConfig::default())
                .unwrap();
        let staged = store.prepare_staging_dir(&key).unwrap();
        fs::create_dir(staged.path().join("vmstate.bin")).unwrap();
        fs::write(staged.path().join("mem.bin"), b"m").unwrap();
        assert!(
            store
                .commit_staged(staged, inputs.clone(), &rootfs, &env)
                .is_err()
        );

        // 2. verify_entry_on_disk refuses a regular file where `<root>/<key_hex>` dir is expected.
        let fake_entry = dir.path().join("file-not-dir");
        fs::write(&fake_entry, b"x").unwrap();
        assert!(matches!(
            verify_entry_on_disk(&fake_entry, key, &inputs, None),
            Err(WarmSnapshotRefusal::SymlinkRefused { .. })
        ));

        // 3. verify_entry_on_disk refuses a directory where `manifest.json` is expected.
        let dir_manifest_entry = dir.path().join("dir-manifest");
        fs::create_dir(&dir_manifest_entry).unwrap();
        fs::create_dir(dir_manifest_entry.join("manifest.json")).unwrap();
        assert!(matches!(
            verify_entry_on_disk(&dir_manifest_entry, key, &inputs, None),
            Err(WarmSnapshotRefusal::SymlinkRefused { .. })
        ));

        // 4. verify_backing_file refuses a directory where `vmstate.bin` is expected.
        let dir_backing = dir.path().join("backing-dir");
        fs::create_dir(&dir_backing).unwrap();
        assert!(matches!(
            verify_backing_file("vmstate.bin", &dir_backing, 0, &"0".repeat(64)),
            Err(WarmSnapshotRefusal::SymlinkRefused { .. })
        ));
    }

    #[test]
    fn relative_dot_and_parent_dir_paths_enforce_owner_only_fail_closed() {
        assert_eq!(lexical_normalize_path(Path::new(".")), PathBuf::from("."));
        assert_eq!(lexical_normalize_path(Path::new("./")), PathBuf::from("."));
        assert_eq!(
            lexical_normalize_path(Path::new("sub/..")),
            PathBuf::from(".")
        );
        assert_eq!(
            lexical_normalize_path(Path::new("a/b/../..")),
            PathBuf::from(".")
        );
        assert_eq!(lexical_normalize_path(Path::new("/")), PathBuf::from("/"));
        assert_eq!(lexical_normalize_path(Path::new("/..")), PathBuf::from("/"));
        assert_eq!(
            lexical_normalize_path(Path::new("../x")),
            PathBuf::from("../x")
        );
        assert_eq!(lexical_normalize_path(Path::new("")), PathBuf::new());

        let orig_cwd = std::env::current_dir().unwrap();
        let dir = tempfile::tempdir().unwrap();

        // 1. Loose 0755 CWD: "." and "sub/.." MUST fail closed (never treated as absent!).
        let loose = dir.path().join("loose-cwd");
        fs::create_dir(&loose).unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
        std::env::set_current_dir(&loose).unwrap();
        let loose_dot_preflight =
            verify_owner_only_dir_if_exists("warm snapshot root", Path::new("."));
        let loose_sub_preflight =
            verify_owner_only_dir_if_exists("warm snapshot root", Path::new("sub/.."));
        let loose_dot_ensure = ensure_owner_only_dir("warm snapshot root", Path::new("."));
        let loose_sub_ensure = ensure_owner_only_dir("warm snapshot root", Path::new("sub/.."));

        // 2. Valid 0700 CWD: "." and "sub/.." MUST pass both preflight and ensure.
        let strict = dir.path().join("strict-cwd");
        fs::create_dir(&strict).unwrap();
        fs::set_permissions(&strict, fs::Permissions::from_mode(0o700)).unwrap();
        std::env::set_current_dir(&strict).unwrap();
        let strict_dot_preflight =
            verify_owner_only_dir_if_exists("warm snapshot root", Path::new("."));
        let strict_sub_preflight =
            verify_owner_only_dir_if_exists("warm snapshot root", Path::new("sub/.."));
        let strict_dot_ensure = ensure_owner_only_dir("warm snapshot root", Path::new("."));
        let strict_sub_ensure = ensure_owner_only_dir("warm snapshot root", Path::new("sub/.."));

        std::env::set_current_dir(&orig_cwd).unwrap();

        for (case, res) in [
            ("loose . preflight", loose_dot_preflight),
            ("loose sub/.. preflight", loose_sub_preflight),
            ("loose . ensure", loose_dot_ensure),
            ("loose sub/.. ensure", loose_sub_ensure),
        ] {
            let err = res
                .expect_err(&format!("{case} must refuse 0755 CWD"))
                .to_string();
            assert!(err.contains("0700"), "{case}: {err}");
        }
        assert_eq!(
            fs::metadata(&loose).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(!loose.join("sub").exists());

        strict_dot_preflight.expect("0700 CWD '.' preflight must succeed");
        strict_sub_preflight.expect("0700 CWD 'sub/..' preflight must succeed");
        strict_dot_ensure.expect("0700 CWD '.' ensure must succeed");
        strict_sub_ensure.expect("0700 CWD 'sub/..' ensure must succeed");
        assert!(!strict.join("sub").exists());
    }

    #[test]
    fn host_cpu_compat_gates_cross_cpu_snapshots_and_allows_cross_state_dir_drives() {
        let intel_a = "\
processor\t: 0
vendor_id\t: GenuineIntel
cpu family\t: 6
model\t\t: 143
stepping\t: 8
flags\t\t: avx2 fpu sse2

processor\t: 1
vendor_id\t: GenuineIntel
cpu family\t: 6
model\t\t: 143
stepping\t: 8
flags\t\t: sse2 avx2 fpu
";
        let intel_a_reordered_flags = "\
processor\t: 0
vendor_id\t: GenuineIntel
cpu family\t: 6
model\t\t: 143
stepping\t: 8
flags\t\t: sse2 fpu avx2 avx2
";
        let amd_b = "\
processor\t: 0
vendor_id\t: AuthenticAMD
cpu family\t: 25
model\t\t: 17
stepping\t: 1
flags\t\t: avx2 avx512f fpu sse2
";

        // 1. Untemplated host CPU compat is flag-order-invariant and differs across distinct CPUs.
        let compat_a = derive_host_cpu_compat_from_cpuinfo(intel_a, None);
        let compat_a2 = derive_host_cpu_compat_from_cpuinfo(intel_a_reordered_flags, None);
        let compat_b = derive_host_cpu_compat_from_cpuinfo(amd_b, None);
        assert!(compat_a.starts_with("GenuineIntel:host:"));
        assert_eq!(compat_a, compat_a2);
        assert!(compat_b.starts_with("AuthenticAMD:host:"));
        assert_ne!(compat_a, compat_b);

        // 2. Templated CPU compat is portable across same-vendor hosts with identical template.
        assert_eq!(
            derive_host_cpu_compat_from_cpuinfo(intel_a, Some("T2")),
            "GenuineIntel:template:T2"
        );
        assert_eq!(
            derive_host_cpu_compat_from_cpuinfo(amd_b, Some("T2")),
            "AuthenticAMD:template:T2"
        );

        // 3. Mismatched `host_cpu_compat` changes the snapshot key AND fails closed in manifest
        //    verification so incompatible `vmstate.bin` is NEVER loaded.
        let dir = tempfile::tempdir().unwrap();
        let first_node_dir = dir.path().join("nodeA");
        let second_node_dir = dir.path().join("nodeB");
        fs::create_dir_all(&first_node_dir).unwrap();
        fs::create_dir_all(&second_node_dir).unwrap();
        let rootfs_first = first_node_dir.join("runtime.erofs");
        let env_first = first_node_dir.join("env.erofs");
        let rootfs_second = second_node_dir.join("runtime-copy.erofs");
        let env_second = second_node_dir.join("env-copy.erofs");
        fs::write(&rootfs_first, b"rootfs-portable").unwrap();
        fs::write(&env_first, b"env-portable").unwrap();
        fs::write(&rootfs_second, b"rootfs-portable").unwrap();
        fs::write(&env_second, b"env-portable").unwrap();
        let r_sha = sha256_file(&rootfs_first).unwrap();
        let e_sha = sha256_file(&env_first).unwrap();

        let mut inputs_first = test_inputs("cpu", &r_sha, &e_sha);
        inputs_first.host_cpu_compat = compat_a;
        let mut inputs_second = inputs_first.clone();
        inputs_second.host_cpu_compat = compat_b;
        assert_ne!(inputs_first.derive_key(), inputs_second.derive_key());

        let store =
            WarmSnapshotStore::open(dir.path().join("snaps"), WarmSnapshotConfig::default())
                .unwrap();
        let pinned_first =
            commit_dummy(&store, inputs_first.clone(), &rootfs_first, &env_first, 64);
        let manifest_bytes = fs::read(pinned_first.manifest_path()).unwrap();
        drop(pinned_first);

        // Remote manifest for CPU A MUST fail closed against CPU B inputs (KeyHashMismatch or KeyInputsMismatch).
        let err = verify_remote_manifest_for_inputs(&manifest_bytes, &inputs_second)
            .expect_err("mismatched host_cpu_compat must fail closed");
        assert!(
            matches!(
                err,
                WarmSnapshotRefusal::KeyHashMismatch { .. }
                    | WarmSnapshotRefusal::KeyInputsMismatch {
                        field: "host_cpu_compat",
                        ..
                    }
            ),
            "unexpected refusal: {err:?}"
        );

        // Even if someone forged a manifest claiming CPU B's key_hex with CPU A's host_cpu_compat,
        // `verify_remote_manifest_for_inputs` refuses fail-closed!
        let mut forged: WarmSnapshotManifest = serde_json::from_slice(&manifest_bytes).unwrap();
        forged.key_hex = inputs_second.derive_key().as_hex();
        let forged_bytes = serde_json::to_vec(&forged).unwrap();
        assert!(verify_remote_manifest_for_inputs(&forged_bytes, &inputs_second).is_err());

        // 4. Same CPU + different host `--state-dir` drive paths (`rootfs_second`, `env_second` with identical
        //    SHA-256) SUCCEED cleanly with zero `DrivePathMismatch`, and `to_restore_plan()` uses
        //    Node B's verified local drive paths!
        let pinned_second = store
            .acquire_verified_for_drives(&inputs_first, &rootfs_second, &env_second)
            .expect("portable drives across state dirs must verify cleanly")
            .expect("snapshot hit");
        assert_eq!(pinned_second.rootfs_erofs_path(), rootfs_second);
        assert_eq!(pinned_second.env_erofs_path(), env_second);
        match pinned_second.to_restore_plan() {
            VmSnapshotPlan::Restore {
                rootfs_erofs_path,
                env_erofs_path,
                ..
            } => {
                assert_eq!(PathBuf::from(rootfs_erofs_path), rootfs_second);
                assert_eq!(PathBuf::from(env_erofs_path), env_second);
            }
            VmSnapshotPlan::Capture { .. } => panic!("expected Restore"),
        }
    }

    #[test]
    fn verify_remote_manifest_refuses_schema_v2_and_requires_mem_zstd_fields() {
        let dir = tempfile::tempdir().unwrap();
        let rootfs = dir.path().join("rootfs.erofs");
        let env = dir.path().join("env.erofs");
        fs::write(&rootfs, b"r-v3").unwrap();
        fs::write(&env, b"e-v3").unwrap();
        let inputs = test_inputs(
            "v3",
            &sha256_file(&rootfs).unwrap(),
            &sha256_file(&env).unwrap(),
        );
        let store =
            WarmSnapshotStore::open(dir.path().join("snaps"), WarmSnapshotConfig::default())
                .unwrap();
        let pinned = commit_dummy(&store, inputs.clone(), &rootfs, &env, 64);

        // Local sealed store manifest MUST be schema 3 and omit `mem_zstd_*`
        // (local `mem.bin` remains uncompressed for `O_RDONLY` + `MAP_PRIVATE`).
        let local_bytes = fs::read(pinned.manifest_path()).unwrap();
        let local_json: serde_json::Value = serde_json::from_slice(&local_bytes).unwrap();
        assert_eq!(local_json["schema"], serde_json::json!(3));
        assert!(local_json.get("mem_zstd_sha256").is_none());
        assert!(local_json.get("mem_zstd_size_bytes").is_none());
        assert_eq!(pinned.manifest().mem_zstd_sha256, None);
        assert_eq!(pinned.manifest().mem_zstd_size_bytes, None);

        // 1. Remote manifest missing `mem_zstd_sha256` / `mem_zstd_size_bytes` MUST refuse.
        let err_missing = verify_remote_manifest_for_inputs(&local_bytes, &inputs)
            .expect_err("remote manifest without mem_zstd_* must fail closed");
        assert!(
            matches!(err_missing, WarmSnapshotRefusal::ManifestInvalid { .. }),
            "unexpected refusal: {err_missing:?}"
        );

        // 2. Schema v2 manifest MUST refuse fail-closed.
        let mut v2 = pinned.manifest().clone();
        v2.schema = 2;
        v2.mem_zstd_sha256 = Some("a".repeat(64));
        v2.mem_zstd_size_bytes = Some(32);
        let v2_bytes = serde_json::to_vec(&v2).unwrap();
        let err_v2 = verify_remote_manifest_for_inputs(&v2_bytes, &inputs)
            .expect_err("schema v2 manifest must fail closed");
        assert!(
            matches!(
                err_v2,
                WarmSnapshotRefusal::ManifestInvalid { ref reason, .. }
                    if reason.contains("unsupported schema 2")
            ),
            "unexpected refusal: {err_v2:?}"
        );

        // 3. Schema v3 manifest with zero `mem_zstd_size_bytes` or invalid hex MUST refuse.
        let mut bad_sz = pinned.manifest().clone();
        bad_sz.mem_zstd_sha256 = Some("a".repeat(64));
        bad_sz.mem_zstd_size_bytes = Some(0);
        assert!(matches!(
            verify_remote_manifest_for_inputs(&serde_json::to_vec(&bad_sz).unwrap(), &inputs),
            Err(WarmSnapshotRefusal::ManifestInvalid { .. })
        ));

        let mut bad_hex = pinned.manifest().clone();
        bad_hex.mem_zstd_sha256 = Some("not-hex".to_owned());
        bad_hex.mem_zstd_size_bytes = Some(32);
        assert!(matches!(
            verify_remote_manifest_for_inputs(&serde_json::to_vec(&bad_hex).unwrap(), &inputs),
            Err(WarmSnapshotRefusal::ManifestInvalid { .. })
        ));

        // 4. Schema v3 manifest with valid `mem_zstd_sha256` & `mem_zstd_size_bytes` succeeds!
        let mut valid_remote = pinned.manifest().clone();
        valid_remote.mem_zstd_sha256 = Some("b".repeat(64));
        valid_remote.mem_zstd_size_bytes = Some(48);
        let verified =
            verify_remote_manifest_for_inputs(&serde_json::to_vec(&valid_remote).unwrap(), &inputs)
                .expect("valid v3 remote manifest must pass");
        assert_eq!(verified.schema, 3);
        assert_eq!(
            verified.mem_zstd_sha256.as_deref(),
            Some("b".repeat(64).as_str())
        );
        assert_eq!(verified.mem_zstd_size_bytes, Some(48));
    }
}
