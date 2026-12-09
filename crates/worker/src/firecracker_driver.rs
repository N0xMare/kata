//! Hardware-isolated Firecracker microVM [`CapsuleDriver`] implementation
//! (ADR 0006).
//!
//! Plugs `kata-provider-firecracker` + `kata-vm-init` directly into kata's
//! existing `execute_capsule_frame` pipeline so CAS input resolution,
//! `/work` `TreeDelta` publication, capture spools, cancellation, and
//! untouched `kata-toolhost` agent turns work identically across OCI and
//! Firecracker workers.

#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::ExitStatus;
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use kata_agent::adapter::{InteractiveProcess, Signal};
use kata_agent::resource_bounds::{AmbiguousTeardown, TeardownOutcome, TeardownProbe};
use kata_build_cache_proxy::BuildCacheMetricsSnapshot;
use kata_content_contract::ContentPlane;
use kata_content_plane::build_cache::BuildCacheStore;
use kata_content_plane::firecracker_r2::{FetchedErofsEnv, R2ErofsEnvIndex, R2WarmSnapshotSync};
use kata_content_plane::node_cache::NodeContentCache;
use kata_firecracker_protocol::{
    ErofsEnvManifest, FirecrackerMeasuredBasis, FirecrackerVmPlan, VmCaptureSpec, VmStageMode,
};
use kata_types::cache::CasAddress;
use kata_types::config::FirecrackerJailerConfig;
use kata_types::error::{KataError, KataResult};
use kata_types::execution_contract::{CapsuleNetwork, CapsuleProcess};
use kata_types::firecracker_pin::FirecrackerPin;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::unix::pipe;

use crate::attempt_root::OwnedAttemptRoot;
use crate::build_cache_bridge::{BUILD_CACHE_GUEST_PORT, BuildCacheBridge, BuildCachePlumbing};
use crate::firecracker_runtime::{
    FirecrackerProviderHandle, certify_firecracker, firecracker_executor_term,
};
use crate::firecracker_snapshot::{
    PinnedWarmSnapshot, WarmSnapshotConfig, WarmSnapshotStore, capture_warm_snapshot_for_plan,
    derive_plan_snapshot_lookup, ensure_local_erofs_for_plan, local_env_erofs_cache_path,
};
use crate::interactive_capsule::{
    ATTEMPT_IO_DIRECTORY, InteractiveLaunchRefusal, InteractivePlacement, InteractiveTeardown,
};
use crate::oci_driver::{
    ATTEMPT_SPOOL_DIRECTORY, CapsuleDriver, OciDriveRefusal, OciEgressOutcome, OciStageOutput,
    OciStageRequest,
};

/// Environment variable overriding the `kata-provider-firecracker` binary path.
pub const ENV_FIRECRACKER_PROVIDER_BIN: &str = "KATA_FIRECRACKER_PROVIDER_BIN";
/// Environment variable overriding the static musl `kata-vm-init` binary path.
pub const ENV_FIRECRACKER_INIT_BIN: &str = "KATA_FIRECRACKER_INIT_BIN";
/// Environment variable overriding the static musl `kata-toolhost` binary path.
pub const ENV_FIRECRACKER_TOOLHOST_BIN: &str = "KATA_FIRECRACKER_TOOLHOST_BIN";
/// Environment variable overriding the static musl `kata-harness` binary path (ADR 0003 S4).
pub const ENV_FIRECRACKER_HARNESS_BIN: &str = "KATA_FIRECRACKER_HARNESS_BIN";

/// Resolved host paths to the binaries a Firecracker worker invokes.
#[derive(Clone, Debug)]
pub struct FirecrackerBinaries {
    pub provider_bin: PathBuf,
    pub guest_init_bin: PathBuf,
    pub toolhost_bin: Option<PathBuf>,
    pub harness_bin: Option<PathBuf>,
}

impl FirecrackerBinaries {
    /// Resolve `kata-provider-firecracker`, static musl `kata-vm-init`, and optional
    /// static musl `kata-toolhost` + `kata-harness` from explicit overrides,
    /// environment variables, or sibling/target paths. Refuses fail-closed if
    /// provider or guest init is missing.
    pub fn resolve(
        provider_override: Option<PathBuf>,
        init_override: Option<PathBuf>,
        toolhost_override: Option<PathBuf>,
        harness_override: Option<PathBuf>,
    ) -> KataResult<Self> {
        let provider_bin = resolve_required_bin(
            "kata-provider-firecracker",
            provider_override,
            ENV_FIRECRACKER_PROVIDER_BIN,
            false,
        )?;
        let guest_init_bin = resolve_required_bin(
            "kata-vm-init",
            init_override,
            ENV_FIRECRACKER_INIT_BIN,
            true,
        )?;
        let toolhost_bin = resolve_optional_bin(
            "kata-toolhost",
            toolhost_override,
            ENV_FIRECRACKER_TOOLHOST_BIN,
            true,
        );
        let harness_bin = resolve_optional_bin(
            "kata-harness",
            harness_override,
            ENV_FIRECRACKER_HARNESS_BIN,
            true,
        )
        .or_else(|| {
            toolhost_bin
                .as_deref()
                .and_then(Path::parent)
                .map(|dir| dir.join("kata-harness"))
                .filter(|cand| cand.is_file())
        });
        Ok(Self {
            provider_bin,
            guest_init_bin,
            toolhost_bin,
            harness_bin,
        })
    }
}

fn resolve_required_bin(
    name: &str,
    explicit: Option<PathBuf>,
    env_var: &str,
    prefer_musl: bool,
) -> KataResult<PathBuf> {
    if let Some(p) = resolve_optional_bin(name, explicit, env_var, prefer_musl) {
        return Ok(p);
    }
    Err(KataError::Validation(format!(
        "firecracker_binary_missing: required binary `{name}` was not found (set `{env_var}` \
         or install `{name}` beside `kata-worker`)"
    )))
}

fn resolve_optional_bin(
    name: &str,
    explicit: Option<PathBuf>,
    env_var: &str,
    prefer_musl: bool,
) -> Option<PathBuf> {
    if let Some(path) = explicit
        && path.is_file()
    {
        return Some(path);
    }
    if let Ok(raw) = std::env::var(env_var) {
        let p = PathBuf::from(raw.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        if prefer_musl {
            // In cargo builds (`target/debug/kata-worker` or `target/release/kata-worker`),
            // ALWAYS prefer the static musl guest binary under
            // `target/x86_64-unknown-linux-musl/<profile>/` over any dynamically-linked
            // host glibc binary sitting beside `kata-worker`.
            if let Some(target_dir) = dir.parent() {
                let own_profile = dir.file_name().and_then(|s| s.to_str());
                let profiles: [&str; 2] = match own_profile {
                    Some("release") => ["release", "debug"],
                    _ => ["debug", "release"],
                };
                for profile in profiles {
                    let cand = target_dir
                        .join("x86_64-unknown-linux-musl")
                        .join(profile)
                        .join(name);
                    if cand.is_file() {
                        return Some(cand);
                    }
                }
            }
        }
        let sibling = dir.join(name);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    None
}

/// Prebuilt read-only `/nix/store` EROFS image source for Firecracker v2
/// split-drive execution (`/dev/vdb` mounted at `/nix/store`).
///
/// When attached to [`FirecrackerStageDriver`], `kata-node` bypasses local
/// `mkfs.erofs` packing and attaches a verified deterministic EROFS image
/// directly — either from a local `nix build -f nix/erofs-envs.nix` output or
/// fetched on demand by SHA-256 from the Content Plane (Topology A Local CAS or
/// Topology B Cloudflare R2) into [`NodeContentCache`].
#[derive(Clone)]
pub enum FirecrackerEnvErofs {
    /// Local prebuilt `env.erofs` paired with its `nix/mk-erofs-env.nix` manifest.
    LocalManifest {
        erofs_path: PathBuf,
        manifest: ErofsEnvManifest,
    },
    /// Content-addressed `env.erofs` stored in the Content Plane (Local CAS or
    /// Cloudflare R2) under `manifest.sha256` and cached on local NVMe via
    /// [`NodeContentCache`].
    ContentPlane {
        plane: Arc<dyn ContentPlane>,
        cache: Arc<NodeContentCache>,
        manifest: ErofsEnvManifest,
    },
}

impl std::fmt::Debug for FirecrackerEnvErofs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalManifest {
                erofs_path,
                manifest,
            } => f
                .debug_struct("LocalManifest")
                .field("erofs_path", erofs_path)
                .field("label", &manifest.label)
                .field("sha256", &manifest.sha256)
                .finish(),
            Self::ContentPlane { manifest, .. } => f
                .debug_struct("ContentPlane")
                .field("label", &manifest.label)
                .field("sha256", &manifest.sha256)
                .finish(),
        }
    }
}

/// RAII pin guard keeping a ContentPlane-fetched EROFS blob pinned in
/// [`NodeContentCache`] for the entire lifetime of a running Firecracker VM.
pub struct EnvCachePinGuard {
    cache: Arc<NodeContentCache>,
    attempt_id: String,
}

impl Drop for EnvCachePinGuard {
    fn drop(&mut self) {
        self.cache.unpin_attempt(&self.attempt_id);
    }
}

/// Verified host-local EROFS image + guest shim metadata ready to place into
/// [`FirecrackerVmPlan`].
pub struct ResolvedEnvErofs {
    pub erofs_path: PathBuf,
    pub sha256: String,
    pub path_prepend: Vec<String>,
    pub sh_path: Option<String>,
    pub busybox_path: Option<String>,
    pub env_path: Option<String>,
    pub ssl_cert_file: Option<String>,
    pin: Option<EnvCachePinGuard>,
}

impl ResolvedEnvErofs {
    /// Take ownership of the live-attempt NVMe cache pin guard.
    #[must_use]
    pub fn take_pin(&mut self) -> Option<EnvCachePinGuard> {
        self.pin.take()
    }
}

impl FirecrackerEnvErofs {
    /// Resolve (or fetch from Content Plane / R2 and cache on NVMe) the
    /// verified read-only `/nix/store` EROFS image for `attempt_id`.
    pub async fn resolve(&self, attempt_id: &str) -> KataResult<ResolvedEnvErofs> {
        match self {
            Self::LocalManifest {
                erofs_path,
                manifest,
            } => {
                if !erofs_path.is_file() {
                    return Err(KataError::Validation(format!(
                        "firecracker_env_erofs_missing: local EROFS image `{}` not found",
                        erofs_path.display()
                    )));
                }
                Ok(ResolvedEnvErofs {
                    erofs_path: erofs_path.clone(),
                    sha256: manifest.sha256.clone(),
                    path_prepend: manifest.path_prepend.clone(),
                    sh_path: manifest.sh_path.clone(),
                    busybox_path: manifest.busybox_path.clone(),
                    env_path: manifest.env_path.clone(),
                    ssl_cert_file: manifest.ssl_cert_file.clone(),
                    pin: None,
                })
            }
            Self::ContentPlane {
                plane,
                cache,
                manifest,
            } => {
                let addr_str = if manifest.sha256.contains('.') {
                    manifest.sha256.clone()
                } else {
                    format!("{}.sha256", manifest.sha256)
                };
                let addr = CasAddress::from_str(&addr_str).map_err(|e| {
                    KataError::Validation(format!(
                        "firecracker_env_erofs_invalid_sha256: `{}`: {e}",
                        manifest.sha256
                    ))
                })?;
                let pin_key = format!("fc-env-{attempt_id}");
                let local_path = if let Ok(Some(path)) = cache.verified_blob_path(addr) {
                    path
                } else {
                    let bytes = plane.get_bytes(attempt_id, addr).await.map_err(|e| {
                        KataError::Internal(format!(
                            "firecracker_env_erofs_fetch_failed: fetch {} ({}) from content plane: {e}",
                            manifest.label, manifest.sha256
                        ))
                    })?;
                    cache.put(addr, &bytes).map_err(|e| {
                        KataError::Internal(format!(
                            "firecracker_env_erofs_cache_put_failed: cache {} ({}): {e}",
                            manifest.label, manifest.sha256
                        ))
                    })?;
                    cache.blob_path(&addr)
                };
                cache.pin_attempt(pin_key.clone(), &[addr]);
                Ok(ResolvedEnvErofs {
                    erofs_path: local_path,
                    sha256: manifest.sha256.clone(),
                    path_prepend: manifest.path_prepend.clone(),
                    sh_path: manifest.sh_path.clone(),
                    busybox_path: manifest.busybox_path.clone(),
                    env_path: manifest.env_path.clone(),
                    ssl_cert_file: manifest.ssl_cert_file.clone(),
                    pin: Some(EnvCachePinGuard {
                        cache: Arc::clone(cache),
                        attempt_id: pin_key,
                    }),
                })
            }
        }
    }
}

/// Report returned by [`publish_erofs_env`] after verifying and publishing a
/// deterministic Nix-built `env.erofs` image into a [`ContentPlane`] (Cloudflare
/// R2 or Local CAS).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ErofsPublishReport {
    pub label: String,
    pub system: String,
    pub sha256: String,
    pub cas_address: String,
    pub cas_key: String,
    pub size_bytes: u64,
    pub closure_count: usize,
    pub backend: String,
    pub already_present: bool,
}

/// Resolve `(manifest_path, erofs_path)` from either a Nix build output
/// directory (`$out` containing `manifest.json` and `env.erofs`) or a direct
/// `manifest.json` path (with optional explicit `erofs_override`).
pub fn resolve_erofs_manifest_paths(
    manifest_or_dir: &Path,
    erofs_override: Option<&Path>,
) -> KataResult<(PathBuf, PathBuf)> {
    let manifest_path = if manifest_or_dir.is_dir() {
        manifest_or_dir.join("manifest.json")
    } else {
        manifest_or_dir.to_path_buf()
    };
    if !manifest_path.is_file() {
        return Err(KataError::Validation(format!(
            "erofs_manifest_missing: `{}` is not a file",
            manifest_path.display()
        )));
    }
    let erofs_path = match erofs_override {
        Some(p) => p.to_path_buf(),
        None => manifest_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("env.erofs"),
    };
    Ok((manifest_path, erofs_path))
}

/// Streaming SHA-256 hex digest of a local file (64 KiB heap buffer).
pub fn sha256_file_hex(path: &Path) -> KataResult<String> {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;

    let mut file = fs::File::open(path).map_err(|e| {
        KataError::Validation(format!("open `{}` for SHA-256: {e}", path.display()))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            KataError::Internal(format!("read `{}` for SHA-256: {e}", path.display()))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verify a local `env.erofs` against its `manifest.json` and publish it
/// idempotently into `plane` (Local CAS or Cloudflare R2) under its SHA-256
/// `CasAddress`. Skips re-uploading if `plane.head(addr)` confirms the exact
/// object is already stored.
pub async fn publish_erofs_env(
    manifest_or_dir: &Path,
    erofs_override: Option<&Path>,
    plane: &dyn ContentPlane,
    backend_label: &str,
    attempt_id: &str,
) -> KataResult<ErofsPublishReport> {
    let (manifest_path, erofs_path) =
        resolve_erofs_manifest_paths(manifest_or_dir, erofs_override)?;
    let manifest = ErofsEnvManifest::from_file(&manifest_path)
        .map_err(|e| KataError::Validation(format!("invalid EROFS manifest: {e}")))?;
    if !erofs_path.is_file() {
        return Err(KataError::Validation(format!(
            "erofs_image_missing: `{}` not found (pass --erofs if stored separately)",
            erofs_path.display()
        )));
    }
    let actual_sha = sha256_file_hex(&erofs_path)?;
    if actual_sha != manifest.sha256 {
        return Err(KataError::Validation(format!(
            "erofs_digest_mismatch: `{}` sha256={actual_sha} != manifest {}",
            erofs_path.display(),
            manifest.sha256
        )));
    }
    let meta = fs::metadata(&erofs_path)
        .map_err(|e| KataError::Internal(format!("stat `{}`: {e}", erofs_path.display())))?;
    let size_bytes = meta.len();
    if manifest.size_bytes != 0 && size_bytes != manifest.size_bytes {
        return Err(KataError::Validation(format!(
            "erofs_size_mismatch: `{}` size={size_bytes} != manifest {}",
            erofs_path.display(),
            manifest.size_bytes
        )));
    }

    let cas_addr_str = format!("{}.sha256", manifest.sha256);
    let addr = CasAddress::from_str(&cas_addr_str)
        .map_err(|e| KataError::Validation(format!("invalid CasAddress `{cas_addr_str}`: {e}")))?;
    let cas_key = kata_content_contract::cas_object_key(&addr);

    if let Some(existing) = plane
        .head(addr)
        .await
        .map_err(|e| KataError::Internal(format!("content plane head `{cas_addr_str}`: {e}")))?
        && existing.size_bytes == size_bytes
    {
        return Ok(ErofsPublishReport {
            label: manifest.label,
            system: manifest.system,
            sha256: manifest.sha256,
            cas_address: cas_addr_str,
            cas_key,
            size_bytes,
            closure_count: manifest.closure_count,
            backend: backend_label.to_owned(),
            already_present: true,
        });
    }

    let bytes = fs::read(&erofs_path)
        .map_err(|e| KataError::Internal(format!("read `{}`: {e}", erofs_path.display())))?;
    let receipt = plane
        .put_bytes(attempt_id, addr, bytes)
        .await
        .map_err(|e| KataError::Internal(format!("content plane put `{cas_addr_str}`: {e}")))?;

    Ok(ErofsPublishReport {
        label: manifest.label,
        system: manifest.system,
        sha256: manifest.sha256,
        cas_address: cas_addr_str,
        cas_key,
        size_bytes,
        closure_count: manifest.closure_count,
        backend: receipt.backend().to_owned(),
        already_present: false,
    })
}

/// Telemetry captured for the most recently completed Firecracker stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirecrackerStageTelemetry {
    pub restored_from_snapshot: bool,
    pub snapshot_captured: bool,
    pub snapshot_key: Option<String>,
    pub snapshot_load_us: Option<u64>,
    pub vmm_ready_us: Option<u64>,
}

type PendingR2PublishHandles =
    Arc<tokio::sync::Mutex<Vec<tokio::task::JoinHandle<Result<(), String>>>>>;

/// Production Firecracker microVM driver implementing [`CapsuleDriver`].
#[derive(Clone)]
pub struct FirecrackerStageDriver {
    basis: FirecrackerMeasuredBasis,
    binaries: FirecrackerBinaries,
    worker_state: PathBuf,
    erofs_cache_dir_override: Option<PathBuf>,
    boot_args: String,
    env_erofs: Option<FirecrackerEnvErofs>,
    jailer: Option<FirecrackerJailerConfig>,
    warm_snapshots: Option<WarmSnapshotStore>,
    /// Optional worker-owned backing store for per-capsule `BuildCacheProxy`
    /// listeners relayed over `virtio-vsock` port `5003` (ADR 0006 + ADR 0007).
    build_cache_store: Option<Arc<dyn BuildCacheStore>>,
    /// Optional cross-node Cloudflare R2 warm snapshot synchronizer.
    r2_snapshot_sync: Option<Arc<R2WarmSnapshotSync>>,
    /// Optional cross-node Cloudflare R2 EROFS environment index.
    r2_erofs_index: Option<Arc<R2ErofsEnvIndex>>,
    /// Background R2 warm snapshot publish tasks spawned after local capture.
    pending_r2_publishes: PendingR2PublishHandles,
    /// Last completed stage's build-cache proxy metrics snapshot (when active).
    last_build_cache_metrics: Arc<std::sync::Mutex<Option<BuildCacheMetricsSnapshot>>>,
    /// Last completed stage's warm-snapshot & VMM readiness telemetry.
    last_stage_telemetry: Arc<std::sync::Mutex<Option<FirecrackerStageTelemetry>>>,
    /// The node's live `CLOCK_BOOTTIME` lease deadlines (ADR 0003 §4), bound once a
    /// remote node session's welcome is verified; unbound on a co-located worker.
    lease_deadlines: Arc<std::sync::OnceLock<tokio::sync::watch::Receiver<u64>>>,
}

impl std::fmt::Debug for FirecrackerStageDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirecrackerStageDriver")
            .field("worker_state", &self.worker_state)
            .field("env_erofs", &self.env_erofs)
            .field("jailer", &self.jailer)
            .field("warm_snapshots", &self.warm_snapshots)
            .field(
                "build_cache_backend",
                &self.build_cache_store.as_ref().map(|s| s.backend_name()),
            )
            .field("r2_snapshot_sync", &self.r2_snapshot_sync.is_some())
            .field("r2_erofs_index", &self.r2_erofs_index.is_some())
            .finish_non_exhaustive()
    }
}

impl FirecrackerStageDriver {
    /// Certify `/dev/kvm` and all pinned Firecracker/kernel/init artifacts and
    /// construct a ready microVM driver rooted at `worker_state`.
    pub fn certify_and_new(
        worker_state: PathBuf,
        binaries: FirecrackerBinaries,
    ) -> KataResult<Self> {
        let basis = certify_firecracker(&binaries.guest_init_bin, None)?;
        let boot_args = FirecrackerPin::embedded().kernel().boot_args().to_owned();
        Ok(Self {
            basis,
            binaries,
            worker_state,
            erofs_cache_dir_override: None,
            boot_args,
            env_erofs: None,
            jailer: None,
            warm_snapshots: None,
            build_cache_store: None,
            r2_snapshot_sync: None,
            r2_erofs_index: None,
            pending_r2_publishes: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            last_build_cache_metrics: Arc::new(std::sync::Mutex::new(None)),
            last_stage_telemetry: Arc::new(std::sync::Mutex::new(None)),
            lease_deadlines: Arc::default(),
        })
    }

    /// Bind the node's live lease deadlines. The first binding wins.
    pub fn bind_lease_deadlines(&self, rx: tokio::sync::watch::Receiver<u64>) {
        if self.lease_deadlines.set(rx).is_err() {
            tracing::warn!(
                "firecracker stage driver: lease deadlines were already bound; keeping the \
                 first binding"
            );
        }
    }

    /// The pre-assignment lease gate, the OCI driver's: refuse a node lease that has
    /// already lapsed, and return the deadline to stamp on `Assign` — the node's
    /// current one clamped to the stage's own wall-clock bound — with the receiver
    /// the lease pump forwards renewals from.
    fn lease_gate(
        &self,
        wall_deadline_ns: Option<u64>,
    ) -> Result<(Option<u64>, Option<tokio::sync::watch::Receiver<u64>>), OciDriveRefusal> {
        if crate::oci_cgroup::process_active_capsule_cgroups().is_disconnected_frozen() {
            return Err(OciDriveRefusal::LeaseExpired {
                deadline_ns: 0,
                now_ns: kata_node_session::boottime_ns(),
            });
        }
        let Some(mut rx) = self.lease_deadlines.get().cloned() else {
            return Ok((wall_deadline_ns, None));
        };
        let deadline_ns = *rx.borrow_and_update();
        let now_ns = kata_node_session::boottime_ns();
        if now_ns >= deadline_ns {
            return Err(OciDriveRefusal::LeaseExpired {
                deadline_ns,
                now_ns,
            });
        }
        Ok((Some(clamp_lease(deadline_ns, wall_deadline_ns)), Some(rx)))
    }

    /// Attach a prebuilt or ContentPlane/R2-cached read-only `/nix/store` EROFS
    /// environment image (`/dev/vdb`) so attempts skip local `mkfs.erofs`.
    #[must_use]
    pub fn with_env_erofs(mut self, env_erofs: FirecrackerEnvErofs) -> Self {
        self.env_erofs = Some(env_erofs);
        self
    }

    /// Override the local NVMe directory caching runtime & environment EROFS images
    /// (useful on mixed-use Linux servers to place caches on a dedicated SSD).
    #[must_use]
    pub fn with_erofs_cache_dir(mut self, dir: PathBuf) -> Self {
        self.erofs_cache_dir_override = Some(dir);
        self
    }

    /// Enable optional Firecracker `jailer` confinement (`--mode system` KVM nodes,
    /// ADR 0006 §1), validating the configuration and host privileges fail-closed.
    pub fn with_jailer(mut self, jailer: FirecrackerJailerConfig) -> KataResult<Self> {
        jailer.validate()?;
        jailer.validate_current_process_privileges()?;
        self.jailer = Some(jailer);
        Ok(self)
    }

    /// Optional Firecracker `jailer` configuration active on this driver.
    #[must_use]
    pub const fn jailer(&self) -> Option<&FirecrackerJailerConfig> {
        self.jailer.as_ref()
    }

    /// Attach a digest-pinned [`WarmSnapshotStore`] for fast clone restores
    /// (ADR 0006 §7).
    #[must_use]
    pub fn with_warm_snapshots(mut self, store: WarmSnapshotStore) -> Self {
        self.warm_snapshots = Some(store);
        self
    }

    /// Open and attach a [`WarmSnapshotStore`] rooted at `<worker_state>/fc-snapshots`.
    pub fn with_default_warm_snapshots(mut self, config: WarmSnapshotConfig) -> KataResult<Self> {
        let store = WarmSnapshotStore::open(self.worker_state.join("fc-snapshots"), config)?;
        self.warm_snapshots = Some(store);
        Ok(self)
    }

    /// Active [`WarmSnapshotStore`], if warm snapshots are enabled on this driver.
    #[must_use]
    pub const fn warm_snapshots(&self) -> Option<&WarmSnapshotStore> {
        self.warm_snapshots.as_ref()
    }

    /// Attach a worker-owned [`BuildCacheStore`] so shell capsules declaring
    /// `build_cache(...)` receive a per-capsule `BuildCacheProxy` relayed over
    /// `virtio-vsock` port `5003` (ADR 0006 + ADR 0007).
    #[must_use]
    pub fn with_build_cache_store(mut self, store: Arc<dyn BuildCacheStore>) -> Self {
        self.build_cache_store = Some(store);
        self
    }

    /// Attach a cross-node Cloudflare R2 warm snapshot synchronizer
    /// (`fc-snapshots/v2/<key_hex>/`, ADR 0006 §7).
    #[must_use]
    pub fn with_r2_snapshot_sync(mut self, sync: Arc<R2WarmSnapshotSync>) -> Self {
        self.r2_snapshot_sync = Some(sync);
        self
    }

    /// Attach a cross-node Cloudflare R2 EROFS environment index
    /// (`fc-envs/v1/<environment_id>.json`, ADR 0006 §7).
    #[must_use]
    pub fn with_r2_erofs_index(mut self, index: Arc<R2ErofsEnvIndex>) -> Self {
        self.r2_erofs_index = Some(index);
        self
    }

    /// Await all background R2 warm snapshot publish tasks spawned by this driver,
    /// returning the first error if any upload failed or panicked.
    pub async fn flush_r2_publishes(&self) -> Result<(), String> {
        let handles = {
            let mut guard = self.pending_r2_publishes.lock().await;
            std::mem::take(&mut *guard)
        };
        let mut first_err: Option<String> = None;
        for handle in handles {
            match handle.await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
                Err(join_err) => {
                    if first_err.is_none() {
                        first_err = Some(format!("R2 publish task panicked: {join_err}"));
                    }
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Snapshot of the most recently completed stage's build-cache proxy metrics.
    #[must_use]
    pub fn last_build_cache_metrics(&self) -> Option<BuildCacheMetricsSnapshot> {
        self.last_build_cache_metrics.lock().ok().and_then(|g| *g)
    }

    /// Snapshot of the most recently completed stage's warm-snapshot & VMM timing telemetry.
    #[must_use]
    pub fn last_stage_telemetry(&self) -> Option<FirecrackerStageTelemetry> {
        self.last_stage_telemetry
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    /// If `r2_erofs_index` is configured and `plan.env_erofs_path` is unset,
    /// fetch and validate `fc-envs/v1/<environment_id>.json` (verifying target
    /// system, exact `closure_store_paths`, and clean `/nix/store/...` shim
    /// paths BEFORE downloading any blob), hydrate `env.erofs` locally, and
    /// populate `plan.env_erofs_path`, `plan.env_erofs_sha256`, and guest shims
    /// so nodes without local `/nix/store` closures derive the exact same
    /// `WarmSnapshotKey` and boot cleanly.
    async fn try_hydrate_plan_from_r2_erofs(&self, plan: &mut FirecrackerVmPlan) {
        if plan.env_erofs_path.is_some() {
            return;
        }
        let Some(ref erofs_idx) = self.r2_erofs_index else {
            return;
        };
        let manifest = match erofs_idx.fetch_manifest(&plan.environment_id).await {
            Ok(Some(m)) => m,
            Ok(None) => return,
            Err(err) => {
                tracing::warn!(
                    environment_id = %plan.environment_id,
                    %err,
                    "failed to fetch R2 EROFS manifest; falling back to local closure build"
                );
                return;
            }
        };
        if let Err(err) = validate_fetched_erofs_manifest(plan, &manifest) {
            tracing::warn!(
                environment_id = %plan.environment_id,
                %err,
                "refusing mismatched R2 EROFS manifest fail-closed; falling back to local build"
            );
            return;
        }
        let env_dst = local_env_erofs_cache_path(
            Path::new(&plan.env_cache_dir),
            &plan.environment_id,
            &plan.closure_store_paths,
        );
        match erofs_idx.fetch_erofs_to_file(&manifest, &env_dst).await {
            Ok(Some(erofs_path)) => {
                let fetched = FetchedErofsEnv {
                    erofs_path,
                    manifest,
                    from_r2: true,
                };
                if let Err(err) = apply_verified_fetched_erofs_to_plan(plan, &fetched) {
                    tracing::warn!(
                        environment_id = %plan.environment_id,
                        %err,
                        "refusing hydrated R2 EROFS image fail-closed"
                    );
                }
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(
                    environment_id = %plan.environment_id,
                    %err,
                    "failed to hydrate R2 EROFS image; falling back to local closure build"
                );
            }
        }
    }

    /// Resolve a verified [`PinnedWarmSnapshot`] for `plan` following the
    /// cross-node lookup hierarchy:
    /// 1. Local `WarmSnapshotStore` hit (SHA-256 + `host_cpu_compat` verified),
    /// 2. Cloudflare R2 `fc-snapshots/v2/<key_hex>/` hit + atomic local commit,
    /// 3. Cold warm-snapshot capture (when `capture_on_miss` is enabled) +
    ///    asynchronous R2 publish (`vmstate.bin` -> `mem.bin.zst` -> `manifest.json` LAST).
    ///
    /// Falls back fail-closed to `None` (cold boot) on any mismatch, corruption,
    /// or unsupported mode (such as `jailer`).
    async fn resolve_warm_snapshot_for_plan(
        &self,
        plan: &FirecrackerVmPlan,
        capture_spool_dir: &Path,
    ) -> Option<(PinnedWarmSnapshot, bool)> {
        if self.jailer.is_some() {
            return None;
        }
        let store = self.warm_snapshots.as_ref()?;
        let executor_term = match firecracker_executor_term(&self.basis) {
            Ok(term) => term,
            Err(err) => {
                tracing::warn!(%err, "firecracker warm snapshot: cannot derive executor term; falling back to cold boot");
                return None;
            }
        };

        // Ensure deterministic local EROFS drives exist BEFORE key derivation so
        // a brand-new node with an empty local cache can hit R2 on turn 1.
        let mut lookup = derive_plan_snapshot_lookup(&self.basis, &executor_term, plan);
        if lookup.is_none() && (self.r2_snapshot_sync.is_some() || store.config().capture_on_miss) {
            let basis_c = self.basis.clone();
            let plan_c = plan.clone();
            let _ =
                tokio::task::spawn_blocking(move || ensure_local_erofs_for_plan(&basis_c, &plan_c))
                    .await;
            lookup = derive_plan_snapshot_lookup(&self.basis, &executor_term, plan);
        }

        if let Some((inputs, rootfs_path, env_path)) = lookup {
            // 1. Local hit (SHA-256 + host_cpu_compat verified).
            let store_c = store.clone();
            let inputs_c = inputs.clone();
            let rootfs_c = rootfs_path.clone();
            let env_c = env_path.clone();
            let local_res = tokio::task::spawn_blocking(move || {
                store_c.acquire_verified_for_drives(&inputs_c, &rootfs_c, &env_c)
            })
            .await;
            match local_res {
                Ok(Ok(Some(pinned))) => return Some((pinned, false)),
                Ok(Ok(None)) => {}
                Ok(Err(refusal)) => {
                    tracing::warn!(
                        %refusal,
                        "firecracker warm snapshot refused fail-closed; falling back to cold boot"
                    );
                    return None;
                }
                Err(err) => {
                    tracing::warn!(%err, "firecracker warm snapshot local lookup task failed");
                    return None;
                }
            }

            // 2. Cross-node R2 hit + verify + atomic commit locally.
            if let Some(ref r2) = self.r2_snapshot_sync {
                match store
                    .fetch_from_r2(r2, &inputs, &rootfs_path, &env_path)
                    .await
                {
                    Ok(Some(pinned)) => {
                        tracing::info!(
                            snapshot_key = %pinned.key(),
                            "firecracker warm snapshot hydrated from R2 and committed locally"
                        );
                        return Some((pinned, false));
                    }
                    Ok(None) => {}
                    Err(refusal) => {
                        tracing::warn!(
                            %refusal,
                            "firecracker R2 warm snapshot refused fail-closed; falling back to cold boot"
                        );
                        return None;
                    }
                }
            }
        }

        // 3. Cold warm-snapshot capture (strictly pre-assignment idle: ZERO
        //    build_cache_socket and ZERO egress_allow!) + async R2 publish.
        if store.config().capture_on_miss {
            let mut cap_plan = plan.clone();
            cap_plan.vm_id = format!("{}-cap", plan.vm_id);
            cap_plan.build_cache_socket = None;
            cap_plan.egress_allow = Vec::new();
            let store_c = store.clone();
            let provider_bin = self.binaries.provider_bin.clone();
            let basis_c = self.basis.clone();
            let spool_c = capture_spool_dir.to_path_buf();
            let cap_res = tokio::task::spawn_blocking(move || {
                capture_warm_snapshot_for_plan(
                    &store_c,
                    &provider_bin,
                    &basis_c,
                    &executor_term,
                    cap_plan,
                    &spool_c,
                )
            })
            .await;
            match cap_res {
                Ok(Ok((pinned, _))) => {
                    if self.r2_snapshot_sync.is_some() || self.r2_erofs_index.is_some() {
                        let r2_snap = self.r2_snapshot_sync.clone();
                        let r2_erofs = self.r2_erofs_index.clone();
                        let publish_pin = pinned.re_pin();
                        let key_hex = publish_pin.key().as_hex();
                        let snap_dir = publish_pin.snapshot_dir();
                        let env_id = plan.environment_id.clone();
                        let env_erofs_local = if plan.env_erofs_path.is_none() {
                            Some(local_env_erofs_cache_path(
                                Path::new(&plan.env_cache_dir),
                                &plan.environment_id,
                                &plan.closure_store_paths,
                            ))
                        } else {
                            None
                        };
                        let env_manifest_opt = env_erofs_local.as_ref().and_then(|p| {
                            let size_bytes = fs::metadata(p).ok()?.len();
                            let inputs = &pinned.manifest().inputs;
                            Some(ErofsEnvManifest {
                                schema: 1,
                                label: env_id.clone(),
                                system: format!("{}-linux", std::env::consts::ARCH),
                                sha256: inputs.env_erofs_sha256.clone(),
                                size_bytes,
                                roots: plan.closure_store_paths.clone(),
                                path_prepend: plan.path_prepend.clone(),
                                closure_count: plan.closure_store_paths.len(),
                                closure_store_paths: plan.closure_store_paths.clone(),
                                busybox_path: inputs.busybox_path.clone(),
                                sh_path: inputs.sh_path.clone(),
                                env_path: inputs.env_path.clone(),
                                ssl_cert_file: inputs.ssl_cert_file.clone(),
                            })
                        });
                        let handle = tokio::spawn(async move {
                            // Keep `publish_pin` alive across the entire streamed upload so LRU
                            // eviction cannot delete `snap_dir` mid-PUT.
                            let _pin_guard = publish_pin;
                            let mut err_msg: Option<String> = None;
                            if let (Some(erofs_idx), Some(env_path), Some(env_manifest)) =
                                (r2_erofs, env_erofs_local, env_manifest_opt)
                            {
                                match erofs_idx
                                    .fetch_or_publish(
                                        &env_id,
                                        &env_path,
                                        Some((&env_path, &env_manifest)),
                                    )
                                    .await
                                {
                                    Ok(res) => tracing::info!(
                                        environment_id = %env_id,
                                        action = ?res,
                                        "firecracker env.erofs synced to R2 index"
                                    ),
                                    Err(err) => {
                                        tracing::warn!(
                                            environment_id = %env_id,
                                            %err,
                                            "firecracker env.erofs R2 publish failed"
                                        );
                                        err_msg = Some(format!(
                                            "firecracker env.erofs R2 publish failed: {err}"
                                        ));
                                    }
                                }
                            }
                            if let Some(r2) = r2_snap {
                                match r2.publish_from_store(&key_hex, &snap_dir).await {
                                    Ok(published) => tracing::info!(
                                        snapshot_key = %key_hex,
                                        published,
                                        "firecracker warm snapshot published to R2"
                                    ),
                                    Err(err) => {
                                        tracing::warn!(
                                            snapshot_key = %key_hex,
                                            %err,
                                            "firecracker warm snapshot R2 publish failed"
                                        );
                                        if err_msg.is_none() {
                                            err_msg = Some(format!(
                                                "firecracker warm snapshot R2 publish failed: {err}"
                                            ));
                                        }
                                    }
                                }
                            }
                            match err_msg {
                                Some(err) => Err(err),
                                None => Ok(()),
                            }
                        });
                        {
                            let mut pending = self.pending_r2_publishes.lock().await;
                            pending.retain(|h| !h.is_finished());
                            pending.push(handle);
                        }
                    }
                    return Some((pinned, true));
                }
                Ok(Err(err)) => {
                    tracing::warn!(
                        %err,
                        "firecracker warm snapshot capture failed; falling back to cold boot"
                    );
                }
                Err(err) => {
                    tracing::warn!(%err, "firecracker warm snapshot capture task panicked");
                }
            }
        }
        None
    }

    #[must_use]
    pub const fn measured_basis(&self) -> &FirecrackerMeasuredBasis {
        &self.basis
    }

    #[must_use]
    pub fn attempt_root(&self, attempt_tag: &str) -> PathBuf {
        self.worker_state.join("attempts").join(attempt_tag)
    }

    fn erofs_cache_dir(&self) -> PathBuf {
        self.erofs_cache_dir_override
            .clone()
            .unwrap_or_else(|| self.worker_state.join("firecracker-erofs-cache"))
    }

    fn describe(&self) -> String {
        let jailer_desc = match &self.jailer {
            Some(j) => format!(", jailer=uid:{}/gid:{}", j.uid, j.gid),
            None => String::new(),
        };
        format!(
            "Firecracker microVM (vmm={}, kernel={}, kvm_api={}, init={}..{jailer_desc})",
            self.basis.firecracker.store_path,
            self.basis.kernel.store_path,
            self.basis.kvm_api_version,
            &self.basis.guest_init_sha256[..12.min(self.basis.guest_init_sha256.len())]
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_plan(
        &self,
        attempt_tag: &str,
        request: &OciStageRequest<'_>,
        work_dir: &Path,
        out_dir: &Path,
        state_root: &Path,
        cgroup_parent: Option<String>,
        resolved_env: Option<&ResolvedEnvErofs>,
        mode: VmStageMode,
    ) -> FirecrackerVmPlan {
        let budgets = request.capsule.budgets();
        let mem_mib_u64 = (budgets.memory_bytes / (1024 * 1024)).clamp(128, 16384);
        let mem_size_mib = u32::try_from(mem_mib_u64).unwrap_or(512);
        let work_tmpfs_mib = (mem_size_mib / 2).clamp(64, 4096);
        let (
            closure_store_paths,
            path_prepend,
            env_erofs_path,
            env_erofs_sha256,
            sh_path,
            busybox_path,
            env_path,
            ssl_cert_file,
        ) = if let Some(env_img) = resolved_env {
            (
                Vec::new(),
                env_img.path_prepend.clone(),
                Some(env_img.erofs_path.to_string_lossy().into_owned()),
                Some(env_img.sha256.clone()),
                env_img.sh_path.clone(),
                env_img.busybox_path.clone(),
                env_img.env_path.clone(),
                env_img.ssl_cert_file.clone(),
            )
        } else {
            let closure_store_paths = request
                .environment
                .closure()
                .iter()
                .map(|entry| entry.store_path.as_str().to_owned())
                .collect();
            let path_prepend = request
                .environment
                .path_prepend()
                .iter()
                .map(|p| p.as_str().to_owned())
                .collect();
            (
                closure_store_paths,
                path_prepend,
                None,
                None,
                None,
                None,
                None,
                None,
            )
        };
        let egress_allow = match request.capsule.network() {
            CapsuleNetwork::Offline => Vec::new(),
            CapsuleNetwork::Egress { allowlist } => allowlist
                .iter()
                .map(|auth| format!("{}:{}", auth.host(), auth.port()))
                .collect(),
        };
        let environment_id = hex::encode(request.capsule.environment().0.as_bytes());
        let toolhost_path = match &mode {
            VmStageMode::AgentToolhost { .. } => self
                .binaries
                .toolhost_bin
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            VmStageMode::Shell { .. } => None,
        };
        let harness_path = match &mode {
            VmStageMode::AgentToolhost { .. } => self
                .binaries
                .harness_bin
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            VmStageMode::Shell { .. } => None,
        };

        FirecrackerVmPlan {
            vm_id: sanitize_vm_id(attempt_tag),
            vcpu_count: 1,
            mem_size_mib,
            work_tmpfs_mib,
            environment_id,
            closure_store_paths,
            env_erofs_path,
            env_erofs_sha256,
            sh_path,
            busybox_path,
            env_path,
            ssl_cert_file,
            path_prepend,
            guest_init_path: self.binaries.guest_init_bin.to_string_lossy().into_owned(),
            toolhost_path,
            harness_path,
            env_cache_dir: self.erofs_cache_dir().to_string_lossy().into_owned(),
            work_dir: work_dir.to_string_lossy().into_owned(),
            out_dir: Some(out_dir.to_string_lossy().into_owned()),
            work_max_bytes: budgets.work_delta_bytes.max(16 * 1024 * 1024),
            work_max_entries: u64::from(budgets.work_delta_entries.max(4096)),
            state_root: state_root.to_string_lossy().into_owned(),
            cgroup_parent,
            boot_args: self.boot_args.clone(),
            egress_allow,
            build_cache_socket: None,
            measured_basis: self.basis.clone(),
            snapshot: None,
            mode,
        }
    }
}

/// Spawn `kata-provider-firecracker` and await `Accepted`. If `plan.snapshot`
/// is `Some` (warm restore) and the provider refuses before `Accepted` (e.g.
/// `snapshot_load_failed`, `snapshot_vsock_connect_failed`, or
/// `guest_configure_failed`), drop the pin, invalidate the broken key in
/// `warm_snapshots` so it can never poison subsequent stages, and fall back
/// cleanly to a fresh cold boot.
#[allow(clippy::too_many_arguments)]
fn launch_provider_with_snapshot_fallback(
    provider_bin: &Path,
    basis: FirecrackerMeasuredBasis,
    jailer: Option<&FirecrackerJailerConfig>,
    warm_snapshots: Option<&WarmSnapshotStore>,
    mut snapshot_pin: Option<PinnedWarmSnapshot>,
    assignment_id: &str,
    plan: FirecrackerVmPlan,
    capture: VmCaptureSpec,
    lease_ns: Option<u64>,
) -> KataResult<(FirecrackerProviderHandle, u32, Option<PinnedWarmSnapshot>)> {
    let mut handle =
        FirecrackerProviderHandle::spawn_with_jailer(provider_bin, basis.clone(), jailer)?;
    let first =
        handle.assign_and_wait_accepted(assignment_id, plan.clone(), capture.clone(), lease_ns);
    match first {
        Ok(vmm_pid) => Ok((handle, vmm_pid, snapshot_pin)),
        Err(err) if plan.snapshot.is_some() => {
            tracing::warn!(
                %err,
                "firecracker warm snapshot restore failed before Accepted; invalidating key and \
                 falling back to cold boot"
            );
            drop(handle);
            if let Some(pin) = snapshot_pin.take() {
                let bad_key = pin.key();
                drop(pin);
                if let Some(store) = warm_snapshots {
                    let _ = store.invalidate(&bad_key);
                }
            }
            let mut cold_plan = plan;
            cold_plan.snapshot = None;
            let mut cold_handle =
                FirecrackerProviderHandle::spawn_with_jailer(provider_bin, basis, jailer)?;
            let vmm_pid = cold_handle.assign_and_wait_accepted(
                assignment_id,
                cold_plan,
                capture,
                lease_ns,
            )?;
            Ok((cold_handle, vmm_pid, None))
        }
        Err(err) => Err(err),
    }
}

fn sanitize_vm_id(tag: &str) -> String {
    // Firecracker's `jailer --id` strictly accepts ASCII `[A-Za-z0-9-]+` (max 64
    // chars) and rejects `_` with `InvalidInstanceId(InvalidChar('_'))`.
    let clean: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    if clean.is_empty() {
        "kata-fc".to_owned()
    } else {
        format!("fc-{clean}")
    }
}

fn try_create_vm_cgroup(attempt_tag: &str) -> Option<PathBuf> {
    let self_cg = fs::read_to_string("/proc/self/cgroup").ok()?;
    let rel = self_cg
        .lines()
        .find_map(|l| l.strip_prefix("0::"))?
        .trim()
        .trim_start_matches('/');
    let parent = PathBuf::from("/sys/fs/cgroup").join(rel);
    let leaf = parent.join(format!("kata-{}", sanitize_vm_id(attempt_tag)));
    fs::create_dir(&leaf).ok()?;
    Some(leaf)
}

fn sweep_and_remove_vm_cgroup(cg: Option<&Path>, vmm_pid: u32) -> TeardownOutcome {
    let start = Instant::now();
    if let Some(dir) = cg {
        let _ = fs::write(dir.join("cgroup.kill"), b"1");
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let procs = fs::read_to_string(dir.join("cgroup.procs")).unwrap_or_default();
            if procs.trim().is_empty() && !Path::new(&format!("/proc/{vmm_pid}")).exists() {
                let _ = fs::remove_dir(dir);
                return TeardownOutcome::Confirmed {
                    probe: TeardownProbe::CgroupPopulation,
                    elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                };
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        let _ = fs::remove_dir(dir);
        return TeardownOutcome::Ambiguous {
            reason: AmbiguousTeardown::StillPresentAtDeadline {
                observed: format!("firecracker VMM pid={vmm_pid} or cgroup procs still present"),
            },
            elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        };
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !Path::new(&format!("/proc/{vmm_pid}")).exists() {
            return TeardownOutcome::Confirmed {
                probe: TeardownProbe::SignalProbe,
                elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            };
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    TeardownOutcome::Ambiguous {
        reason: AmbiguousTeardown::StillPresentAtDeadline {
            observed: format!("firecracker VMM pid={vmm_pid} still listed in /proc"),
        },
        elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

fn compute_lease_deadline_ns(wall_time_ms: u64) -> Option<u64> {
    if wall_time_ms == 0 {
        return None;
    }
    let ts = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    let now_ns = u64::try_from(ts.tv_sec)
        .ok()?
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::try_from(ts.tv_nsec).ok()?);
    // Add 10s grace for kernel boot + vsock /work sync beyond the stage's wall-time budget.
    let budget_ns = wall_time_ms
        .saturating_add(10_000)
        .saturating_mul(1_000_000);
    Some(now_ns.saturating_add(budget_ns))
}

/// A node lease deadline clamped to the stage's own wall-clock bound: a renewal
/// never extends a VM past the budget the stage was assigned with.
fn clamp_lease(remote_ns: u64, wall_deadline_ns: Option<u64>) -> u64 {
    wall_deadline_ns.map_or(remote_ns, |wall| remote_ns.min(wall))
}

/// Forward every strictly later (clamped) node lease deadline to the provider as a
/// `LeaseUntil` frame, until the node session's sender is gone or the provider's
/// stdin closes. Aborted by the drive's every terminal path.
fn spawn_lease_pump(
    writer: crate::firecracker_runtime::FirecrackerLeaseWriter,
    mut rx: tokio::sync::watch::Receiver<u64>,
    mut last_sent: u64,
    wall_deadline_ns: Option<u64>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while rx.changed().await.is_ok() {
            let next = clamp_lease(*rx.borrow_and_update(), wall_deadline_ns);
            if next <= last_sent {
                continue;
            }
            let writer = writer.clone();
            let sent = tokio::task::spawn_blocking(move || writer.send_lease_until(next)).await;
            match sent {
                Ok(Ok(())) => last_sent = next,
                Ok(Err(error)) => {
                    tracing::warn!(
                        lease_until_boottime_ns = next,
                        %error,
                        "firecracker lease pump: could not forward a renewed lease; the \
                         provider keeps the last deadline it read"
                    );
                    return;
                }
                Err(_) => return,
            }
        }
    })
}

/// Aborts the lease pump it holds when dropped, so every exit from a drive —
/// including an early `return` — stops forwarding.
struct LeasePumpGuard(Option<tokio::task::JoinHandle<()>>);

impl Drop for LeasePumpGuard {
    fn drop(&mut self) {
        if let Some(pump) = self.0.take() {
            pump.abort();
        }
    }
}

#[async_trait]
impl CapsuleDriver for FirecrackerStageDriver {
    async fn drive_capsule(
        &self,
        attempt_tag: &str,
        request: &OciStageRequest<'_>,
        assign_by: Instant,
        cancel: tokio::sync::oneshot::Receiver<String>,
    ) -> Result<OciStageOutput, OciDriveRefusal> {
        self.drive_capsule_with_build_cache(attempt_tag, request, assign_by, cancel, None)
            .await
    }

    #[allow(clippy::too_many_lines)]
    async fn drive_capsule_with_build_cache(
        &self,
        attempt_tag: &str,
        request: &OciStageRequest<'_>,
        assign_by: Instant,
        mut cancel: tokio::sync::oneshot::Receiver<String>,
        build_cache_store: Option<Arc<dyn BuildCacheStore>>,
    ) -> Result<OciStageOutput, OciDriveRefusal> {
        let effective_store = build_cache_store.or_else(|| self.build_cache_store.clone());
        if let Some(policy) = request.capsule.build_cache() {
            if matches!(request.capsule.network(), CapsuleNetwork::Egress { .. }) {
                return Err(OciDriveRefusal::PlanRefused(KataError::Validation(
                    "build_cache_egress_unsupported: combining `network: egress` with \
                     `build_cache` is unsupported; `build_cache` is supported on `network: \
                     offline` shell stages only (ADR 0007)"
                        .to_owned(),
                )));
            }
            if matches!(request.capsule.process(), CapsuleProcess::Agent(_)) {
                return Err(OciDriveRefusal::PlanRefused(KataError::Validation(
                    "build_cache_requires_shell: capsule build_cache is supported only on shell \
                     stages, not agent turns (ADR 0007)"
                        .to_owned(),
                )));
            }
            if effective_store.is_none() {
                return Err(OciDriveRefusal::PlanRefused(KataError::Validation(
                    format!(
                        "build_cache_store_unconfigured: capsule declares build_cache scope `{}` \
                         ({}) but this worker has no BuildCacheStore configured",
                        policy.scope(),
                        policy.mode().as_tag(),
                    ),
                )));
            }
        }
        let attempt_root = OwnedAttemptRoot::acquire(&self.attempt_root(attempt_tag))
            .map_err(OciDriveRefusal::AttemptRootUnavailable)?;
        match fs::read_dir(attempt_root.path()).map(|mut e| e.next().is_some()) {
            Ok(false) => {}
            Ok(true) => {
                return Err(OciDriveRefusal::AttemptRootUnavailable(format!(
                    "attempt root {} already holds files from a previous drive",
                    attempt_root.path().display()
                )));
            }
            Err(err) => {
                return Err(OciDriveRefusal::AttemptRootUnavailable(format!(
                    "list attempt root {}: {err}",
                    attempt_root.path().display()
                )));
            }
        }

        let argv: Vec<String> = match request.capsule.process() {
            CapsuleProcess::Command { argv } => argv.iter().map(ToString::to_string).collect(),
            CapsuleProcess::Agent(_) => {
                attempt_root.remove(attempt_tag, "plan_refused");
                return Err(OciDriveRefusal::PlanRefused(KataError::Validation(
                    "FirecrackerStageDriver::drive_capsule expects Command; Agent turns use launch_interactive"
                        .to_owned(),
                )));
            }
        };

        let roots = match crate::materialize::materialize(
            request.capsule,
            request.environment,
            request.trees,
            request.source,
            request.probe,
            attempt_root.path(),
            request.execution_id,
        ) {
            Ok(roots) => roots,
            Err(err) => {
                attempt_root.remove(attempt_tag, "materialization_refused");
                return Err(OciDriveRefusal::MaterializationRefused(err));
            }
        };

        let now = Instant::now();
        if now > assign_by {
            attempt_root.remove(attempt_tag, "prepare_budget_elapsed");
            return Err(OciDriveRefusal::PrepareBudgetElapsed {
                over_by: now.duration_since(assign_by),
            });
        }

        let spool_dir = attempt_root.path().join(ATTEMPT_SPOOL_DIRECTORY);
        let state_root = attempt_root.path().join("fc-state");
        if let Err(err) =
            fs::create_dir_all(&spool_dir).and_then(|()| fs::create_dir_all(&state_root))
        {
            attempt_root.remove(attempt_tag, "plan_refused");
            return Err(OciDriveRefusal::PlanRefused(KataError::Internal(format!(
                "create firecracker attempt dirs: {err}"
            ))));
        }

        // Bind per-capsule worker-owned `BuildCacheProxy` on Unix socket inside
        // `state_root` (`O_PATH`-safe against 108B `SUN_LEN`). Zero R2 creds or
        // cache storage cross into `kata-provider-firecracker` or the guest.
        let build_cache_sock_path = state_root.join("build-cache.sock");
        let build_cache_bridge = match BuildCacheBridge::for_capsule_unix(
            request.capsule,
            &build_cache_sock_path,
            effective_store,
        ) {
            Ok(bridge) => bridge,
            Err(err) => {
                attempt_root.remove(attempt_tag, "plan_refused");
                return Err(OciDriveRefusal::PlanRefused(err));
            }
        };

        let resolved_env = match &self.env_erofs {
            Some(src) => match src.resolve(attempt_tag).await {
                Ok(env) => Some(env),
                Err(err) => {
                    let _ = build_cache_bridge.shutdown().await;
                    attempt_root.remove(attempt_tag, "env_erofs_unavailable");
                    return Err(OciDriveRefusal::ProviderLaunchRefused(err));
                }
            },
            None => None,
        };
        let vm_cgroup = try_create_vm_cgroup(attempt_tag);
        let active_cgroups = crate::oci_cgroup::process_active_capsule_cgroups();
        if vm_cgroup.is_none() && active_cgroups.is_intermittent_mode() {
            let _ = build_cache_bridge.shutdown().await;
            attempt_root.remove(attempt_tag, "vm_cgroup_unavailable");
            return Err(OciDriveRefusal::ProviderLaunchRefused(KataError::Internal(
                "Intermittent microVM node requires a per-VM cgroup v2 directory for \
                 kernel cgroup.freeze/cgroup.kill enforcement (ADR 0008), and creating \
                 the VM cgroup failed"
                    .to_owned(),
            )));
        }
        let _active_cgroup_guard = vm_cgroup
            .as_ref()
            .map(|dir| active_cgroups.register(attempt_tag, dir.clone()));
        let cgroup_str = vm_cgroup.as_ref().map(|p| p.to_string_lossy().into_owned());
        let is_egress = matches!(request.capsule.network(), CapsuleNetwork::Egress { .. });
        let mut shell_env = if request.capsule.shell_capture().is_some() {
            vec![(
                kata_types::execution_contract::KATA_OUTPUT_JSON_ENV.to_owned(),
                kata_types::execution_contract::SHELL_OUTPUT_JSON_GUEST_PATH.to_owned(),
            )]
        } else {
            Vec::new()
        };
        if let Some(policy) = request.capsule.build_cache() {
            let guest_plumbing =
                match BuildCachePlumbing::loopback(BUILD_CACHE_GUEST_PORT, policy.mode()) {
                    Ok(p) => p,
                    Err(err) => {
                        let _ = build_cache_bridge.shutdown().await;
                        if let Some(ref dir) = vm_cgroup {
                            let _ = fs::remove_dir(dir);
                        }
                        attempt_root.remove(attempt_tag, "plan_refused");
                        return Err(OciDriveRefusal::PlanRefused(err));
                    }
                };
            for (k, v) in guest_plumbing.guest_env_pairs() {
                shell_env.push((k.to_owned(), v));
            }
        }
        let mut plan = self.build_plan(
            attempt_tag,
            request,
            &roots.work,
            &roots.out,
            &state_root,
            cgroup_str,
            resolved_env.as_ref(),
            VmStageMode::Shell {
                argv,
                env: shell_env,
                cwd: "/work".to_owned(),
            },
        );
        if build_cache_bridge.is_active() {
            plan.build_cache_socket = Some(build_cache_sock_path.to_string_lossy().into_owned());
        }
        self.try_hydrate_plan_from_r2_erofs(&mut plan).await;
        let (snapshot_pin, snapshot_captured) = if self.warm_snapshots.is_some() {
            let cap_spool = state_root.join("snap-capture-spool");
            match self.resolve_warm_snapshot_for_plan(&plan, &cap_spool).await {
                Some((pin, captured)) => (Some(pin), captured),
                None => (None, false),
            }
        } else {
            (None, false)
        };
        let snapshot_key_hex = snapshot_pin.as_ref().map(|p| p.key().as_hex());
        if let Some(ref pinned) = snapshot_pin {
            plan.snapshot = Some(pinned.to_restore_plan());
        }
        let capture = VmCaptureSpec {
            spool_dir: spool_dir.to_string_lossy().into_owned(),
            limit_bytes: request.capsule.budgets().output_bytes,
        };
        let wall_deadline_ns = compute_lease_deadline_ns(request.capsule.budgets().wall_time_ms);
        let assignment_id = format!("fc-assign-{attempt_tag}");
        // THE PRE-ASSIGNMENT GATE (ADR 0003 §4): a lapsed lease is refused before the
        // journal records a start, and the start is recorded before the VM boots.
        let gate = match self.lease_gate(wall_deadline_ns) {
            Ok(gate) => match &request.intake {
                Some(intake) => intake
                    .record_started()
                    .await
                    .map(|()| gate)
                    .map_err(|error| OciDriveRefusal::IntakeRefused(error.to_string())),
                None => Ok(gate),
            },
            Err(refusal) => Err(refusal),
        };
        let (lease_ns, lease_rx) = match gate {
            Ok(gate) => gate,
            Err(refusal) => {
                let _ = build_cache_bridge.shutdown().await;
                if let Some(ref dir) = vm_cgroup {
                    let _ = fs::remove_dir(dir);
                }
                attempt_root.remove(attempt_tag, refusal.label());
                return Err(refusal);
            }
        };

        let provider_bin = self.binaries.provider_bin.clone();
        let basis = self.basis.clone();
        let jailer = self.jailer.clone();
        let warm_snapshots = self.warm_snapshots.clone();
        let assign_id_clone = assignment_id.clone();

        let launched_join = tokio::task::spawn_blocking(move || {
            launch_provider_with_snapshot_fallback(
                &provider_bin,
                basis,
                jailer.as_ref(),
                warm_snapshots.as_ref(),
                snapshot_pin,
                &assign_id_clone,
                plan,
                capture,
                lease_ns,
            )
        })
        .await;
        let launched = match launched_join {
            Ok(res) => res,
            Err(e) => {
                let _ = build_cache_bridge.shutdown().await;
                if let Some(ref dir) = vm_cgroup {
                    let _ = fs::remove_dir(dir);
                }
                attempt_root.remove(attempt_tag, "provider_launch_refused");
                return Err(OciDriveRefusal::ProviderLaunchRefused(KataError::Internal(
                    format!("join firecracker launch task: {e}"),
                )));
            }
        };

        let (handle, vmm_pid, _snapshot_pin) = match launched {
            Ok(triple) => triple,
            Err(err) => {
                let _ = build_cache_bridge.shutdown().await;
                if let Some(ref dir) = vm_cgroup {
                    let _ = fs::remove_dir(dir);
                }
                attempt_root.remove(attempt_tag, "provider_launch_refused");
                return Err(OciDriveRefusal::ProviderLaunchRefused(err));
            }
        };

        let provider_pid = handle.provider_pid();
        let _lease_pump = LeasePumpGuard(lease_rx.map(|rx| {
            spawn_lease_pump(
                handle.lease_writer(),
                rx,
                lease_ns.unwrap_or(0),
                wall_deadline_ns,
            )
        }));
        let wait_id = assignment_id.clone();
        let mut wait_task =
            tokio::task::spawn_blocking(move || handle.wait_completed(&wait_id, vmm_pid));

        tokio::select! {
            res = &mut wait_task => {
                let bc_metrics = build_cache_bridge.shutdown().await;
                if let Ok(mut slot) = self.last_build_cache_metrics.lock() {
                    *slot = bc_metrics;
                }
                let outcome = match res {
                    Ok(Ok(o)) => o,
                    Ok(Err(err)) => {
                        let _ = sweep_and_remove_vm_cgroup(vm_cgroup.as_deref(), vmm_pid);
                        attempt_root.remove(attempt_tag, "provider_refused_stage");
                        return Err(OciDriveRefusal::ProviderRefusedStage(err.to_string()));
                    }
                    Err(err) => {
                        let _ = sweep_and_remove_vm_cgroup(vm_cgroup.as_deref(), vmm_pid);
                        attempt_root.remove(attempt_tag, "provider_refused_stage");
                        return Err(OciDriveRefusal::ProviderRefusedStage(format!(
                            "join firecracker wait task: {err}"
                        )));
                    }
                };
                if let Ok(mut guard) = self.last_stage_telemetry.lock() {
                    *guard = Some(FirecrackerStageTelemetry {
                        restored_from_snapshot: outcome.restored_from_snapshot,
                        snapshot_captured,
                        snapshot_key: snapshot_key_hex.clone(),
                        snapshot_load_us: outcome.snapshot_load_us,
                        vmm_ready_us: outcome.vmm_ready_us,
                    });
                }
                tracing::info!(
                    attempt_tag,
                    restored_from_snapshot = outcome.restored_from_snapshot,
                    snapshot_captured,
                    snapshot_key = snapshot_key_hex.as_deref().unwrap_or("none"),
                    snapshot_load_us = outcome.snapshot_load_us,
                    vmm_ready_us = outcome.vmm_ready_us,
                    build_cache_hits = bc_metrics.as_ref().map(|m| m.hits),
                    build_cache_puts = bc_metrics.as_ref().map(|m| m.puts),
                    build_cache_refused_writes = bc_metrics.as_ref().map(|m| m.refused_writes),
                    exit_code = outcome.exit_code,
                    "firecracker stage completed"
                );
                if self.warm_snapshots.is_some() {
                    eprintln!(
                        "KATA_FIRECRACKER_STAGE attempt={attempt_tag} key={} snapshot_captured={snapshot_captured} restored_from_snapshot={} snapshot_load_us={} vmm_ready_us={}",
                        snapshot_key_hex.as_deref().unwrap_or("none"),
                        outcome.restored_from_snapshot,
                        outcome.snapshot_load_us.unwrap_or(0),
                        outcome.vmm_ready_us.unwrap_or(0),
                    );
                }
                let teardown = sweep_and_remove_vm_cgroup(vm_cgroup.as_deref(), vmm_pid);
                if !teardown.is_confirmed() {
                    attempt_root.retain_ambiguous(attempt_tag, &format!("{teardown:?}"));
                    return Err(OciDriveRefusal::TeardownAmbiguous {
                        outcome: teardown,
                        exit_code: outcome.exit_code,
                    });
                }
                let egress = is_egress.then_some(OciEgressOutcome {
                    refusals: Vec::new(),
                    refusals_dropped: 0,
                    opened_tunnels: 0,
                    relayed_bytes: 0,
                    close: TeardownOutcome::Confirmed {
                        probe: TeardownProbe::EgressTunnelRegistry,
                        elapsed_ms: 0,
                    },
                });
                Ok(OciStageOutput {
                    exit_code: outcome.exit_code,
                    stdout_bytes: outcome.stdout_bytes,
                    stderr_bytes: outcome.stderr_bytes,
                    capture_exceeded: outcome.capture_exceeded,
                    teardown,
                    attempt_root,
                    container_id: sanitize_vm_id(attempt_tag),
                    work_snapshot: roots.work_snapshot,
                    work_overlay: None,
                    egress,
                })
            }
            cancel_res = &mut cancel => {
                let reason = cancel_res.unwrap_or_else(|_| "cancelled".to_owned());
                if let Some(pid) = rustix::process::Pid::from_raw(provider_pid.cast_signed()) {
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                }
                if let Some(pid) = rustix::process::Pid::from_raw(vmm_pid.cast_signed()) {
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                }
                let teardown = sweep_and_remove_vm_cgroup(vm_cgroup.as_deref(), vmm_pid);
                let _ = wait_task.await;
                let _ = build_cache_bridge.shutdown().await;
                if teardown.is_confirmed() {
                    attempt_root.remove(attempt_tag, "stopped");
                } else {
                    attempt_root.retain_ambiguous(attempt_tag, &format!("{teardown:?}"));
                }
                Err(OciDriveRefusal::Stopped {
                    reason,
                    report: format!(
                        "firecracker VMM pid={vmm_pid} stopped; teardown={}",
                        teardown.label()
                    ),
                })
            }
        }
    }

    async fn launch_interactive(
        &self,
        attempt_tag: &str,
        request: &OciStageRequest<'_>,
    ) -> Result<Box<dyn InteractivePlacement>, InteractiveLaunchRefusal> {
        if request.capsule.build_cache().is_some() {
            return Err(InteractiveLaunchRefusal::Placement(
                OciDriveRefusal::PlanRefused(KataError::Validation(
                    "build_cache_requires_shell: capsule build_cache is supported only on shell \
                     stages, not interactive agent turns (ADR 0007)"
                        .to_owned(),
                )),
            ));
        }
        let attempt_root_path = self.attempt_root(attempt_tag);
        let owned_root = OwnedAttemptRoot::acquire(&attempt_root_path).map_err(|err| {
            InteractiveLaunchRefusal::Placement(OciDriveRefusal::AttemptRootUnavailable(err))
        })?;
        match fs::read_dir(owned_root.path()).map(|mut e| e.next().is_some()) {
            Ok(false) => {}
            Ok(true) => {
                return Err(InteractiveLaunchRefusal::Placement(
                    OciDriveRefusal::AttemptRootUnavailable(format!(
                        "attempt root {} already holds files from a previous drive",
                        owned_root.path().display()
                    )),
                ));
            }
            Err(err) => {
                return Err(InteractiveLaunchRefusal::Placement(
                    OciDriveRefusal::AttemptRootUnavailable(format!(
                        "list attempt root {}: {err}",
                        owned_root.path().display()
                    )),
                ));
            }
        }

        let turn_env: Vec<(String, String)> = match request.capsule.process() {
            CapsuleProcess::Agent(turn) => turn
                .env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            CapsuleProcess::Command { .. } => {
                owned_root.remove(attempt_tag, "plan_refused");
                return Err(InteractiveLaunchRefusal::Placement(
                    OciDriveRefusal::PlanRefused(KataError::Validation(
                        "FirecrackerStageDriver::launch_interactive expects Agent capsule"
                            .to_owned(),
                    )),
                ));
            }
        };

        if self.binaries.toolhost_bin.is_none() {
            owned_root.remove(attempt_tag, "provider_unresolved");
            return Err(InteractiveLaunchRefusal::Placement(
                OciDriveRefusal::ProviderUnresolved(KataError::Validation(format!(
                    "firecracker_toolhost_missing: Agent turns inside Firecracker require static \
                     musl `kata-toolhost` (set `{ENV_FIRECRACKER_TOOLHOST_BIN}`)"
                ))),
            ));
        }
        if self.binaries.harness_bin.is_none() {
            owned_root.remove(attempt_tag, "provider_unresolved");
            return Err(InteractiveLaunchRefusal::Placement(
                OciDriveRefusal::ProviderUnresolved(KataError::Validation(format!(
                    "firecracker_harness_missing: Agent turns inside Firecracker require static \
                     musl `kata-harness` (set `{ENV_FIRECRACKER_HARNESS_BIN}`)"
                ))),
            ));
        }

        let roots = match crate::materialize::materialize(
            request.capsule,
            request.environment,
            request.trees,
            request.source,
            request.probe,
            owned_root.path(),
            request.execution_id,
        ) {
            Ok(roots) => roots,
            Err(err) => {
                owned_root.remove(attempt_tag, "materialization_refused");
                return Err(InteractiveLaunchRefusal::Placement(
                    OciDriveRefusal::MaterializationRefused(err),
                ));
            }
        };

        let io_dir = owned_root.path().join(ATTEMPT_IO_DIRECTORY);
        let spool_dir = owned_root.path().join(ATTEMPT_SPOOL_DIRECTORY);
        let state_root = owned_root.path().join("fc-state");
        if let Err(err) = fs::create_dir_all(&io_dir)
            .and_then(|()| fs::create_dir_all(&spool_dir))
            .and_then(|()| fs::create_dir_all(&state_root))
        {
            owned_root.remove(attempt_tag, "stdio_unavailable");
            return Err(InteractiveLaunchRefusal::StdioUnavailable {
                path: io_dir,
                error: err.to_string(),
            });
        }

        let stdin_path = io_dir.join("stdin");
        let stdout_path = io_dir.join("stdout");
        let stderr_path = io_dir.join("stderr");
        for path in [&stdin_path, &stdout_path, &stderr_path] {
            if let Err(err) = nix::unistd::mkfifo(
                path.as_path(),
                nix::sys::stat::Mode::from_bits_truncate(0o600),
            ) {
                owned_root.remove(attempt_tag, "stdio_unavailable");
                return Err(InteractiveLaunchRefusal::StdioUnavailable {
                    path: path.clone(),
                    error: format!("mkfifo: {err}"),
                });
            }
        }

        // Open kata's FIFO ends BEFORE sending Assign to the provider.
        let stdin = match pipe::OpenOptions::new()
            .read_write(true)
            .open_sender(&stdin_path)
        {
            Ok(s) => s,
            Err(err) => {
                owned_root.remove(attempt_tag, "stdio_unavailable");
                return Err(InteractiveLaunchRefusal::StdioUnavailable {
                    path: stdin_path,
                    error: err.to_string(),
                });
            }
        };
        let stdout = match pipe::OpenOptions::new().open_receiver(&stdout_path) {
            Ok(r) => r,
            Err(err) => {
                owned_root.remove(attempt_tag, "stdio_unavailable");
                return Err(InteractiveLaunchRefusal::StdioUnavailable {
                    path: stdout_path,
                    error: err.to_string(),
                });
            }
        };
        let stderr = match pipe::OpenOptions::new().open_receiver(&stderr_path) {
            Ok(r) => r,
            Err(err) => {
                owned_root.remove(attempt_tag, "stdio_unavailable");
                return Err(InteractiveLaunchRefusal::StdioUnavailable {
                    path: stderr_path,
                    error: err.to_string(),
                });
            }
        };

        let mut resolved_env = match &self.env_erofs {
            Some(src) => match src.resolve(attempt_tag).await {
                Ok(env) => Some(env),
                Err(err) => {
                    owned_root.remove(attempt_tag, "env_erofs_unavailable");
                    return Err(InteractiveLaunchRefusal::AssignmentRefused(err.to_string()));
                }
            },
            None => None,
        };
        let vm_cgroup = try_create_vm_cgroup(attempt_tag);
        let active_cgroups = crate::oci_cgroup::process_active_capsule_cgroups();
        if vm_cgroup.is_none() && active_cgroups.is_intermittent_mode() {
            owned_root.remove(attempt_tag, "vm_cgroup_unavailable");
            return Err(InteractiveLaunchRefusal::AssignmentRefused(
                "Intermittent microVM node requires a per-VM cgroup v2 directory for \
                 kernel cgroup.freeze/cgroup.kill enforcement (ADR 0008), and creating \
                 the VM cgroup failed"
                    .to_owned(),
            ));
        }
        let _active_cgroup_guard = vm_cgroup
            .as_ref()
            .map(|dir| active_cgroups.register(attempt_tag, dir.clone()));
        let cgroup_str = vm_cgroup.as_ref().map(|p| p.to_string_lossy().into_owned());
        let mut plan = self.build_plan(
            attempt_tag,
            request,
            &roots.work,
            &roots.out,
            &state_root,
            cgroup_str,
            resolved_env.as_ref(),
            VmStageMode::AgentToolhost {
                env: turn_env,
                cwd: "/work".to_owned(),
                stdin_fifo: stdin_path.to_string_lossy().into_owned(),
                stdout_fifo: stdout_path.to_string_lossy().into_owned(),
                stderr_fifo: stderr_path.to_string_lossy().into_owned(),
            },
        );
        self.try_hydrate_plan_from_r2_erofs(&mut plan).await;
        let snapshot_pin = if self.warm_snapshots.is_some() {
            let cap_spool = state_root.join("snap-capture-spool");
            self.resolve_warm_snapshot_for_plan(&plan, &cap_spool)
                .await
                .map(|(pin, _)| pin)
        } else {
            None
        };
        if let Some(ref pinned) = snapshot_pin {
            plan.snapshot = Some(pinned.to_restore_plan());
        }
        let env_pin = resolved_env.as_mut().and_then(ResolvedEnvErofs::take_pin);
        let capture = VmCaptureSpec {
            spool_dir: spool_dir.to_string_lossy().into_owned(),
            limit_bytes: request.capsule.budgets().output_bytes,
        };
        let wall_deadline_ns = compute_lease_deadline_ns(request.capsule.budgets().wall_time_ms);
        let assignment_id = format!("fc-agent-{attempt_tag}");
        let gate = match self.lease_gate(wall_deadline_ns) {
            Ok(gate) => match &request.intake {
                Some(intake) => intake
                    .record_started()
                    .await
                    .map(|()| gate)
                    .map_err(|error| OciDriveRefusal::IntakeRefused(error.to_string())),
                None => Ok(gate),
            },
            Err(refusal) => Err(refusal),
        };
        let (lease_ns, lease_rx) = match gate {
            Ok(gate) => gate,
            Err(refusal) => {
                if let Some(ref dir) = vm_cgroup {
                    let _ = fs::remove_dir(dir);
                }
                owned_root.remove(attempt_tag, refusal.label());
                return Err(InteractiveLaunchRefusal::Placement(refusal));
            }
        };
        let provider_bin = self.binaries.provider_bin.clone();
        let basis = self.basis.clone();
        let jailer = self.jailer.clone();
        let warm_snapshots = self.warm_snapshots.clone();
        let assign_id_clone = assignment_id.clone();

        let launched_join = tokio::task::spawn_blocking(move || {
            launch_provider_with_snapshot_fallback(
                &provider_bin,
                basis,
                jailer.as_ref(),
                warm_snapshots.as_ref(),
                snapshot_pin,
                &assign_id_clone,
                plan,
                capture,
                lease_ns,
            )
        })
        .await;
        let launched = match launched_join {
            Ok(res) => res,
            Err(err) => {
                if let Some(ref dir) = vm_cgroup {
                    let _ = fs::remove_dir(dir);
                }
                owned_root.remove(attempt_tag, "assignment_refused");
                return Err(InteractiveLaunchRefusal::AssignmentRefused(format!(
                    "join launch task: {err}"
                )));
            }
        };

        let (handle, vmm_pid, snapshot_pin) = match launched {
            Ok(triple) => triple,
            Err(err) => {
                if let Some(ref dir) = vm_cgroup {
                    let _ = fs::remove_dir(dir);
                }
                owned_root.remove(attempt_tag, "assignment_refused");
                return Err(InteractiveLaunchRefusal::AssignmentRefused(err.to_string()));
            }
        };

        let provider_pid = handle.provider_pid();
        let lease_pump = LeasePumpGuard(lease_rx.map(|rx| {
            spawn_lease_pump(
                handle.lease_writer(),
                rx,
                lease_ns.unwrap_or(0),
                wall_deadline_ns,
            )
        }));
        Ok(Box::new(FirecrackerInteractivePlacement {
            lease_pump,
            handle: Arc::new(tokio::sync::Mutex::new(Some(handle))),
            assignment_id,
            container_id: sanitize_vm_id(attempt_tag),
            attempt_root: owned_root.path().to_path_buf(),
            owned_root: Some(owned_root),
            work_snapshot: roots.work_snapshot,
            vm_cgroup,
            provider_pid,
            vmm_pid,
            stdin: Some(stdin),
            stdout: Some(stdout),
            stderr: Some(stderr),
            _env_pin: env_pin,
            snapshot_pin,
        }))
    }

    fn attempt_root(&self, attempt_tag: &str) -> PathBuf {
        self.attempt_root(attempt_tag)
    }

    fn describe_driver(&self) -> String {
        self.describe()
    }
}

struct FirecrackerInteractivePlacement {
    handle: Arc<tokio::sync::Mutex<Option<FirecrackerProviderHandle>>>,
    assignment_id: String,
    container_id: String,
    attempt_root: PathBuf,
    owned_root: Option<OwnedAttemptRoot>,
    work_snapshot: Option<crate::work_delta::MaterializationSnapshot>,
    vm_cgroup: Option<PathBuf>,
    provider_pid: u32,
    vmm_pid: u32,
    stdin: Option<pipe::Sender>,
    stdout: Option<pipe::Receiver>,
    stderr: Option<pipe::Receiver>,
    _env_pin: Option<EnvCachePinGuard>,
    snapshot_pin: Option<PinnedWarmSnapshot>,
    /// Forwards the node's lease renewals for the whole turn; aborted at teardown.
    lease_pump: LeasePumpGuard,
}

impl InteractivePlacement for FirecrackerInteractivePlacement {
    fn attempt_root(&self) -> &Path {
        &self.attempt_root
    }

    fn container_id(&self) -> &str {
        &self.container_id
    }

    fn into_halves(self: Box<Self>) -> (Box<dyn InteractiveProcess>, Box<dyn InteractiveTeardown>) {
        let proc_half = FirecrackerInteractiveProcess {
            handle: Arc::clone(&self.handle),
            assignment_id: self.assignment_id,
            provider_pid: self.provider_pid,
            vmm_pid: self.vmm_pid,
            stdin: self.stdin,
            stdout: self.stdout,
            stderr: self.stderr,
            exit: None,
        };
        let td_half = FirecrackerInteractiveTeardown {
            handle: self.handle,
            attempt_root: self.attempt_root,
            container_id: self.container_id,
            owned_root: self.owned_root,
            work_snapshot: self.work_snapshot,
            vm_cgroup: self.vm_cgroup,
            provider_pid: self.provider_pid,
            vmm_pid: self.vmm_pid,
            lease_pump: self.lease_pump,
            _snapshot_pin: self.snapshot_pin,
        };
        (Box::new(proc_half), Box::new(td_half))
    }
}

struct FirecrackerInteractiveProcess {
    handle: Arc<tokio::sync::Mutex<Option<FirecrackerProviderHandle>>>,
    assignment_id: String,
    provider_pid: u32,
    vmm_pid: u32,
    stdin: Option<pipe::Sender>,
    stdout: Option<pipe::Receiver>,
    stderr: Option<pipe::Receiver>,
    exit: Option<ExitStatus>,
}

#[async_trait]
impl InteractiveProcess for FirecrackerInteractiveProcess {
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
        if matches!(signal, Signal::Kill)
            && let Some(pid) = rustix::process::Pid::from_raw(self.provider_pid.cast_signed())
        {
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
                .map_err(|e| {
                    KataError::Internal(format!("join firecracker interactive wait: {e}"))
                })??;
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

struct FirecrackerInteractiveTeardown {
    handle: Arc<tokio::sync::Mutex<Option<FirecrackerProviderHandle>>>,
    attempt_root: PathBuf,
    container_id: String,
    owned_root: Option<OwnedAttemptRoot>,
    work_snapshot: Option<crate::work_delta::MaterializationSnapshot>,
    vm_cgroup: Option<PathBuf>,
    provider_pid: u32,
    vmm_pid: u32,
    lease_pump: LeasePumpGuard,
    _snapshot_pin: Option<PinnedWarmSnapshot>,
}

#[async_trait]
impl InteractiveTeardown for FirecrackerInteractiveTeardown {
    fn attempt_root(&self) -> &Path {
        &self.attempt_root
    }

    fn container_id(&self) -> &str {
        &self.container_id
    }

    fn work_snapshot(&self) -> Option<&crate::work_delta::MaterializationSnapshot> {
        self.work_snapshot.as_ref()
    }

    fn take_attempt_root(&mut self) -> Option<OwnedAttemptRoot> {
        self.owned_root.take()
    }

    async fn teardown(mut self: Box<Self>) -> TeardownOutcome {
        if let Some(pump) = self.lease_pump.0.take() {
            pump.abort();
            let _ = pump.await;
        }
        if let Some(mut handle) = self.handle.lock().await.take() {
            handle.kill_provider_now();
        } else {
            if let Some(pid) = rustix::process::Pid::from_raw(self.provider_pid.cast_signed()) {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
            }
            if let Some(pid) = rustix::process::Pid::from_raw(self.vmm_pid.cast_signed()) {
                let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
            }
        }
        let vm_cgroup = self.vm_cgroup;
        let vmm_pid = self.vmm_pid;
        tokio::task::spawn_blocking(move || {
            sweep_and_remove_vm_cgroup(vm_cgroup.as_deref(), vmm_pid)
        })
        .await
        .unwrap_or(TeardownOutcome::Ambiguous {
            reason: AmbiguousTeardown::Unobservable("join teardown task failed".to_owned()),
            elapsed_ms: 0,
        })
    }
}

fn validate_clean_abs_path(label: &str, raw: &str) -> KataResult<()> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(KataError::Validation(format!(
            "r2_erofs_invalid_path: {label} must be non-empty without NUL"
        )));
    }
    let p = Path::new(raw);
    if !p.is_absolute() {
        return Err(KataError::Validation(format!(
            "r2_erofs_invalid_path: {label} `{raw}` must be absolute"
        )));
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            return Err(KataError::Validation(format!(
                "r2_erofs_invalid_path: {label} `{raw}` contains forbidden traversal component"
            )));
        }
    }
    Ok(())
}

fn validate_nix_store_guest_path(label: &str, raw: &str) -> KataResult<()> {
    validate_clean_abs_path(label, raw)?;
    if !raw.starts_with("/nix/store/") || raw.len() <= "/nix/store/".len() {
        return Err(KataError::Validation(format!(
            "r2_erofs_invalid_store_path: {label} `{raw}` must stay under `/nix/store/`"
        )));
    }
    Ok(())
}

/// Fail-closed validation of an R2-fetched [`ErofsEnvManifest`] against `plan`
/// BEFORE downloading the EROFS blob to local disk.
pub(crate) fn validate_fetched_erofs_manifest(
    plan: &FirecrackerVmPlan,
    manifest: &ErofsEnvManifest,
) -> KataResult<()> {
    let expected_system = format!("{}-linux", std::env::consts::ARCH);
    if manifest.system != expected_system {
        return Err(KataError::Validation(format!(
            "r2_erofs_system_mismatch: manifest system `{}` != host `{expected_system}`",
            manifest.system
        )));
    }
    let mut expected_closures = plan.closure_store_paths.clone();
    expected_closures.sort();
    let mut manifest_closures = manifest.closure_store_paths.clone();
    manifest_closures.sort();
    if manifest_closures != expected_closures {
        return Err(KataError::Validation(format!(
            "r2_erofs_closure_mismatch: manifest closure_store_paths ({} entries) != plan ({} entries)",
            manifest_closures.len(),
            expected_closures.len()
        )));
    }
    for sp in &manifest.closure_store_paths {
        validate_nix_store_guest_path("closure_store_path", sp)?;
    }
    for p in &manifest.path_prepend {
        validate_nix_store_guest_path("path_prepend", p)?;
    }
    for (label, opt) in [
        ("sh_path", &manifest.sh_path),
        ("busybox_path", &manifest.busybox_path),
        ("env_path", &manifest.env_path),
        ("ssl_cert_file", &manifest.ssl_cert_file),
    ] {
        if let Some(val) = opt {
            validate_nix_store_guest_path(label, val)?;
        }
    }
    Ok(())
}

/// Verify an R2-hydrated [`FetchedErofsEnv`] (manifest + regular non-symlink
/// local EROFS file) and bind its image path, SHA-256, and canonical guest
/// shims onto `plan`.
pub(crate) fn apply_verified_fetched_erofs_to_plan(
    plan: &mut FirecrackerVmPlan,
    fetched: &FetchedErofsEnv,
) -> KataResult<()> {
    validate_fetched_erofs_manifest(plan, &fetched.manifest)?;
    let path_str = fetched.erofs_path.to_str().ok_or_else(|| {
        KataError::Validation("r2_erofs_invalid_path: non-UTF-8 EROFS path".to_owned())
    })?;
    validate_clean_abs_path("erofs_path", path_str)?;
    let meta = fs::symlink_metadata(&fetched.erofs_path).map_err(|err| {
        KataError::Validation(format!(
            "r2_erofs_missing: lstat `{}`: {err}",
            fetched.erofs_path.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(KataError::Validation(format!(
            "r2_erofs_not_regular_file: refusing symlink or non-regular `{}`",
            fetched.erofs_path.display()
        )));
    }

    plan.env_erofs_path = Some(path_str.to_owned());
    plan.env_erofs_sha256 = Some(fetched.manifest.sha256.clone());
    plan.sh_path.clone_from(&fetched.manifest.sh_path);
    plan.busybox_path.clone_from(&fetched.manifest.busybox_path);
    plan.env_path.clone_from(&fetched.manifest.env_path);
    plan.ssl_cert_file
        .clone_from(&fetched.manifest.ssl_cert_file);
    if !fetched.manifest.path_prepend.is_empty() {
        plan.path_prepend.clone_from(&fetched.manifest.path_prepend);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kata_content_contract::{AttemptContentBudget, AttemptPolicyRegistry, AttemptReadSet};
    use kata_content_plane::local::LocalCasContentPlane;
    use kata_core::store::cas::CasStore;
    use sha2::{Digest as _, Sha256};

    #[tokio::test]
    async fn content_plane_erofs_fetches_caches_pins_and_recovers_from_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let cas =
            Arc::new(CasStore::open(dir.path().join("cas.db"), dir.path().join("cas")).unwrap());
        let policies = Arc::new(AttemptPolicyRegistry::new());
        let plane = Arc::new(LocalCasContentPlane::new(cas, Arc::clone(&policies)));
        let cache = Arc::new(NodeContentCache::open(dir.path().join("nvme"), 64 * 1024).unwrap());

        let erofs_bytes = b"simulated-erofs-image-bytes-v2".to_vec();
        let digest = hex::encode(Sha256::digest(&erofs_bytes));
        let addr = CasAddress::from_str(&format!("{digest}.sha256")).unwrap();
        let budget = AttemptContentBudget {
            max_bytes: 1024 * 1024,
            max_objects: 64,
        };

        policies.register_attempt("upload-1", budget, AttemptReadSet::default());
        plane
            .put_bytes("upload-1", addr, erofs_bytes.clone())
            .await
            .unwrap();

        let manifest = ErofsEnvManifest {
            schema: 1,
            label: "kata-python".into(),
            system: "x86_64-linux".into(),
            sha256: digest.clone(),
            size_bytes: u64::try_from(erofs_bytes.len()).unwrap(),
            roots: vec!["/nix/store/aaa-python".into()],
            path_prepend: vec!["/nix/store/aaa-python/bin".into()],
            closure_count: 1,
            closure_store_paths: vec!["/nix/store/aaa-python".into()],
            busybox_path: Some("/nix/store/bbb-busybox/bin/busybox".into()),
            sh_path: Some("/nix/store/bbb-busybox/bin/sh".into()),
            env_path: Some("/nix/store/bbb-busybox/bin/env".into()),
            ssl_cert_file: Some("/nix/store/ccc-cacert/etc/ssl/certs/ca-bundle.crt".into()),
        };

        let src = FirecrackerEnvErofs::ContentPlane {
            plane: Arc::clone(&plane) as Arc<dyn ContentPlane>,
            cache: Arc::clone(&cache),
            manifest,
        };

        // 1. Cold miss: fetches from ContentPlane, caches verified blob on NVMe, pins it.
        let mut read_set = AttemptReadSet::default();
        read_set.insert(addr);
        policies.register_attempt("att-1", budget, read_set.clone());
        let resolved1 = src.resolve("att-1").await.unwrap();
        assert_eq!(resolved1.sha256, digest);
        assert_eq!(fs::read(&resolved1.erofs_path).unwrap(), erofs_bytes);
        assert_eq!(cache.stats().pinned_object_count, 1);

        // 2. Drop guard -> unpins cleanly, blob stays cached on NVMe.
        let cached_path = resolved1.erofs_path.clone();
        drop(resolved1);
        assert_eq!(cache.stats().pinned_object_count, 0);
        assert_eq!(cache.stats().object_count, 1);

        // 3. Warm cache hit works even without re-registering attempt on plane.
        let resolved2 = src.resolve("att-2").await.unwrap();
        assert_eq!(resolved2.erofs_path, cached_path);
        assert_eq!(cache.stats().pinned_object_count, 1);
        drop(resolved2);

        // 4. Corrupt the on-disk cached blob -> streaming SHA-256 check rejects it and re-fetches cleanly.
        fs::write(&cached_path, b"corrupted-bytes").unwrap();
        policies.register_attempt("att-3", budget, read_set);
        let resolved3 = src.resolve("att-3").await.unwrap();
        assert_eq!(fs::read(&resolved3.erofs_path).unwrap(), erofs_bytes);
        drop(resolved3);
        assert_eq!(cache.stats().pinned_object_count, 0);
    }

    #[test]
    fn clamp_lease_respects_wall_deadline_bound() {
        assert_eq!(clamp_lease(500, None), 500);
        assert_eq!(clamp_lease(500, Some(300)), 300);
        assert_eq!(clamp_lease(200, Some(300)), 200);
        assert_eq!(clamp_lease(300, Some(300)), 300);
    }

    #[test]
    fn sanitize_vm_id_maps_underscores_to_hyphens_for_firecracker_jailer() {
        let id = sanitize_vm_id("stage_attempt_01/foo.bar");
        assert_eq!(id, "fc-stage-attempt-01-foo-bar");
        assert!(!id.contains('_'));
        assert!(id.len() <= 64);
        assert!(id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    }

    #[tokio::test]
    async fn firecracker_driver_refuses_build_cache_capsule_fail_closed() {
        use kata_content_plane::build_cache::LocalBuildCacheStore;
        use kata_firecracker_protocol::PinnedArtifact;
        use kata_types::execution_contract::{
            ArtifactId, ArtifactPrivacy, ArtifactRef, BuildCachePolicy, Capsule, CapsuleBudgets,
            CapsuleNetwork, CapsuleProcess, EnvironmentId, GuestAccess, GuestMapping, GuestPath,
            OccurrenceId, PlatformRef, PreparedActionId,
        };
        use kata_types::nix_environment::{
            ClosureEntry, IntegrityPolicy, NarVerification, NixEnvironmentManifest, Provenance,
            RetentionClass, RetentionIntent, StorePath,
        };
        use kata_types::primitives::{ContentHash, ObjectId};
        use kata_types::sandbox::NetPolicy;
        use kata_types::tree_artifact::TreeManifest;

        use crate::materialize::{BlobSource, StorePathKind, StorePathProbe, TreeResolver};

        struct PanicProbe;
        impl StorePathProbe for PanicProbe {
            fn inspect(&self, path: &StorePath) -> KataResult<Option<StorePathKind>> {
                panic!("build_cache must be refused before probing closure {path:?}");
            }
        }
        struct PanicTrees;
        impl TreeResolver for PanicTrees {
            fn tree_manifest(&self, artifact: ArtifactId) -> KataResult<TreeManifest> {
                panic!("build_cache must be refused before resolving {artifact:?}");
            }
            fn tree_reference(&self, artifact: ArtifactId) -> KataResult<ArtifactRef> {
                panic!("build_cache must be refused before referencing {artifact:?}");
            }
        }
        struct PanicBlobs;
        impl BlobSource for PanicBlobs {
            fn read_verified(&self, obj: ObjectId, _: u64, _: u64) -> KataResult<Vec<u8>> {
                panic!("build_cache must be refused before reading {obj:?}");
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let worker_state = dir.path().join("worker-state");
        let basis = FirecrackerMeasuredBasis {
            firecracker: PinnedArtifact {
                store_path: "/nonexistent/firecracker".into(),
                sha256: "1".repeat(64),
            },
            mkfs_erofs: PinnedArtifact {
                store_path: "/nonexistent/mkfs.erofs".into(),
                sha256: "2".repeat(64),
            },
            kernel: PinnedArtifact {
                store_path: "/nonexistent/vmlinux".into(),
                sha256: "3".repeat(64),
            },
            guest_init_sha256: "4".repeat(64),
            boot_args_sha256: "5".repeat(64),
            cpu_template: None,
            kvm_api_version: 12,
        };
        let driver = FirecrackerStageDriver {
            basis,
            binaries: FirecrackerBinaries {
                provider_bin: dir.path().join("nonexistent-provider"),
                guest_init_bin: dir.path().join("nonexistent-init"),
                toolhost_bin: Some(dir.path().join("nonexistent-toolhost")),
                harness_bin: Some(dir.path().join("nonexistent-harness")),
            },
            worker_state: worker_state.clone(),
            erofs_cache_dir_override: None,
            boot_args: "console=ttyS0".to_owned(),
            env_erofs: None,
            jailer: None,
            warm_snapshots: None,
            build_cache_store: None,
            r2_snapshot_sync: None,
            r2_erofs_index: None,
            pending_r2_publishes: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            last_build_cache_metrics: Arc::new(std::sync::Mutex::new(None)),
            last_stage_telemetry: Arc::new(std::sync::Mutex::new(None)),
            lease_deadlines: Arc::default(),
        };

        let store_path = StorePath::new("/nix/store/0000000000000000000000000000000d-fixture")
            .expect("valid store path");
        let platform = PlatformRef::new("x86_64-linux", ContentHash::new([11; 32]));
        let env = NixEnvironmentManifest::new(
            "fc-build-cache-refusal",
            platform.clone(),
            Provenance::StorePaths {
                nixpkgs_attribute: "nixpkgs#pkgsStatic.busybox".into(),
            },
            vec![store_path.clone()],
            vec![ClosureEntry {
                store_path: store_path.clone(),
                nar_hash: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                nar_size: 1024,
                references: Vec::new(),
                ca: None,
            }],
            vec![GuestPath::new(format!("{}/bin", store_path.as_str())).unwrap()],
            IntegrityPolicy {
                verify: NarVerification::NarHashOnly,
                sigs_needed: 0,
                required_signers: Vec::new(),
                allow_unsigned_content_addressed: true,
                verify_contents_at_declare: false,
            },
            ArtifactPrivacy::Public,
            RetentionIntent {
                class: RetentionClass::Cache,
            },
            "nix-store --realise",
        )
        .expect("valid env");

        let map = |p: &str, b: u8| GuestMapping {
            artifact: ArtifactId(ContentHash::new([b; 32])),
            guest_path: GuestPath::new(p.to_owned()).unwrap(),
            access: GuestAccess::ReadWrite,
        };
        let capsule = Capsule::new(
            OccurrenceId(ContentHash::new([1; 32])),
            PreparedActionId(ContentHash::new([2; 32])),
            EnvironmentId(ContentHash::new([3; 32])),
            platform.id(),
            vec![map("/work", 20), map("/out", 21), map("/tmp", 22)],
            CapsuleProcess::Command {
                argv: vec!["/bin/true".into()],
            },
            CapsuleNetwork::Offline,
            None,
            CapsuleBudgets {
                wall_time_ms: 5_000,
                output_bytes: 1024 * 1024,
                memory_bytes: 256 * 1024 * 1024,
                process_count: 64,
                result_bytes: kata_types::execution_contract::CAPSULE_RESULT_BYTES,
                result_entries: kata_types::execution_contract::CAPSULE_RESULT_ENTRIES,
                work_delta_bytes: kata_types::execution_contract::CAPSULE_WORK_DELTA_BYTES,
                work_delta_entries: kata_types::execution_contract::CAPSULE_WORK_DELTA_ENTRIES,
            },
            None,
        )
        .expect("valid capsule")
        .with_build_cache(BuildCachePolicy::read_only("rust-deps").unwrap());

        let req = OciStageRequest {
            capsule: &capsule,
            environment: &env,
            network: NetPolicy::Offline,
            trees: &PanicTrees,
            source: &PanicBlobs,
            probe: &PanicProbe,
            execution_id: ulid::Ulid::new(),
            intake: None,
        };
        let assign_by = Instant::now() + std::time::Duration::from_secs(30);

        // 1. Direct `drive_capsule` without a configured store must refuse fail-closed
        //    with `build_cache_store_unconfigured` BEFORE creating attempt root or spawning.
        let (_tx1, rx1) = tokio::sync::oneshot::channel();
        let err1 = driver
            .drive_capsule("fc-bc-no-store", &req, assign_by, rx1)
            .await
            .err()
            .expect("FirecrackerStageDriver::drive_capsule without store must refuse build_cache");
        match &err1 {
            OciDriveRefusal::PlanRefused(KataError::Validation(msg)) => {
                assert!(
                    msg.contains("build_cache_store_unconfigured"),
                    "expected build_cache_store_unconfigured, got: {msg}"
                );
            }
            other => panic!("expected PlanRefused(Validation), got: {other:?}"),
        }

        // 2. Combining `CapsuleNetwork::Egress` + `build_cache` (even with a real store)
        //    must refuse fail-closed with `build_cache_egress_unsupported`.
        let store = Arc::new(LocalBuildCacheStore::new(dir.path().join("bc-store")).unwrap());
        let egress_capsule = Capsule::new(
            OccurrenceId(ContentHash::new([1; 32])),
            PreparedActionId(ContentHash::new([2; 32])),
            EnvironmentId(ContentHash::new([3; 32])),
            platform.id(),
            vec![map("/work", 20), map("/out", 21), map("/tmp", 22)],
            CapsuleProcess::Command {
                argv: vec!["/bin/true".into()],
            },
            CapsuleNetwork::Egress {
                allowlist: std::collections::BTreeSet::from([
                    kata_types::execution_contract::EgressAuthority::new("example.com", 443)
                        .unwrap(),
                ]),
            },
            None,
            CapsuleBudgets {
                wall_time_ms: 5_000,
                output_bytes: 1024 * 1024,
                memory_bytes: 256 * 1024 * 1024,
                process_count: 64,
                result_bytes: kata_types::execution_contract::CAPSULE_RESULT_BYTES,
                result_entries: kata_types::execution_contract::CAPSULE_RESULT_ENTRIES,
                work_delta_bytes: kata_types::execution_contract::CAPSULE_WORK_DELTA_BYTES,
                work_delta_entries: kata_types::execution_contract::CAPSULE_WORK_DELTA_ENTRIES,
            },
            None,
        )
        .expect("valid egress capsule")
        .with_build_cache(BuildCachePolicy::read_only("rust-deps").unwrap());
        let egress_req = OciStageRequest {
            capsule: &egress_capsule,
            environment: &env,
            network: NetPolicy::Host,
            trees: &PanicTrees,
            source: &PanicBlobs,
            probe: &PanicProbe,
            execution_id: ulid::Ulid::new(),
            intake: None,
        };
        let (_tx2, rx2) = tokio::sync::oneshot::channel();
        let err2 = driver
            .drive_capsule_with_build_cache(
                "fc-bc-egress",
                &egress_req,
                assign_by,
                rx2,
                Some(store),
            )
            .await
            .err()
            .expect("FirecrackerStageDriver must refuse egress + build_cache");
        match &err2 {
            OciDriveRefusal::PlanRefused(KataError::Validation(msg)) => {
                assert!(
                    msg.contains("build_cache_egress_unsupported"),
                    "expected build_cache_egress_unsupported, got: {msg}"
                );
            }
            other => panic!("expected PlanRefused(Validation), got: {other:?}"),
        }

        // 3. `launch_interactive` must refuse `build_cache` with `build_cache_requires_shell`.
        let err3 = driver
            .launch_interactive("fc-bc-interactive", &req)
            .await
            .err()
            .expect("FirecrackerStageDriver::launch_interactive must refuse build_cache");
        match &err3 {
            InteractiveLaunchRefusal::Placement(OciDriveRefusal::PlanRefused(
                KataError::Validation(msg),
            )) => {
                assert!(
                    msg.contains("build_cache_requires_shell"),
                    "expected build_cache_requires_shell, got: {msg}"
                );
            }
            other => panic!("expected build_cache_requires_shell refusal, got: {other:?}"),
        }

        assert!(
            !worker_state.exists(),
            "no attempt root or worker state should be created on early build_cache refusal"
        );
    }

    #[test]
    fn apply_verified_fetched_erofs_binds_shims_and_matches_warm_snapshot_key_without_host_store() {
        use crate::firecracker_snapshot::{
            WarmSnapshotKeyInputs, runtime_rootfs_erofs_cache_path, sha256_file,
        };
        use kata_firecracker_protocol::PinnedArtifact;

        let dir = tempfile::tempdir().unwrap();
        let node_b_cache = dir.path().join("node-b-erofs-cache");
        fs::create_dir_all(&node_b_cache).unwrap();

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
            cpu_template: Some("T2".into()),
            kvm_api_version: 12,
        };
        let executor_term = firecracker_executor_term(&basis).expect("executor term");

        // Stage runtime.erofs and R2-hydrated env.erofs on Node B.
        let rootfs_b =
            runtime_rootfs_erofs_cache_path(&node_b_cache, &basis.guest_init_sha256, None, None);
        fs::write(&rootfs_b, b"deterministic-runtime-erofs").unwrap();
        let rootfs_sha = sha256_file(&rootfs_b).unwrap();

        let env_erofs_b = node_b_cache.join("env-hydrated.erofs");
        fs::write(&env_erofs_b, b"deterministic-env-erofs-from-r2").unwrap();
        let env_sha = sha256_file(&env_erofs_b).unwrap();

        // Closure path that DOES NOT EXIST on Node B's host `/nix/store`!
        let missing_closure = "/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-not-on-node-b";
        let sh_shim = format!("{missing_closure}/bin/sh");
        let bb_shim = format!("{missing_closure}/bin/busybox");
        let env_shim = format!("{missing_closure}/bin/env");
        let ca_shim = format!("{missing_closure}/etc/ssl/certs/ca-bundle.crt");

        // Node A's committed WarmSnapshotKeyInputs carrying the closure's shims.
        let node_a_inputs = WarmSnapshotKeyInputs::from_basis_and_env(
            &executor_term,
            &basis,
            "env-cross-node",
            env_sha.clone(),
            rootfs_sha,
            1,
            128,
            Some(sh_shim.clone()),
            Some(bb_shim.clone()),
            Some(env_shim.clone()),
            Some(ca_shim.clone()),
        );
        let node_a_key = node_a_inputs.derive_key();

        let mut plan_b = FirecrackerVmPlan {
            vm_id: "fc-node-b".into(),
            vcpu_count: 1,
            mem_size_mib: 128,
            work_tmpfs_mib: 32,
            environment_id: "env-cross-node".into(),
            closure_store_paths: vec![missing_closure.to_owned()],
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
            env_cache_dir: node_b_cache.to_string_lossy().into_owned(),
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

        let valid_manifest = ErofsEnvManifest {
            schema: 1,
            label: "env-cross-node".into(),
            system: format!("{}-linux", std::env::consts::ARCH),
            sha256: env_sha.clone(),
            size_bytes: fs::metadata(&env_erofs_b).unwrap().len(),
            roots: vec![missing_closure.to_owned()],
            path_prepend: vec![format!("{missing_closure}/bin")],
            closure_count: 1,
            closure_store_paths: vec![missing_closure.to_owned()],
            busybox_path: Some(bb_shim.clone()),
            sh_path: Some(sh_shim.clone()),
            env_path: Some(env_shim.clone()),
            ssl_cert_file: Some(ca_shim.clone()),
        };

        // Fail-closed checks: wrong system, wrong closure_store_paths, symlink erofs, and outside-/nix/store shim.
        let mut wrong_arch = valid_manifest.clone();
        wrong_arch.system = "riscv64-linux".into();
        assert!(
            validate_fetched_erofs_manifest(&plan_b, &wrong_arch)
                .unwrap_err()
                .to_string()
                .contains("r2_erofs_system_mismatch")
        );

        let mut wrong_closure = valid_manifest.clone();
        wrong_closure.closure_store_paths = vec!["/nix/store/other-closure".into()];
        assert!(
            validate_fetched_erofs_manifest(&plan_b, &wrong_closure)
                .unwrap_err()
                .to_string()
                .contains("r2_erofs_closure_mismatch")
        );

        let mut bad_shim = valid_manifest.clone();
        bad_shim.sh_path = Some("/etc/evil/sh".into());
        assert!(
            validate_fetched_erofs_manifest(&plan_b, &bad_shim)
                .unwrap_err()
                .to_string()
                .contains("r2_erofs_invalid_store_path")
        );

        let sym_erofs = node_b_cache.join("sym.erofs");
        std::os::unix::fs::symlink(&env_erofs_b, &sym_erofs).unwrap();
        let sym_fetched = FetchedErofsEnv {
            erofs_path: sym_erofs,
            manifest: valid_manifest.clone(),
            from_r2: true,
        };
        assert!(
            apply_verified_fetched_erofs_to_plan(&mut plan_b, &sym_fetched)
                .unwrap_err()
                .to_string()
                .contains("r2_erofs_not_regular_file")
        );
        assert!(
            plan_b.env_erofs_path.is_none(),
            "failed apply must not partially mutate plan"
        );

        // Authentic fetched EROFS populates plan shims and derives Node A's exact WarmSnapshotKey
        // even though `missing_closure` does NOT exist on Node B's host disk!
        let fetched = FetchedErofsEnv {
            erofs_path: env_erofs_b.clone(),
            manifest: valid_manifest,
            from_r2: true,
        };
        apply_verified_fetched_erofs_to_plan(&mut plan_b, &fetched)
            .expect("valid fetched EROFS binds cleanly");
        assert_eq!(plan_b.sh_path.as_deref(), Some(sh_shim.as_str()));
        assert_eq!(plan_b.busybox_path.as_deref(), Some(bb_shim.as_str()));
        assert_eq!(plan_b.env_path.as_deref(), Some(env_shim.as_str()));
        assert_eq!(plan_b.ssl_cert_file.as_deref(), Some(ca_shim.as_str()));
        assert_eq!(plan_b.env_erofs_sha256.as_deref(), Some(env_sha.as_str()));

        let (lookup_inputs, lookup_rootfs, lookup_env) =
            derive_plan_snapshot_lookup(&basis, &executor_term, &plan_b)
                .expect("Node B derives WarmSnapshotKey without host /nix/store");
        assert_eq!(lookup_rootfs, rootfs_b);
        assert_eq!(lookup_env, env_erofs_b);
        assert_eq!(
            lookup_inputs.derive_key(),
            node_a_key,
            "Node B MUST derive the exact same WarmSnapshotKey as Node A from hydrated R2 shims"
        );
    }
}
