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
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use kata_agent::adapter::{InteractiveProcess, Signal};
use kata_agent::resource_bounds::{AmbiguousTeardown, TeardownOutcome, TeardownProbe};
use kata_content_contract::ContentPlane;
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
use crate::firecracker_runtime::{
    FirecrackerProviderHandle, certify_firecracker, firecracker_executor_term,
};
use crate::firecracker_snapshot::{
    PinnedWarmSnapshot, WarmSnapshotConfig, WarmSnapshotKeyInputs, WarmSnapshotStore,
    capture_warm_snapshot_for_plan, local_env_erofs_cache_path, runtime_rootfs_erofs_cache_path,
    sha256_file as snapshot_sha256_file,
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

/// Resolved host paths to the three binaries a Firecracker worker invokes.
#[derive(Clone, Debug)]
pub struct FirecrackerBinaries {
    pub provider_bin: PathBuf,
    pub guest_init_bin: PathBuf,
    pub toolhost_bin: Option<PathBuf>,
}

impl FirecrackerBinaries {
    /// Resolve `kata-provider-firecracker`, static musl `kata-vm-init`, and optional
    /// static musl `kata-toolhost` from explicit overrides, environment variables, or
    /// sibling/target paths. Refuses fail-closed if provider or guest init is missing.
    pub fn resolve(
        provider_override: Option<PathBuf>,
        init_override: Option<PathBuf>,
        toolhost_override: Option<PathBuf>,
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
        Ok(Self {
            provider_bin,
            guest_init_bin,
            toolhost_bin,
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

/// Production Firecracker microVM driver implementing [`CapsuleDriver`].
#[derive(Clone, Debug)]
pub struct FirecrackerStageDriver {
    basis: FirecrackerMeasuredBasis,
    binaries: FirecrackerBinaries,
    worker_state: PathBuf,
    erofs_cache_dir_override: Option<PathBuf>,
    boot_args: String,
    env_erofs: Option<FirecrackerEnvErofs>,
    jailer: Option<FirecrackerJailerConfig>,
    warm_snapshots: Option<WarmSnapshotStore>,
    /// The node's live `CLOCK_BOOTTIME` lease deadlines (ADR 0003 §4), bound once a
    /// remote node session's welcome is verified; unbound on a co-located worker.
    lease_deadlines: Arc<std::sync::OnceLock<tokio::sync::watch::Receiver<u64>>>,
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

    /// Resolve a verified [`PinnedWarmSnapshot`] for `plan` (or capture one when
    /// `capture_on_miss` is enabled), failing closed back to `None` (cold boot)
    /// on any mismatch, corruption, or unsupported mode (such as `jailer`).
    fn resolve_warm_snapshot_for_plan(
        &self,
        plan: &FirecrackerVmPlan,
        capture_spool_dir: &Path,
    ) -> Option<PinnedWarmSnapshot> {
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

        let cache_dir = Path::new(&plan.env_cache_dir);
        let toolhost_sha = plan
            .toolhost_path
            .as_deref()
            .and_then(|p| snapshot_sha256_file(Path::new(p)).ok());
        let rootfs_path = runtime_rootfs_erofs_cache_path(
            cache_dir,
            &self.basis.guest_init_sha256,
            toolhost_sha.as_deref(),
        );
        let (env_path, env_sha) = if let (Some(p), Some(sha)) = (
            plan.env_erofs_path.as_deref(),
            plan.env_erofs_sha256.as_deref(),
        ) {
            (PathBuf::from(p), Some(sha.to_owned()))
        } else {
            let p = local_env_erofs_cache_path(
                cache_dir,
                &plan.environment_id,
                &plan.closure_store_paths,
            );
            let sha = snapshot_sha256_file(&p).ok();
            (p, sha)
        };

        if rootfs_path.is_file()
            && env_path.is_file()
            && let (Ok(rootfs_sha), Some(env_sha)) = (snapshot_sha256_file(&rootfs_path), env_sha)
        {
            let inputs = WarmSnapshotKeyInputs::from_basis_and_env(
                &executor_term,
                &self.basis,
                &plan.environment_id,
                env_sha,
                rootfs_sha,
                plan.vcpu_count,
                plan.mem_size_mib,
                plan.sh_path.clone(),
                plan.busybox_path.clone(),
                plan.env_path.clone(),
                plan.ssl_cert_file.clone(),
            );
            match store.acquire_verified(&inputs) {
                Ok(Some(pinned)) => return Some(pinned),
                Ok(None) => {}
                Err(refusal) => {
                    tracing::warn!(
                        %refusal,
                        "firecracker warm snapshot refused fail-closed; falling back to cold boot"
                    );
                }
            }
        }

        if store.config().capture_on_miss {
            let mut cap_plan = plan.clone();
            cap_plan.vm_id = format!("{}-cap", plan.vm_id);
            match capture_warm_snapshot_for_plan(
                store,
                &self.binaries.provider_bin,
                &self.basis,
                &executor_term,
                cap_plan,
                capture_spool_dir,
            ) {
                Ok((pinned, _)) => return Some(pinned),
                Err(err) => {
                    tracing::warn!(
                        %err,
                        "firecracker warm snapshot capture failed; falling back to cold boot"
                    );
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
            env_cache_dir: self.erofs_cache_dir().to_string_lossy().into_owned(),
            work_dir: work_dir.to_string_lossy().into_owned(),
            out_dir: Some(out_dir.to_string_lossy().into_owned()),
            work_max_bytes: budgets.work_delta_bytes.max(16 * 1024 * 1024),
            work_max_entries: u64::from(budgets.work_delta_entries.max(4096)),
            state_root: state_root.to_string_lossy().into_owned(),
            cgroup_parent,
            boot_args: self.boot_args.clone(),
            egress_allow,
            measured_basis: self.basis.clone(),
            snapshot: None,
            mode,
        }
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
        mut cancel: tokio::sync::oneshot::Receiver<String>,
    ) -> Result<OciStageOutput, OciDriveRefusal> {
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

        let resolved_env = match &self.env_erofs {
            Some(src) => match src.resolve(attempt_tag).await {
                Ok(env) => Some(env),
                Err(err) => {
                    attempt_root.remove(attempt_tag, "env_erofs_unavailable");
                    return Err(OciDriveRefusal::ProviderLaunchRefused(err));
                }
            },
            None => None,
        };
        let vm_cgroup = try_create_vm_cgroup(attempt_tag);
        let cgroup_str = vm_cgroup.as_ref().map(|p| p.to_string_lossy().into_owned());
        let is_egress = matches!(request.capsule.network(), CapsuleNetwork::Egress { .. });
        let shell_env = if request.capsule.shell_capture().is_some() {
            vec![(
                kata_types::execution_contract::KATA_OUTPUT_JSON_ENV.to_owned(),
                kata_types::execution_contract::SHELL_OUTPUT_JSON_GUEST_PATH.to_owned(),
            )]
        } else {
            Vec::new()
        };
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
        let snapshot_pin = if self.warm_snapshots.is_some() {
            let driver_clone = self.clone();
            let plan_clone = plan.clone();
            let cap_spool = state_root.join("snap-capture-spool");
            tokio::task::spawn_blocking(move || {
                driver_clone.resolve_warm_snapshot_for_plan(&plan_clone, &cap_spool)
            })
            .await
            .ok()
            .flatten()
        } else {
            None
        };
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
        let assign_id_clone = assignment_id.clone();

        let launched_join = tokio::task::spawn_blocking(move || {
            let mut handle = FirecrackerProviderHandle::spawn_with_jailer(
                &provider_bin,
                basis.clone(),
                jailer.as_ref(),
            )?;
            let first = handle.assign_and_wait_accepted(
                &assign_id_clone,
                plan.clone(),
                capture.clone(),
                lease_ns,
            );
            match first {
                Ok(vmm_pid) => Ok::<_, KataError>((handle, vmm_pid)),
                Err(err) if plan.snapshot.is_some() => {
                    tracing::warn!(
                        %err,
                        "firecracker warm snapshot restore failed at provider; falling back to cold boot"
                    );
                    drop(handle);
                    let mut cold_plan = plan;
                    cold_plan.snapshot = None;
                    let mut cold_handle = FirecrackerProviderHandle::spawn_with_jailer(
                        &provider_bin,
                        basis,
                        jailer.as_ref(),
                    )?;
                    let vmm_pid = cold_handle.assign_and_wait_accepted(
                        &assign_id_clone,
                        cold_plan,
                        capture,
                        lease_ns,
                    )?;
                    Ok((cold_handle, vmm_pid))
                }
                Err(err) => Err(err),
            }
        })
        .await;
        let launched = match launched_join {
            Ok(res) => res,
            Err(e) => {
                if let Some(ref dir) = vm_cgroup {
                    let _ = fs::remove_dir(dir);
                }
                attempt_root.remove(attempt_tag, "provider_launch_refused");
                return Err(OciDriveRefusal::ProviderLaunchRefused(KataError::Internal(
                    format!("join firecracker launch task: {e}"),
                )));
            }
        };

        let (handle, vmm_pid) = match launched {
            Ok(pair) => pair,
            Err(err) => {
                if let Some(ref dir) = vm_cgroup {
                    let _ = fs::remove_dir(dir);
                }
                attempt_root.remove(attempt_tag, "provider_launch_refused");
                return Err(OciDriveRefusal::ProviderLaunchRefused(err));
            }
        };

        // Keep `snapshot_pin` alive across the entire VM lifecycle so LRU eviction
        // cannot delete `mem.bin` while this clone is running.
        let _snapshot_pin = snapshot_pin;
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
        let snapshot_pin = if self.warm_snapshots.is_some() {
            let driver_clone = self.clone();
            let plan_clone = plan.clone();
            let cap_spool = state_root.join("snap-capture-spool");
            tokio::task::spawn_blocking(move || {
                driver_clone.resolve_warm_snapshot_for_plan(&plan_clone, &cap_spool)
            })
            .await
            .ok()
            .flatten()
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
        let assign_id_clone = assignment_id.clone();

        let launched_join = tokio::task::spawn_blocking(move || {
            let mut handle = FirecrackerProviderHandle::spawn_with_jailer(
                &provider_bin,
                basis.clone(),
                jailer.as_ref(),
            )?;
            let first = handle.assign_and_wait_accepted(
                &assign_id_clone,
                plan.clone(),
                capture.clone(),
                lease_ns,
            );
            match first {
                Ok(vmm_pid) => Ok::<_, KataError>((handle, vmm_pid)),
                Err(err) if plan.snapshot.is_some() => {
                    tracing::warn!(
                        %err,
                        "firecracker warm snapshot interactive restore failed; falling back to cold boot"
                    );
                    drop(handle);
                    let mut cold_plan = plan;
                    cold_plan.snapshot = None;
                    let mut cold_handle = FirecrackerProviderHandle::spawn_with_jailer(
                        &provider_bin,
                        basis,
                        jailer.as_ref(),
                    )?;
                    let vmm_pid = cold_handle.assign_and_wait_accepted(
                        &assign_id_clone,
                        cold_plan,
                        capture,
                        lease_ns,
                    )?;
                    Ok((cold_handle, vmm_pid))
                }
                Err(err) => Err(err),
            }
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

        let (handle, vmm_pid) = match launched {
            Ok(pair) => pair,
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
}
