//! Outbound-dialing Remote Node Session runner for `kata-worker connect`
//! (ADR 0003 §3–§4, ADR 0005 Layer 3).
//!
//! Connects a standalone `kata-node` execution host outbound over WebSocket to
//! `kata-control --node-session-listen` (requiring zero inbound firewall ports
//! on the execution host), performs mutual Ed25519 authentication against the
//! pinned control-plane verifying key, maintains `CLOCK_BOOTTIME` lease
//! renewals, persists durable intake state, keeps running capsules alive across
//! transient disconnects or `kata-control` restarts via `HelloMode::Resume`
//! within `NodeLeaseWindow`, and falls back to container teardown + cgroup
//! sweep + incremented-incarnation `Hello` on `LeaseLapsed` or lease expiry.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use kata_crypto::{SigningKey, VerifyingKey};
use kata_node_session::{
    CompileBundleRequest, CompileBundleResult, GatewaySliceGrant, HelloMode, NodeAvailability,
    NodeIntakeJournal, NodeSessionClientConfig, NodeToControlFrame, RemoteNodeClient, SessionError,
    boottime_ns, validate_compile_bundle_request, validate_node_availability,
};
use kata_transport::WorkerSideTransport;
use kata_transport::types::{DispatchFrame, WorkerControl, WorkerMessage};
use kata_types::error::{KataError, KataResult};
use parking_lot::Mutex;
use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};
use ulid::Ulid;

use crate::capsule_route::CapsuleRoute;
use crate::owner_home::KataLoginsDir;
use crate::worker_loop::{WorkerLoopHooks, worker_loop_with_hooks};

const RESUMABLE_CHANNEL_CAPACITY: usize = 256;

/// How this remote node resolves capsule inputs and publishes outputs.
#[derive(Debug, Clone)]
pub enum RemoteNodePlanesMode {
    /// Co-located/shared local data directory (`cas.db` + `operational.db`).
    LocalDataDir(PathBuf),
    /// Zero-shared-filesystem remote HTTP Content Plane (`kata-control --content-plane-listen`).
    RemoteHttp {
        /// Base URL of the Content Plane server (e.g. `http://100.114.225.41:8450`).
        url: String,
        /// Bearer token authenticating node content requests.
        bearer_token: String,
    },
}

pub use kata_gateway_contract::CfAccessAuth;
pub use kata_node_session::MAX_WS_COMPILE_BUNDLE_RESULT_BYTES;

/// Configuration for `kata-worker connect` dialing `kata-control` outbound.
#[derive(Clone)]
pub struct RemoteNodeConnectConfig {
    /// Outbound WebSocket URL of `kata-control` (`ws://...` or `wss://...`).
    pub control_url: String,
    /// Pinned Ed25519 verifying key of `kata-control`.
    pub control_public_key: VerifyingKey,
    /// Owner-only Ed25519 signing seed file for this node (`node.ed25519.key`).
    pub node_key_file: PathBuf,
    /// Owner-only state directory holding `intake_journal.db`, `generation.txt`, and `incarnation.txt`.
    pub state_dir: PathBuf,
    /// Embedded build release identity (`<semver>+<blake3_digest>`) from `kata-release-digest`.
    pub release: String,
    /// Content/index plane resolution mode (local data dir or remote HTTP Content Plane).
    pub planes: RemoteNodePlanesMode,
    /// Concurrent stage execution slots advertised to `kata-control`.
    pub slots: u32,
    /// Heartbeat cadence emitted over the WebSocket session.
    pub heartbeat_period: Duration,
    /// Kata logins directory for `credential.source = "kata_login"` turns.
    pub logins_dir: KataLoginsDir,
    /// Isolation class this node executes and advertises in `NodeHello` (ADR 0006).
    pub isolation_class: kata_types::sandbox::IsolationClass,
    /// Resolved Firecracker provider/init/toolhost binaries (required when
    /// `isolation_class == IsolationClass::MicroVm`).
    pub firecracker_binaries: Option<crate::firecracker_driver::FirecrackerBinaries>,
    /// Optional prebuilt or ContentPlane/R2-cached `/nix/store` EROFS image for
    /// Firecracker microVM attempts (ADR 0006 v2).
    pub firecracker_env_erofs: Option<crate::firecracker_driver::FirecrackerEnvErofs>,
    /// Optional NVMe directory override caching Firecracker runtime & env EROFS images.
    pub firecracker_cache_dir: Option<PathBuf>,
    /// Optional Firecracker `jailer` confinement for `--mode system` KVM nodes (ADR 0006 §1).
    pub firecracker_jailer: Option<kata_types::config::FirecrackerJailerConfig>,
    /// Optional digest-pinned Firecracker warm snapshot store configuration (ADR 0006 §7).
    pub firecracker_warm_snapshots: Option<crate::capsule_route::FirecrackerWarmSnapshotsOptions>,
    /// Optional cross-node Cloudflare R2 warm snapshot synchronizer (ADR 0006 §7).
    pub firecracker_r2_snapshot_sync:
        Option<Arc<kata_content_plane::firecracker_r2::R2WarmSnapshotSync>>,
    /// Optional cross-node Cloudflare R2 EROFS environment index (ADR 0006 §7).
    pub firecracker_r2_erofs_index:
        Option<Arc<kata_content_plane::firecracker_r2::R2ErofsEnvIndex>>,
    /// Optional Content-Plane build-cache store (`LocalBuildCacheStore` or `R2BuildCacheStore`)
    /// wired into `OciStageDriver::with_build_cache_store` and
    /// `FirecrackerStageDriver::with_build_cache_store` (ADR 0007).
    pub build_cache_store: Option<Arc<dyn kata_content_plane::build_cache::BuildCacheStore>>,
    /// Optional Cloudflare Access Service Token headers attached when dialing
    /// `ControlDO` behind Cloudflare Access Service Auth (`--control-url wss://...`).
    pub control_cf_access: Option<kata_gateway_contract::CfAccessAuth>,
    /// Optional strict Model Gateway URL or comma-separated allowlist
    /// (`--gateway-url` / `KATA_GATEWAY_URL`, ADR 0009).
    /// Enforces zero-credential gateway mode on this node's [`AgentCredentialSource`].
    pub gateway_url: Option<String>,
    /// Optional Cloudflare Access Service Token headers attached when dialing
    /// a Model Gateway behind Cloudflare Access Service Auth.
    pub gateway_cf_access: Option<kata_gateway_contract::CfAccessAuth>,
    /// Availability class advertised to `kata-control` (`always_on` or
    /// `intermittent`, ADR 0008).
    pub availability: NodeAvailability,
    /// Bounded `CLOCK_BOOTTIME` suspend window (ADR 0008). Must be
    /// `Duration::ZERO` for `AlwaysOn` and `1ms..=MAX_SUSPEND_WINDOW_MS` for
    /// `Intermittent`.
    pub suspend_window: Duration,
}

impl std::fmt::Debug for RemoteNodeConnectConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteNodeConnectConfig")
            .field("control_url", &self.control_url)
            .field("state_dir", &self.state_dir)
            .field("release", &self.release)
            .field("planes", &self.planes)
            .field("slots", &self.slots)
            .field("isolation_class", &self.isolation_class)
            .field("availability", &self.availability)
            .field("suspend_window", &self.suspend_window)
            .field(
                "firecracker_warm_snapshots",
                &self.firecracker_warm_snapshots,
            )
            .field(
                "firecracker_r2_sync",
                &self.firecracker_r2_snapshot_sync.is_some(),
            )
            .field(
                "build_cache_backend",
                &self.build_cache_store.as_ref().map(|s| s.backend_name()),
            )
            .field("gateway_url", &self.gateway_url)
            .finish_non_exhaustive()
    }
}

/// Validate a single Model Gateway base URL (`http://`, `https://`, `ws://`, or `wss://`)
/// with a non-empty host and no userinfo, query, fragment, comma, or control characters.
pub fn validate_gateway_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("--gateway-url (KATA_GATEWAY_URL) must not be empty");
    }
    if trimmed.contains(['\r', '\n', ',']) {
        anyhow::bail!("--gateway-url (KATA_GATEWAY_URL) must not contain CR/LF or commas");
    }
    let parsed = reqwest::Url::parse(trimmed).with_context(|| {
        format!("--gateway-url (KATA_GATEWAY_URL) {trimmed:?} is not a valid URL")
    })?;
    if !matches!(parsed.scheme(), "http" | "https" | "ws" | "wss")
        || !parsed.has_host()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        anyhow::bail!(
            "--gateway-url (KATA_GATEWAY_URL) {trimmed:?} must be an http(s) or ws(s) URL with a \
             host and no userinfo, query, or fragment"
        );
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

/// Validate a single Model Gateway URL or comma-separated hybrid multi-gateway
/// allowlist (`--gateway-url` / `KATA_GATEWAY_URL`). Every entry must pass
/// [`validate_gateway_url`] (empty comma entries fail closed).
pub fn validate_gateway_urls(raw: &str) -> Result<String> {
    let mut normalized = Vec::new();
    for entry in raw.split(',') {
        let valid = validate_gateway_url(entry)?;
        if !normalized.contains(&valid) {
            normalized.push(valid);
        }
    }
    Ok(normalized.join(","))
}

/// Generate a fresh Ed25519 node signing key in memory without touching disk.
#[must_use]
pub fn generate_node_key() -> SigningKey {
    let entropy = kata_crypto::generate_shared_secret();
    let digest = kata_crypto::blake3_bytes(entropy.as_bytes());
    let seed: [u8; 32] = digest
        .as_bytes()
        .try_into()
        .expect("blake3 digest is 32 bytes");
    SigningKey::from_seed(seed)
}

/// Read an existing Ed25519 node signing key from `key_path` without mutating disk.
pub fn load_node_key(key_path: &Path) -> Result<SigningKey> {
    let raw = std::fs::read_to_string(key_path)
        .with_context(|| format!("read node key {}", key_path.display()))?;
    let seed_bytes = hex::decode(raw.trim())
        .with_context(|| format!("decode hex seed in {}", key_path.display()))?;
    let seed: [u8; 32] = seed_bytes.try_into().map_err(|_| {
        anyhow::anyhow!(
            "node key {} must be 32 bytes (64 hex chars)",
            key_path.display()
        )
    })?;
    Ok(SigningKey::from_seed(seed))
}

/// Atomically persist an Ed25519 node signing key (`0600` from creation) and
/// its sibling `.pub` verifying key (`0644`) via sibling temp file + `sync_all`
/// + `rename`.
pub fn write_node_key_atomic(key_path: &Path, signing_key: &SigningKey) -> Result<()> {
    if let Some(parent) = key_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create node key directory {}", parent.display()))?;
    }
    let key_hex = format!("{}\n", hex::encode(signing_key.to_bytes()));
    write_file_atomic_with_mode(key_path, key_hex.as_bytes(), 0o600)
        .with_context(|| format!("write node key {}", key_path.display()))?;

    let pub_path = key_path.with_extension("pub");
    let pub_hex = format!("{}\n", hex::encode(signing_key.verifying_key().to_bytes()));
    write_file_atomic_with_mode(&pub_path, pub_hex.as_bytes(), 0o644)
        .with_context(|| format!("write node pubkey {}", pub_path.display()))?;
    Ok(())
}

/// Load an existing owner-only Ed25519 node signing key or generate a new one
/// (atomically writing `0600` seed hex from creation and sibling `.pub`
/// verifying key hex).
pub fn load_or_create_node_key(key_path: &Path) -> Result<SigningKey> {
    if let Some(parent) = key_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create node key directory {}", parent.display()))?;
    }
    if key_path.exists() {
        let signing_key = load_node_key(key_path)?;
        let pub_path = key_path.with_extension("pub");
        let pub_hex = format!("{}\n", hex::encode(signing_key.verifying_key().to_bytes()));
        write_file_atomic_with_mode(&pub_path, pub_hex.as_bytes(), 0o644)
            .with_context(|| format!("write node pubkey {}", pub_path.display()))?;
        Ok(signing_key)
    } else {
        let signing_key = generate_node_key();
        write_node_key_atomic(key_path, &signing_key)?;
        Ok(signing_key)
    }
}

fn write_file_atomic_with_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::io::Write as _;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Ulid::new()));

    let write_res: Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(mode);
        }
        let mut f = opts
            .open(&tmp_path)
            .with_context(|| format!("create temp file {}", tmp_path.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("commit {}", path.display()));
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

/// Parse an Ed25519 verifying key either from a 64-char hex string or a `.pub` file path.
pub fn parse_verifying_key_or_file(raw: &str) -> Result<VerifyingKey> {
    let trimmed = raw.trim();
    let hex_str = if Path::new(trimmed).is_file() {
        std::fs::read_to_string(trimmed)
            .with_context(|| format!("read public key file {trimmed}"))?
    } else {
        trimmed.to_owned()
    };
    let bytes = hex::decode(hex_str.trim()).context("decode Ed25519 verifying key hex")?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 verifying key must be 32 bytes (64 hex chars)"))?;
    VerifyingKey::from_bytes(arr).map_err(|err| anyhow::anyhow!("invalid Ed25519 key: {err}"))
}

/// Load or mint the durable node storage `generation` inside `state_dir`, and
/// durably advance the monotonic `incarnation` counter within that generation.
///
/// Wiping `state_dir` while preserving the separate `<identity_dir>` mints a
/// fresh positive `generation` (distinct from the previous one), matching
/// ADR 0003 §2 & §4.
fn next_durable_incarnation(state_dir: &Path) -> Result<(u64, u64)> {
    std::fs::create_dir_all(state_dir)
        .with_context(|| format!("create node state dir {}", state_dir.display()))?;

    let gen_path = state_dir.join("generation.txt");
    let generation: u64 = if gen_path.exists() {
        let parsed: u64 = std::fs::read_to_string(&gen_path)
            .with_context(|| format!("read {}", gen_path.display()))?
            .trim()
            .parse()
            .with_context(|| format!("parse generation in {}", gen_path.display()))?;
        parsed.max(1)
    } else {
        // Fresh storage generation combining wall time and ULID entropy (positive u63).
        let bytes = Ulid::new().to_bytes();
        let raw = u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[14], bytes[15],
        ]);
        let minted = (raw & 0x7FFF_FFFF_FFFF_FFFF).max(1);
        let tmp = state_dir.join("generation.txt.tmp");
        {
            use std::io::Write as _;
            let mut f =
                std::fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
            writeln!(f, "{minted}")?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &gen_path)
            .with_context(|| format!("commit generation {}", gen_path.display()))?;
        minted
    };

    let path = state_dir.join("incarnation.txt");
    let prev: u64 = if path.exists() {
        std::fs::read_to_string(&path)
            .with_context(|| format!("read {}", path.display()))?
            .trim()
            .parse()
            .with_context(|| format!("parse incarnation in {}", path.display()))?
    } else {
        0
    };
    let next = prev.saturating_add(1);
    let tmp = state_dir.join("incarnation.txt.tmp");
    {
        use std::io::Write as _;
        let mut f =
            std::fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        writeln!(f, "{next}")?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &path)
        .with_context(|| format!("commit incarnation {}", path.display()))?;
    Ok((generation, next))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReconnectOutcome {
    /// Operator signal requested clean node shutdown.
    Shutdown,
    /// Control plane explicitly revoked this node (`node_revoked`).
    Revoked,
    /// Control refused `Resume` with `lease_lapsed` OR the node's local
    /// `CLOCK_BOOTTIME` lease deadline expired; caller must drain containers,
    /// sweep stale cgroups, bump incarnation, and re-dial with fresh `Hello`.
    LeaseLapsed,
}

fn is_durable_worker_message(msg: &WorkerMessage) -> bool {
    !matches!(
        msg,
        WorkerMessage::Heartbeat(_) | WorkerMessage::CapsuleProgress { .. }
    )
}

fn durable_message_attempt(msg: &WorkerMessage) -> Option<Ulid> {
    if is_durable_worker_message(msg) {
        msg.fenced_attempt().map(|(attempt_id, _)| attempt_id)
    } else {
        None
    }
}

fn inc_pending_delivery(pending: &Mutex<HashMap<Ulid, usize>>, msg: &WorkerMessage) {
    if let Some(id) = durable_message_attempt(msg) {
        *pending.lock().entry(id).or_insert(0) += 1;
    }
}

fn dec_pending_delivery(pending: &Mutex<HashMap<Ulid, usize>>, msg: &WorkerMessage) {
    if let Some(id) = durable_message_attempt(msg) {
        let mut map = pending.lock();
        if let Some(count) = map.get_mut(&id) {
            if *count <= 1 {
                map.remove(&id);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Resumable [`WorkerSideTransport`] wrapper around a swappable
/// [`RemoteNodeClient`] for one `(generation, incarnation)` (ADR 0003 §4).
///
/// When the WebSocket drops transiently (network blip or `kata-control` restart)
/// while the local `CLOCK_BOOTTIME` lease is still valid:
/// * Keeps `dispatch_rx` / `control_rx` open so `worker_loop` keeps live OCI
///   containers running uninterrupted.
/// * Buffers durable outbound `WorkerMessage`s (`CompletedCapsule`, `Failed`,
///   `Checkpoint`, `Recovery`) and flushes them FIFO after `Resume` succeeds.
/// * Publishes renewed `LeaseUntil{D}` deadlines onto `lease_deadline_tx` and
///   updated `(control_generation, control_incarnation)` onto `control_identity_tx`.
/// * Closes `dispatch_rx` / `control_rx` ONLY on explicit `Revoked`,
///   `LeaseLapsed`, local lease deadline expiry, or operator shutdown.
struct ResumableNodeTransport {
    dispatch_rx: tokio::sync::Mutex<mpsc::Receiver<DispatchFrame>>,
    control_rx: tokio::sync::Mutex<mpsc::Receiver<WorkerControl>>,
    outbound_tx: mpsc::Sender<WorkerMessage>,
    pending_delivery: Arc<Mutex<HashMap<Ulid, usize>>>,
    alive: Arc<AtomicBool>,
    local_shutdown_tx: watch::Sender<bool>,
}

struct ResumableSliceRefiller {
    current: Arc<Mutex<Option<kata_node_session::RemoteSliceRefillHandle>>>,
    session_changed: Arc<tokio::sync::Notify>,
    alive: Arc<AtomicBool>,
}

impl ResumableSliceRefiller {
    fn new() -> Self {
        Self {
            current: Arc::new(Mutex::new(None)),
            session_changed: Arc::new(tokio::sync::Notify::new()),
            alive: Arc::new(AtomicBool::new(true)),
        }
    }

    fn set_handle(&self, handle: Option<kata_node_session::RemoteSliceRefillHandle>) {
        *self.current.lock() = handle;
        self.session_changed.notify_waiters();
    }

    fn terminate(&self) {
        self.alive.store(false, Ordering::Release);
        *self.current.lock() = None;
        self.session_changed.notify_waiters();
    }
}

#[async_trait::async_trait]
impl kata_login_store::SliceRefillRequester for ResumableSliceRefiller {
    async fn request_refill(
        &self,
        slice_id: &str,
        attempt_id: &str,
    ) -> kata_login_store::GatewayRefillOutcome {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            if !self.alive.load(Ordering::Acquire) {
                return kata_login_store::GatewayRefillOutcome::Fenced {
                    reason: "remote node session terminated".to_owned(),
                };
            }
            let handle = self.current.lock().clone();
            if let Some(h) = handle {
                let Ok(rpc) = tokio::time::timeout_at(
                    deadline,
                    h.request_slice_refill(slice_id.to_owned(), attempt_id.to_owned(), None, None),
                )
                .await
                else {
                    return kata_login_store::GatewayRefillOutcome::Fenced {
                        reason: "timed out awaiting SliceRefillResult from kata-control".to_owned(),
                    };
                };
                match rpc {
                    Ok(kata_node_session::SliceRefillOutcome::Granted {
                        granted_tokens,
                        granted_cost_micros,
                    }) => {
                        return kata_login_store::GatewayRefillOutcome::Refilled {
                            added_tokens: granted_tokens.unwrap_or(0),
                            added_cost_micros: granted_cost_micros.unwrap_or(0),
                        };
                    }
                    Ok(kata_node_session::SliceRefillOutcome::Denied { code, reason }) => {
                        return match code.as_str() {
                            "bound_exhausted" => {
                                kata_login_store::GatewayRefillOutcome::Exhausted { reason }
                            }
                            "scope_frozen" => {
                                kata_login_store::GatewayRefillOutcome::Frozen { reason }
                            }
                            _ => kata_login_store::GatewayRefillOutcome::Fenced { reason },
                        };
                    }
                    Err(err) => {
                        if !self.alive.load(Ordering::Acquire)
                            || tokio::time::Instant::now() >= deadline
                        {
                            return kata_login_store::GatewayRefillOutcome::Fenced {
                                reason: format!("slice refill transport failed: {err}"),
                            };
                        }
                        // Transient WS drop during Resume — wait briefly for the resumed session.
                        let _ = tokio::time::timeout(
                            Duration::from_millis(200),
                            self.session_changed.notified(),
                        )
                        .await;
                        continue;
                    }
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return kata_login_store::GatewayRefillOutcome::Fenced {
                    reason: "timed out waiting for resumed kata-control session during SliceRefill"
                        .to_owned(),
                };
            }
            let _ =
                tokio::time::timeout(Duration::from_millis(200), self.session_changed.notified())
                    .await;
        }
    }
}

/// Compute the local `CLOCK_BOOTTIME` suspend-window deadline for an
/// `Intermittent` node that disconnected at `disconnect_boottime_ns` while its
/// normal live lease deadline was `live_lease_deadline_ns` (ADR 0008).
///
/// Returns `None` if the live lease had already expired before disconnect.
/// Otherwise returns `min(disconnect_boottime_ns + suspend_window, live_lease_deadline_ns + suspend_window)`,
/// which is strictly `< control.settle_after_ns()` under `L_eff = L + suspend_window`.
#[must_use]
pub fn compute_intermittent_suspend_deadline_ns(
    disconnect_boottime_ns: u64,
    live_lease_deadline_ns: u64,
    suspend_window: Duration,
) -> Option<u64> {
    if disconnect_boottime_ns >= live_lease_deadline_ns {
        return None;
    }
    let suspend_ns = u64::try_from(suspend_window.as_nanos()).unwrap_or(u64::MAX);
    let max_allowed = live_lease_deadline_ns.saturating_add(suspend_ns);
    Some(
        disconnect_boottime_ns
            .saturating_add(suspend_ns)
            .min(max_allowed),
    )
}

/// Handle a digest-verified Starlark `CompileBundle` offload request fail-closed
/// (ADR 0009 Part 2).
///
/// Validates every path (clean relative POSIX, zero `..` / absolute / NUL),
/// aggregate source size (`<= 4 MiB`), entry presence, subworkflow targets,
/// `expected_program_hash`, `deployment_facts_json`, and canonical sorted
/// `BLAKE3` bundle digest BEFORE spawning `kata-eval-child`. Enforces
/// [`MAX_WS_COMPILE_BUNDLE_RESULT_BYTES`] (900 KiB safe margin under Cloudflare's
/// 1 MiB WebSocket message cap) and signs every response (both success and error)
/// with `node_signing_key`.
#[must_use]
pub fn handle_compile_bundle_request(
    req: &CompileBundleRequest,
    eval_child_program: &kata_eval_child::EvalChildProgram,
    node_signing_key: &SigningKey,
) -> CompileBundleResult {
    let sign_err = |err: String| {
        let mut res = CompileBundleResult {
            request_id: req.request_id.clone(),
            bundle_digest_hex: req.bundle_digest_hex.clone(),
            program_digest_hex: None,
            program_json: None,
            error: Some(err),
            signature_hex: None,
        };
        res.sign(node_signing_key);
        res
    };

    if let Err(err) = validate_compile_bundle_request(req) {
        return sign_err(err);
    }

    let expected_program_hash = match req.expected_program_hash.as_deref() {
        Some(raw) => match raw.parse::<kata_types::primitives::ContentHash>() {
            Ok(hash) => Some(hash),
            Err(err) => {
                return sign_err(format!(
                    "bundle_invalid_expected_program_hash: {raw:?}: {err}"
                ));
            }
        },
        None => None,
    };

    let deployment_facts = match req.deployment_facts_json.as_deref() {
        Some(raw) => {
            match kata_types::deployment_facts::DeploymentFacts::from_json_bytes(raw.as_bytes()) {
                Ok(facts) => Some(facts),
                Err(err) => {
                    return sign_err(format!("bundle_invalid_deployment_facts: {err}"));
                }
            }
        }
        None => None,
    };

    let bundle = match kata_types::bundle::SourceBundle::new(
        req.entry_file.clone(),
        req.source_files.clone(),
        req.subworkflows.clone(),
        expected_program_hash,
    ) {
        Ok(bundle) => bundle,
        Err(err) => return sign_err(err.to_string()),
    };

    let program = match kata_eval_child::compile_source_bundle_confined(
        eval_child_program,
        kata_eval_child::EvalChildLimits::default(),
        &bundle,
        deployment_facts.as_ref(),
    ) {
        Ok(program) => program,
        Err(err) => return sign_err(err.to_string()),
    };

    let program_digest_hex = hex::encode(program.program_hash.as_bytes());
    let program_json = match serde_json::to_string(&program) {
        Ok(json) => json,
        Err(err) => return sign_err(format!("serialize_compiled_program: {err}")),
    };

    let mut result = CompileBundleResult {
        request_id: req.request_id.clone(),
        bundle_digest_hex: req.bundle_digest_hex.clone(),
        program_digest_hex: Some(program_digest_hex),
        program_json: Some(program_json),
        error: None,
        signature_hex: None,
    };
    result.sign(node_signing_key);

    // Measure the exact serialized WebSocket wire frame size (including JSON string
    // escaping of `program_json` and the 128-hex-char Ed25519 signature) so we never
    // exceed Cloudflare's 1 MiB WebSocket message cap.
    let wire_frame = NodeToControlFrame::BundleCompiled {
        request_id: result.request_id.clone(),
        bundle_digest_hex: result.bundle_digest_hex.clone(),
        program_digest_hex: result.program_digest_hex.clone(),
        program_json: result.program_json.clone(),
        error: None,
        signature_hex: result.signature_hex.clone(),
    };
    match serde_json::to_vec(&wire_frame) {
        Ok(encoded) if encoded.len() > MAX_WS_COMPILE_BUNDLE_RESULT_BYTES => sign_err(format!(
            "compile_bundle_result_too_large: serialized BundleCompiled frame ({} bytes) \
             exceeds cap {MAX_WS_COMPILE_BUNDLE_RESULT_BYTES} bytes",
            encoded.len()
        )),
        Ok(_) => result,
        Err(err) => sign_err(format!("serialize_bundle_compiled_frame: {err}")),
    }
}

/// Upper bound on any `CLOCK_MONOTONIC` timer tick inside the reconnect loop
/// so waking from host S3 sleep immediately re-checks `CLOCK_BOOTTIME` within
/// <= 500 ms rather than wedging on a long monotonic sleep (ADR 0008).
const BOOTTIME_POLL_CAP: Duration = Duration::from_millis(500);

/// RAII guard over held capsule cgroups frozen during an `Intermittent` node's
/// disconnect window (ADR 0008).
///
/// Backed by [`crate::oci_cgroup::ActiveCapsuleCgroups`] so any cgroup that
/// raced into `register(...)` concurrently with disconnect is ALSO covered:
/// * On successful `Resume` + `Welcome`, [`Self::thaw_all`] runs `thaw_cgroup`
///   on `tokio::task::spawn_blocking` (never blocking Tokio worker threads),
///   clears `frozen_disconnected` only once every tracked cgroup is thawed, and
///   disarms the guard.
/// * On every other exit path (`LeaseLapsed`, `Revoked`, `Shutdown`, thaw
///   failure, or panic), `Drop` takes every tracked cgroup and writes `1` to
///   `cgroup.kill`, terminating frozen tasks directly in the kernel without
///   ever thawing them.
struct FrozenCgroupGuard {
    active_cgroups: crate::oci_cgroup::ActiveCapsuleCgroups,
    disarmed: bool,
}

impl FrozenCgroupGuard {
    fn new(active_cgroups: crate::oci_cgroup::ActiveCapsuleCgroups) -> Self {
        Self {
            active_cgroups,
            disarmed: false,
        }
    }

    async fn thaw_all(mut self) -> std::result::Result<(), (PathBuf, std::io::Error)> {
        let cgroups = self.active_cgroups.snapshot_frozen_tracked();
        let thaw_res = tokio::task::spawn_blocking(move || {
            for dir in cgroups {
                match crate::oci_cgroup::thaw_cgroup(&dir) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err((dir, err)),
                }
            }
            Ok(())
        })
        .await;
        match thaw_res {
            Ok(Ok(())) => {
                self.active_cgroups.clear_disconnect_freeze();
                self.disarmed = true;
                Ok(())
            }
            Ok(Err(err)) => Err(err),
            Err(join_err) => Err((
                PathBuf::from("<spawn_blocking>"),
                std::io::Error::other(format!("thaw_cgroup task failed: {join_err}")),
            )),
        }
    }
}

impl Drop for FrozenCgroupGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        for dir in self.active_cgroups.take_frozen_tracked_and_disarm() {
            if let Err(err) = crate::oci_cgroup::kill_cgroup(&dir)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                warn!(
                    cgroup = %dir.display(),
                    error = %err,
                    "failed to write cgroup.kill on frozen held capsule cgroup during teardown"
                );
            }
        }
    }
}

struct ResumableSupervisorArgs {
    initial_client: RemoteNodeClient,
    base_client_cfg: NodeSessionClientConfig,
    control_cf_access: Option<(String, String)>,
    build_cache_available: bool,
    availability: NodeAvailability,
    suspend_window: Duration,
    active_cgroups: crate::oci_cgroup::ActiveCapsuleCgroups,
    intake_journal: Arc<NodeIntakeJournal>,
    gateway_slices: Arc<Mutex<HashMap<String, GatewaySliceGrant>>>,
    refiller: Arc<ResumableSliceRefiller>,
    active_attempts: Arc<Mutex<HashSet<Ulid>>>,
    queued_attempts: Arc<Mutex<HashSet<Ulid>>>,
    settled_attempts: Arc<Mutex<HashSet<Ulid>>>,
    lease_deadline_tx: watch::Sender<u64>,
    control_identity_tx: watch::Sender<(u64, u64)>,
    process_shutdown_rx: watch::Receiver<bool>,
}

impl ResumableNodeTransport {
    fn spawn(
        args: ResumableSupervisorArgs,
    ) -> (Arc<Self>, tokio::task::JoinHandle<ReconnectOutcome>) {
        let (dispatch_tx, dispatch_rx) = mpsc::channel(RESUMABLE_CHANNEL_CAPACITY);
        let (control_tx, control_rx) = mpsc::channel(RESUMABLE_CHANNEL_CAPACITY);
        let (outbound_tx, outbound_rx) = mpsc::channel(RESUMABLE_CHANNEL_CAPACITY);
        let (local_shutdown_tx, local_shutdown_rx) = watch::channel(false);
        let pending_delivery = Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));

        let sup_pending = Arc::clone(&pending_delivery);
        let sup_alive = Arc::clone(&alive);
        let handle = tokio::spawn(async move {
            let outcome = Self::run_supervisor(
                args,
                dispatch_tx,
                control_tx,
                outbound_rx,
                sup_pending,
                local_shutdown_rx,
            )
            .await;
            sup_alive.store(false, Ordering::Release);
            outcome
        });

        let transport = Arc::new(Self {
            dispatch_rx: tokio::sync::Mutex::new(dispatch_rx),
            control_rx: tokio::sync::Mutex::new(control_rx),
            outbound_tx,
            pending_delivery,
            alive,
            local_shutdown_tx,
        });
        (transport, handle)
    }

    #[allow(clippy::too_many_lines)]
    async fn run_supervisor(
        args: ResumableSupervisorArgs,
        dispatch_tx: mpsc::Sender<DispatchFrame>,
        control_tx: mpsc::Sender<WorkerControl>,
        mut outbound_rx: mpsc::Receiver<WorkerMessage>,
        pending_delivery: Arc<Mutex<HashMap<Ulid, usize>>>,
        mut local_shutdown_rx: watch::Receiver<bool>,
    ) -> ReconnectOutcome {
        let ResumableSupervisorArgs {
            initial_client,
            base_client_cfg,
            control_cf_access,
            build_cache_available,
            availability,
            suspend_window,
            active_cgroups,
            intake_journal,
            gateway_slices,
            refiller,
            active_attempts,
            queued_attempts,
            settled_attempts,
            lease_deadline_tx,
            control_identity_tx,
            mut process_shutdown_rx,
        } = args;

        let mut active_client = initial_client;
        refiller.set_handle(Some(active_client.slice_refill_handle()));
        let control_generation = active_client.welcome().payload.control_generation;
        let mut last_control_incarnation = active_client.welcome().payload.control_incarnation;
        let mut live_lease_deadline_ns = active_client.current_lease_deadline_ns();
        let mut published_lease_deadline_ns = live_lease_deadline_ns;
        let _ = lease_deadline_tx.send(published_lease_deadline_ns);
        let _ = control_identity_tx.send((control_generation, last_control_incarnation));
        let mut retry_buffer: VecDeque<WorkerMessage> = VecDeque::new();
        let mut already_disconnected = false;

        loop {
            if !already_disconnected {
                let mut lease_rx = active_client.subscribe_lease_deadlines();
                let closed_notify = active_client.closed_notify();
                let closed_fut = closed_notify.notified();
                tokio::pin!(closed_fut);
                closed_fut.as_mut().enable();

                // Inner pump for the currently live WebSocket connection.
                if active_client.is_alive() {
                    loop {
                        if *process_shutdown_rx.borrow() || *local_shutdown_rx.borrow() {
                            let _ = active_client.shutdown().await;
                            return ReconnectOutcome::Shutdown;
                        }
                        tokio::select! {
                            biased;
                            _ = process_shutdown_rx.changed() => {
                                if *process_shutdown_rx.borrow() {
                                    let _ = active_client.shutdown().await;
                                    return ReconnectOutcome::Shutdown;
                                }
                            }
                            _ = local_shutdown_rx.changed() => {
                                if *local_shutdown_rx.borrow() {
                                    let _ = active_client.shutdown().await;
                                    return ReconnectOutcome::Shutdown;
                                }
                            }
                            () = &mut closed_fut => {
                                break;
                            }
                            changed = lease_rx.changed() => {
                                match changed {
                                    Ok(()) => {
                                        let next_d = *lease_rx.borrow_and_update();
                                        if next_d > live_lease_deadline_ns {
                                            live_lease_deadline_ns = next_d;
                                        }
                                        if next_d > published_lease_deadline_ns {
                                            published_lease_deadline_ns = next_d;
                                            let _ = lease_deadline_tx.send(published_lease_deadline_ns);
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            frame = active_client.recv_frame() => {
                                match frame {
                                    Ok(dispatch) => {
                                        let DispatchFrame::Capsule(ref c) = dispatch;
                                        let attempt_id = c.attempt_id;
                                        // Record in `queued_attempts` BEFORE pushing to `dispatch_tx`
                                        // so `Resume.held_attempts` covers queued frames with zero gap.
                                        queued_attempts.lock().insert(attempt_id);
                                        let permit = loop {
                                            tokio::select! {
                                                biased;
                                                _ = process_shutdown_rx.changed() => {
                                                    if *process_shutdown_rx.borrow() {
                                                        queued_attempts.lock().remove(&attempt_id);
                                                        let _ = active_client.shutdown().await;
                                                        return ReconnectOutcome::Shutdown;
                                                    }
                                                }
                                                _ = local_shutdown_rx.changed() => {
                                                    if *local_shutdown_rx.borrow() {
                                                        queued_attempts.lock().remove(&attempt_id);
                                                        let _ = active_client.shutdown().await;
                                                        return ReconnectOutcome::Shutdown;
                                                    }
                                                }
                                                res = dispatch_tx.reserve() => {
                                                    if let Ok(permit) = res {
                                                        break permit;
                                                    }
                                                    queued_attempts.lock().remove(&attempt_id);
                                                    let _ = active_client.shutdown().await;
                                                    return ReconnectOutcome::Shutdown;
                                                }
                                            }
                                        };
                                        permit.send(dispatch);
                                    }
                                    Err(_) => {
                                        break;
                                    }
                                }
                            }
                            ctrl = active_client.recv_control() => {
                                match ctrl {
                                    Ok(control) => {
                                        let permit = loop {
                                            tokio::select! {
                                                biased;
                                                _ = process_shutdown_rx.changed() => {
                                                    if *process_shutdown_rx.borrow() {
                                                        let _ = active_client.shutdown().await;
                                                        return ReconnectOutcome::Shutdown;
                                                    }
                                                }
                                                _ = local_shutdown_rx.changed() => {
                                                    if *local_shutdown_rx.borrow() {
                                                        let _ = active_client.shutdown().await;
                                                        return ReconnectOutcome::Shutdown;
                                                    }
                                                }
                                                res = control_tx.reserve() => {
                                                    if let Ok(permit) = res {
                                                        break permit;
                                                    }
                                                    let _ = active_client.shutdown().await;
                                                    return ReconnectOutcome::Shutdown;
                                                }
                                            }
                                        };
                                        permit.send(control);
                                    }
                                    Err(_) => {
                                        break;
                                    }
                                }
                            }
                            compile_req = active_client.recv_compile_request() => {
                                match compile_req {
                                    Ok(req) => {
                                        let tx = active_client.bundle_compiled_sender();
                                        let req_id = req.request_id.clone();
                                        let digest = req.bundle_digest_hex.clone();
                                        let signing_key = base_client_cfg.node_signing_key.clone();
                                        let fallback_signing_key = signing_key.clone();
                                        tokio::spawn(async move {
                                            let result = tokio::task::spawn_blocking(move || {
                                                handle_compile_bundle_request(
                                                    &req,
                                                    &kata_eval_child::EvalChildProgram::this_executable(),
                                                    &signing_key,
                                                )
                                            })
                                            .await
                                            .unwrap_or_else(|err| {
                                                let mut res = CompileBundleResult {
                                                    request_id: req_id,
                                                    bundle_digest_hex: digest,
                                                    program_digest_hex: None,
                                                    program_json: None,
                                                    error: Some(format!(
                                                        "compile_bundle_join_error: {err}"
                                                    )),
                                                    signature_hex: None,
                                                };
                                                res.sign(&fallback_signing_key);
                                                res
                                            });
                                            let _ = tx
                                                .send(NodeToControlFrame::BundleCompiled {
                                                    request_id: result.request_id,
                                                    bundle_digest_hex: result.bundle_digest_hex,
                                                    program_digest_hex: result.program_digest_hex,
                                                    program_json: result.program_json,
                                                    error: result.error,
                                                    signature_hex: result.signature_hex,
                                                })
                                                .await;
                                        });
                                    }
                                    Err(_) => {
                                        break;
                                    }
                                }
                            }
                            maybe_out = outbound_rx.recv() => {
                                let Some(msg) = maybe_out else {
                                    let _ = active_client.shutdown().await;
                                    return ReconnectOutcome::Shutdown;
                                };
                                if !active_client.is_alive() {
                                    if is_durable_worker_message(&msg) {
                                        retry_buffer.push_back(msg);
                                    }
                                    break;
                                }
                                if active_client.send_result(msg.clone()).await.is_err() {
                                    if is_durable_worker_message(&msg) {
                                        retry_buffer.push_back(msg);
                                    }
                                    break;
                                }
                                dec_pending_delivery(&pending_delivery, &msg);
                            }
                        }
                    }
                }
            }
            already_disconnected = false;

            let was_revoked = active_client.is_revoked();
            refiller.set_handle(None);
            let _ = active_client.shutdown().await;
            let unflushed = active_client.take_unflushed_messages();
            for msg in unflushed.into_iter().rev() {
                if is_durable_worker_message(&msg) {
                    inc_pending_delivery(&pending_delivery, &msg);
                    retry_buffer.push_front(msg);
                }
            }

            if was_revoked {
                warn!("remote node session revoked by kata-control; terminating fail-closed");
                let held_tags: Vec<String> =
                    active_attempts.lock().iter().map(Ulid::to_string).collect();
                for dir in active_cgroups.cgroups_for_attempts(&held_tags) {
                    let _ = crate::oci_cgroup::kill_cgroup(&dir);
                }
                return ReconnectOutcome::Revoked;
            }

            let disconnect_boottime_ns = boottime_ns();
            let (reconnect_deadline_ns, frozen_guard) = match availability {
                NodeAvailability::AlwaysOn => (live_lease_deadline_ns, None),
                NodeAvailability::Intermittent => {
                    let held_tags: Vec<String> =
                        active_attempts.lock().iter().map(Ulid::to_string).collect();
                    // Arm `frozen_disconnected` atomically BEFORE snapshotting so
                    // queued/preparing attempts refuse at the pre-assignment gate
                    // and any concurrent `register(...)` freezes & tracks itself.
                    let held_cgroups = active_cgroups.begin_disconnect_freeze(&held_tags);
                    let frozen_guard = FrozenCgroupGuard::new(active_cgroups.clone());
                    let Some(suspend_deadline_ns) = compute_intermittent_suspend_deadline_ns(
                        disconnect_boottime_ns,
                        live_lease_deadline_ns,
                        suspend_window,
                    ) else {
                        warn!(
                            incarnation = base_client_cfg.incarnation,
                            "Intermittent node lease already expired before disconnect; killing \
                             held capsule cgroups for fresh Hello"
                        );
                        drop(frozen_guard);
                        return ReconnectOutcome::LeaseLapsed;
                    };
                    let freeze_count = held_cgroups.len();
                    let freeze_res = tokio::task::spawn_blocking(move || {
                        for dir in held_cgroups {
                            match crate::oci_cgroup::freeze_cgroup(&dir) {
                                Ok(()) => {}
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                                Err(err) => return Err((dir, err)),
                            }
                        }
                        Ok(())
                    })
                    .await;
                    match freeze_res {
                        Ok(Ok(())) => {}
                        Ok(Err((dir, err))) => {
                            warn!(
                                cgroup = %dir.display(),
                                error = %err,
                                "failed to freeze held capsule cgroup on Intermittent \
                                 disconnect; failing closed to LeaseLapsed"
                            );
                            drop(frozen_guard);
                            return ReconnectOutcome::LeaseLapsed;
                        }
                        Err(join_err) => {
                            warn!(
                                error = %join_err,
                                "freeze_cgroup blocking task failed on Intermittent disconnect; \
                                 failing closed to LeaseLapsed"
                            );
                            drop(frozen_guard);
                            return ReconnectOutcome::LeaseLapsed;
                        }
                    }
                    if suspend_deadline_ns > published_lease_deadline_ns {
                        published_lease_deadline_ns = suspend_deadline_ns;
                        let _ = lease_deadline_tx.send(published_lease_deadline_ns);
                    }
                    info!(
                        incarnation = base_client_cfg.incarnation,
                        frozen_cgroups = freeze_count,
                        suspend_window_ms = suspend_window.as_millis(),
                        disconnect_boottime_ns,
                        suspend_deadline_ns,
                        "Intermittent node disconnected; froze active capsule cgroups and armed \
                         CLOCK_BOOTTIME suspend window"
                    );
                    (suspend_deadline_ns, Some(frozen_guard))
                }
            };

            warn!(
                incarnation = base_client_cfg.incarnation,
                control_generation,
                last_control_incarnation,
                availability = availability.as_str(),
                buffered_messages = retry_buffer.len(),
                "WebSocket to kata-control dropped; attempting Resume while lease remains valid"
            );

            // Reconnect loop with `HelloMode::Resume` while `boottime_ns() < reconnect_deadline_ns`.
            // Any early return drops `frozen_guard`, which kills every frozen cgroup via `cgroup.kill = 1`.
            let mut backoff_ms = 100u64;
            let resumed = loop {
                if *process_shutdown_rx.borrow() || *local_shutdown_rx.borrow() {
                    return ReconnectOutcome::Shutdown;
                }
                let now_ns = boottime_ns();
                if now_ns >= reconnect_deadline_ns {
                    warn!(
                        incarnation = base_client_cfg.incarnation,
                        availability = availability.as_str(),
                        "local CLOCK_BOOTTIME lease/suspend deadline expired before Resume \
                         succeeded; killing frozen cgroups and draining for fresh Hello"
                    );
                    return ReconnectOutcome::LeaseLapsed;
                }
                let remaining = Duration::from_nanos(reconnect_deadline_ns.saturating_sub(now_ns));
                let wait = Duration::from_millis(backoff_ms).min(remaining);
                let sleep = tokio::time::sleep(wait);
                tokio::pin!(sleep);
                let mut ready_to_dial = false;
                while !ready_to_dial {
                    tokio::select! {
                        biased;
                        _ = process_shutdown_rx.changed() => {
                            if *process_shutdown_rx.borrow() {
                                return ReconnectOutcome::Shutdown;
                            }
                        }
                        _ = local_shutdown_rx.changed() => {
                            if *local_shutdown_rx.borrow() {
                                return ReconnectOutcome::Shutdown;
                            }
                        }
                        maybe_out = outbound_rx.recv() => {
                            let Some(msg) = maybe_out else {
                                return ReconnectOutcome::Shutdown;
                            };
                            if is_durable_worker_message(&msg) {
                                retry_buffer.push_back(msg);
                            }
                        }
                        () = &mut sleep => {
                            ready_to_dial = true;
                        }
                    }
                }
                let dial_now_ns = boottime_ns();
                if dial_now_ns >= reconnect_deadline_ns {
                    warn!(
                        incarnation = base_client_cfg.incarnation,
                        availability = availability.as_str(),
                        "local CLOCK_BOOTTIME lease/suspend deadline expired during Resume backoff"
                    );
                    return ReconnectOutcome::LeaseLapsed;
                }

                // Collect held attempts = running slots ∪ queued dispatches ∪ buffered terminals.
                let held_attempts: Vec<String> = {
                    let mut ids: HashSet<Ulid> = active_attempts.lock().clone();
                    ids.extend(queued_attempts.lock().iter().copied());
                    ids.extend(pending_delivery.lock().keys().copied());
                    let mut v: Vec<String> = ids.into_iter().map(|id| id.to_string()).collect();
                    v.sort();
                    v
                };
                let prior_intake = match intake_journal.snapshot() {
                    Ok(snap) => snap,
                    Err(err) => {
                        warn!(error = %err, "failed to snapshot intake journal during Resume; forcing LeaseLapsed");
                        return ReconnectOutcome::LeaseLapsed;
                    }
                };
                let mut resume_cfg = base_client_cfg.clone();
                resume_cfg.subtree_clean = held_attempts.is_empty();
                resume_cfg.prior_intake = prior_intake;
                resume_cfg.mode = HelloMode::Resume {
                    held_attempts,
                    expected_control_incarnation: last_control_incarnation,
                    expected_control_generation: control_generation,
                };

                // Bound dial/handshake strictly by `CLOCK_BOOTTIME` (re-checked on a
                // capped <= 500ms `CLOCK_MONOTONIC` tick so host S3 sleep cannot
                // wedge on a long monotonic sleep; ADR 0008), while continuing to
                // drain `outbound_rx` and honour shutdown watches.
                let first_tick =
                    Duration::from_nanos(reconnect_deadline_ns.saturating_sub(dial_now_ns))
                        .min(BOOTTIME_POLL_CAP);
                let dial_tick = tokio::time::sleep(first_tick);
                tokio::pin!(dial_tick);
                let connect_fut = RemoteNodeClient::connect_with_shared_slices_and_cf_access(
                    resume_cfg,
                    Arc::clone(&gateway_slices),
                    build_cache_available,
                    control_cf_access.as_ref(),
                );
                tokio::pin!(connect_fut);
                let connect_outcome = loop {
                    tokio::select! {
                        biased;
                        _ = process_shutdown_rx.changed() => {
                            if *process_shutdown_rx.borrow() {
                                return ReconnectOutcome::Shutdown;
                            }
                        }
                        _ = local_shutdown_rx.changed() => {
                            if *local_shutdown_rx.borrow() {
                                return ReconnectOutcome::Shutdown;
                            }
                        }
                        maybe_out = outbound_rx.recv() => {
                            let Some(msg) = maybe_out else {
                                return ReconnectOutcome::Shutdown;
                            };
                            if is_durable_worker_message(&msg) {
                                retry_buffer.push_back(msg);
                            }
                        }
                        () = &mut dial_tick => {
                            let tick_now_ns = boottime_ns();
                            if tick_now_ns >= reconnect_deadline_ns {
                                warn!(
                                    incarnation = base_client_cfg.incarnation,
                                    availability = availability.as_str(),
                                    "local CLOCK_BOOTTIME lease/suspend deadline expired during Resume dial/handshake"
                                );
                                return ReconnectOutcome::LeaseLapsed;
                            }
                            let next_step = Duration::from_nanos(
                                reconnect_deadline_ns.saturating_sub(tick_now_ns),
                            )
                            .min(BOOTTIME_POLL_CAP);
                            dial_tick
                                .as_mut()
                                .reset(tokio::time::Instant::now() + next_step);
                        }
                        res = &mut connect_fut => break res,
                    }
                };

                match connect_outcome {
                    Ok(new_client) => {
                        let wp = &new_client.welcome().payload;
                        if wp.control_generation != control_generation
                            || wp.control_incarnation < last_control_incarnation
                        {
                            warn!(
                                expected_gen = control_generation,
                                got_gen = wp.control_generation,
                                expected_min_inc = last_control_incarnation,
                                got_inc = wp.control_incarnation,
                                "ControlWelcome carried stale control identity on Resume; forcing LeaseLapsed"
                            );
                            let _ = new_client.shutdown().await;
                            return ReconnectOutcome::LeaseLapsed;
                        }
                        break new_client;
                    }
                    Err(SessionError::HandshakeRefused { code, reason }) => {
                        if code == "node_revoked" {
                            warn!(%reason, "Resume refused: node_revoked");
                            return ReconnectOutcome::Revoked;
                        }
                        if code == "lease_lapsed" {
                            warn!(%reason, "Resume refused: lease_lapsed; draining containers for fresh Hello");
                            return ReconnectOutcome::LeaseLapsed;
                        }
                        warn!(%code, %reason, "Resume handshake refused; waiting for retry or lease expiry");
                        backoff_ms = (backoff_ms.saturating_mul(2)).min(400);
                    }
                    Err(err) => {
                        info!(error = %err, backoff_ms, "Resume dial attempt failed; retrying within lease window");
                        backoff_ms = (backoff_ms.saturating_mul(2)).min(400);
                    }
                }
            };

            // Resume + Welcome verified within the lease/suspend window: thaw
            // frozen held capsule cgroups on `spawn_blocking` BEFORE resuming
            // message pumping and clearing `frozen_disconnected`.
            if let Some(guard) = frozen_guard
                && let Err((dir, err)) = guard.thaw_all().await
            {
                warn!(
                    cgroup = %dir.display(),
                    error = %err,
                    "failed to thaw frozen capsule cgroup after Resume; forcing LeaseLapsed"
                );
                let _ = resumed.shutdown().await;
                return ReconnectOutcome::LeaseLapsed;
            }

            let wp = resumed.welcome().payload.clone();
            {
                let mut settled = settled_attempts.lock();
                for entry in &wp.settled_attempts {
                    if let Ok(id) = Ulid::from_string(&entry.attempt_id) {
                        settled.insert(id);
                    }
                }
            }
            last_control_incarnation = wp.control_incarnation;
            let _ = control_identity_tx.send((control_generation, last_control_incarnation));
            let next_deadline = resumed.current_lease_deadline_ns();
            live_lease_deadline_ns = next_deadline;
            if next_deadline > published_lease_deadline_ns {
                published_lease_deadline_ns = next_deadline;
                let _ = lease_deadline_tx.send(published_lease_deadline_ns);
            }
            eprintln!("KATA_WORKER_RESUMED={}:{}", wp.node_id, wp.node_name);
            info!(
                node_id = %wp.node_id,
                incarnation = wp.incarnation,
                control_generation = wp.control_generation,
                control_incarnation = wp.control_incarnation,
                buffered_messages = retry_buffer.len(),
                "Resumed session with kata-control; flushing buffered messages"
            );

            // Flush every buffered durable `WorkerMessage` FIFO onto the resumed session.
            let mut flush_failed = false;
            while let Some(msg) = retry_buffer.pop_front() {
                if resumed.send_result(msg.clone()).await.is_err() {
                    retry_buffer.push_front(msg);
                    flush_failed = true;
                    break;
                }
                dec_pending_delivery(&pending_delivery, &msg);
            }
            active_client = resumed;
            if flush_failed {
                already_disconnected = true;
                continue;
            }
            refiller.set_handle(Some(active_client.slice_refill_handle()));
        }
    }
}

#[async_trait]
impl WorkerSideTransport for ResumableNodeTransport {
    async fn recv_frame(&self) -> KataResult<DispatchFrame> {
        let mut rx = self.dispatch_rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| KataError::Network("resumable remote node session closed".into()))
    }

    async fn recv_control(&self) -> KataResult<WorkerControl> {
        let mut rx = self.control_rx.lock().await;
        rx.recv().await.ok_or_else(|| {
            KataError::Network("resumable remote node control channel closed".into())
        })
    }

    async fn send_result(&self, msg: WorkerMessage) -> KataResult<()> {
        if !self.is_alive() {
            return Err(KataError::Network(
                "resumable remote node session is closed".into(),
            ));
        }
        // Drop volatile Heartbeat / CapsuleProgress if outbound queue is full during
        // a brief reconnect window; durable frames wait and register in `pending_delivery`
        // BEFORE sending so `Resume.held_attempts` has zero gap.
        if !is_durable_worker_message(&msg) {
            let _ = self.outbound_tx.try_send(msg);
            return Ok(());
        }
        inc_pending_delivery(&self.pending_delivery, &msg);
        if self.outbound_tx.send(msg.clone()).await.is_err() {
            dec_pending_delivery(&self.pending_delivery, &msg);
            return Err(KataError::Network(
                "resumable remote node outbound channel closed".into(),
            ));
        }
        Ok(())
    }

    async fn shutdown(&self) -> KataResult<()> {
        self.alive.store(false, Ordering::Release);
        let _ = self.local_shutdown_tx.send(true);
        Ok(())
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }
}

/// Blocking entry point for `kata-worker connect`.
pub fn run_remote_node_daemon(cfg: RemoteNodeConnectConfig) -> Result<()> {
    let _ = tracing_subscriber::fmt::try_init();
    let rt = tokio::runtime::Runtime::new().context("failed to build tokio runtime")?;
    rt.block_on(remote_node_loop(cfg))
}

/// Async body of `kata-worker connect`: certify rootless-OCI / Firecracker
/// containment BEFORE dialing, authenticate mutually with `kata-control`,
/// maintain live capsules across transient drops via `Resume`, and recover from
/// `LeaseLapsed` via teardown + cgroup sweep + incremented `Hello`.
#[allow(clippy::too_many_lines)]
pub async fn remote_node_loop(cfg: RemoteNodeConnectConfig) -> Result<()> {
    let suspend_window_ms = u64::try_from(cfg.suspend_window.as_millis()).unwrap_or(u64::MAX);
    validate_node_availability(cfg.availability, suspend_window_ms)
        .map_err(|reason| anyhow::anyhow!("invalid_availability: {reason}"))?;
    let gateway_url = cfg
        .gateway_url
        .as_deref()
        .map(validate_gateway_urls)
        .transpose()?;
    kata_types::node_profile::mark_node_installed();
    crate::sandbox_posture::log_containment_posture_once();

    // Sweep stale provider cgroup subtrees BEFORE dialing so `subtree_clean` is
    // honestly observed and attested in `NodeHello`.
    let swept = crate::provider_supervisor::sweep_stale_provider_cgroups(
        crate::sandbox_bounds::cgroup_delegation(),
    );
    if !swept.is_empty() {
        warn!(
            count = swept.len(),
            cgroups = ?swept,
            "swept stale provider cgroup subtrees before remote-node Hello"
        );
    }

    // Fail closed BEFORE dialing if this host cannot certify its declared isolation class.
    let capsule_route = match cfg.isolation_class {
        kata_types::sandbox::IsolationClass::Oci => match &cfg.planes {
            RemoteNodePlanesMode::LocalDataDir(main_data_dir) => {
                CapsuleRoute::admit_for_with_options(
                    main_data_dir,
                    cfg.logins_dir,
                    gateway_url.as_deref(),
                    cfg.build_cache_store.clone(),
                )?
            }
            RemoteNodePlanesMode::RemoteHttp { url, bearer_token } => {
                let cache_dir = cfg.state_dir.join("content-cache");
                let remote_planes = Arc::new(
                    crate::remote_planes::RemotePlaneBackend::open(
                        url.clone(),
                        bearer_token.clone(),
                        &cache_dir,
                    )?
                    .with_cf_access(cfg.control_cf_access.clone()),
                );
                CapsuleRoute::admit_remote(
                    &cfg.state_dir,
                    remote_planes,
                    cfg.logins_dir,
                    gateway_url.as_deref(),
                    cfg.build_cache_store.clone(),
                )?
            }
        },
        kata_types::sandbox::IsolationClass::MicroVm => {
            let binaries = match cfg.firecracker_binaries {
                Some(b) => b,
                None => {
                    crate::firecracker_driver::FirecrackerBinaries::resolve(None, None, None, None)?
                }
            };
            let fc_opts = crate::capsule_route::FirecrackerRouteOptions {
                env_erofs: cfg.firecracker_env_erofs,
                erofs_cache_dir: cfg.firecracker_cache_dir,
                jailer: cfg.firecracker_jailer,
                warm_snapshots: cfg.firecracker_warm_snapshots,
                build_cache_store: cfg.build_cache_store.clone(),
                r2_snapshot_sync: cfg.firecracker_r2_snapshot_sync,
                r2_erofs_index: cfg.firecracker_r2_erofs_index,
                gateway_url: gateway_url.clone(),
            };
            match &cfg.planes {
                RemoteNodePlanesMode::LocalDataDir(main_data_dir) => {
                    CapsuleRoute::admit_firecracker_local(
                        main_data_dir,
                        binaries,
                        cfg.logins_dir,
                        fc_opts,
                    )?
                }
                RemoteNodePlanesMode::RemoteHttp { url, bearer_token } => {
                    let cache_dir = cfg.state_dir.join("content-cache");
                    let remote_planes = Arc::new(
                        crate::remote_planes::RemotePlaneBackend::open(
                            url.clone(),
                            bearer_token.clone(),
                            &cache_dir,
                        )?
                        .with_cf_access(cfg.control_cf_access.clone()),
                    );
                    CapsuleRoute::admit_firecracker_remote(
                        &cfg.state_dir,
                        remote_planes,
                        binaries,
                        cfg.logins_dir,
                        fc_opts,
                    )?
                }
            }
        }
    };
    info!(
        route = %capsule_route.describe(),
        isolation = cfg.isolation_class.as_str(),
        gateway_url = gateway_url.as_deref().unwrap_or("unpinned"),
        build_cache = cfg
            .build_cache_store
            .as_ref()
            .map_or("disabled", |s| s.backend_name()),
        "containment prerequisite certified; dialing kata-control outbound"
    );

    let executor_term = match cfg.isolation_class {
        kata_types::sandbox::IsolationClass::Oci => crate::executor_term::node_executor_term()
            .context("derive OCI executor term for remote node")?,
        kata_types::sandbox::IsolationClass::MicroVm => {
            let basis = capsule_route.firecracker_measured_basis().ok_or_else(|| {
                anyhow::anyhow!("microvm capsule route missing certified FirecrackerMeasuredBasis")
            })?;
            crate::firecracker_runtime::firecracker_executor_term(basis)
                .context("derive Firecracker microVM executor term for remote node")?
        }
    };
    let executor_term_hex = hex::encode(executor_term.digest().as_bytes());

    let node_signing_key = load_or_create_node_key(&cfg.node_key_file)?;
    let intake_journal = Arc::new(
        NodeIntakeJournal::open(cfg.state_dir.join("intake_journal.db"))
            .map_err(|err| anyhow::anyhow!("open node intake journal: {err}"))?,
    );

    // Persistent bindings installed ONCE on `CapsuleRoute` and updated atomically
    // across `Resume`s and `LeaseLapsed` -> fresh `Hello` incarnations.
    let gateway_slices: Arc<Mutex<HashMap<String, GatewaySliceGrant>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let gateway_incarnation = Arc::new(AtomicU64::new(0));
    let slice_refiller = Arc::new(ResumableSliceRefiller::new());
    capsule_route.bind_remote_gateway(crate::agent_credential::RemoteGatewayContext {
        node_signing_key: node_signing_key.clone(),
        node_incarnation: Arc::clone(&gateway_incarnation),
        slices: Arc::clone(&gateway_slices),
        refill_requester: Some(
            Arc::clone(&slice_refiller) as Arc<dyn kata_login_store::SliceRefillRequester>
        ),
        cf_access: cfg.gateway_cf_access.clone(),
    });
    let intake_ctx = crate::node_intake::NodeIntakeContext::new(Arc::clone(&intake_journal), 0, 0);
    capsule_route.bind_remote_intake(intake_ctx.clone());
    let (lease_deadline_tx, lease_deadline_rx) = watch::channel(0u64);
    capsule_route.bind_remote_lease(lease_deadline_rx);
    let (control_identity_tx, control_identity_rx) = watch::channel((0u64, 0u64));
    let active_attempts: Arc<Mutex<HashSet<Ulid>>> = Arc::new(Mutex::new(HashSet::new()));
    let queued_attempts: Arc<Mutex<HashSet<Ulid>>> = Arc::new(Mutex::new(HashSet::new()));
    let settled_attempts: Arc<Mutex<HashSet<Ulid>>> = Arc::new(Mutex::new(HashSet::new()));

    // Process-wide shutdown watch driven by SIGTERM / SIGINT (Ctrl-C).
    let (process_shutdown_tx, mut process_shutdown_rx) = watch::channel(false);
    let signal_task = tokio::spawn({
        let tx = process_shutdown_tx.clone();
        async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                if let (Ok(mut sigterm), Ok(mut sigint)) = (
                    signal(SignalKind::terminate()),
                    signal(SignalKind::interrupt()),
                ) {
                    tokio::select! {
                        _ = sigterm.recv() => { info!("received SIGTERM; remote worker exiting"); }
                        _ = sigint.recv() => { info!("received SIGINT; remote worker exiting"); }
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
                info!("received shutdown signal; remote worker exiting");
            }
            let _ = kata_types::systemd_notify::notify_stopping();
            let _ = tx.send(true);
        }
    });

    let mut watchdog_handle: Option<tokio::task::JoinHandle<()>> = None;
    let mut first_hello = true;
    let mut final_result: Result<()> = Ok(());
    crate::oci_cgroup::process_active_capsule_cgroups()
        .set_intermittent_mode(cfg.availability == NodeAvailability::Intermittent);

    loop {
        if *process_shutdown_rx.borrow() {
            break;
        }
        crate::oci_cgroup::process_active_capsule_cgroups().clear_disconnect_freeze();
        let (generation, incarnation) = next_durable_incarnation(&cfg.state_dir)?;
        intake_ctx.update_session(incarnation, generation);
        gateway_incarnation.store(incarnation, Ordering::Release);
        gateway_slices.lock().clear();
        active_attempts.lock().clear();
        queued_attempts.lock().clear();
        settled_attempts.lock().clear();

        let prior_intake = intake_journal
            .snapshot()
            .map_err(|err| anyhow::anyhow!("read node intake journal snapshot: {err}"))?;
        let base_client_cfg = NodeSessionClientConfig {
            control_ws_url: cfg.control_url.clone(),
            node_signing_key: node_signing_key.clone(),
            pinned_control_key: cfg.control_public_key,
            generation,
            incarnation,
            release: cfg.release.clone(),
            executor_term_hex: executor_term_hex.clone(),
            isolation_class: cfg.isolation_class.into(),
            availability: cfg.availability,
            suspend_window_ms,
            containment_certified: true,
            subtree_clean: true,
            slots: cfg.slots.max(1),
            prior_intake,
            mode: HelloMode::Hello,
        };

        let build_cache_available = cfg.build_cache_store.is_some();
        let control_cf_access = cfg
            .control_cf_access
            .as_ref()
            .map(|c| (c.client_id.clone(), c.client_secret.clone()));
        let client = loop {
            match RemoteNodeClient::connect_with_shared_slices_and_cf_access(
                base_client_cfg.clone(),
                Arc::clone(&gateway_slices),
                build_cache_available,
                control_cf_access.as_ref(),
            )
            .await
            {
                Ok(c) => break c,
                Err(err) => {
                    if first_hello || matches!(err, SessionError::HandshakeRefused { .. }) {
                        final_result = Err(anyhow::anyhow!(
                            "connect to kata-control {}: {err}",
                            cfg.control_url
                        ));
                        break_with_err(&mut watchdog_handle, &signal_task);
                        return final_result;
                    }
                    warn!(
                        error = %err,
                        "re-Hello dial after LeaseLapsed failed; retrying in 250 ms"
                    );
                    tokio::select! {
                        _ = process_shutdown_rx.changed() => {
                            if *process_shutdown_rx.borrow() {
                                break_with_err(&mut watchdog_handle, &signal_task);
                                return Ok(());
                            }
                        }
                        () = tokio::time::sleep(Duration::from_millis(250)) => {}
                    }
                }
            }
        };

        let welcome = client.welcome().payload.clone();
        {
            let mut settled = settled_attempts.lock();
            for entry in &welcome.settled_attempts {
                if let Ok(id) = Ulid::from_string(&entry.attempt_id) {
                    settled.insert(id);
                }
            }
        }
        intake_journal
            .prune_before(welcome.generation, welcome.incarnation)
            .map_err(|err| anyhow::anyhow!("prune settled node intake entries: {err}"))?;
        let _ = control_identity_tx.send((welcome.control_generation, welcome.control_incarnation));
        let _ = lease_deadline_tx.send(client.current_lease_deadline_ns());
        info!(
            initial_lease_deadline_ns = client.current_lease_deadline_ns(),
            node_id = %welcome.node_id,
            node_name = %welcome.node_name,
            generation = welcome.generation,
            incarnation = welcome.incarnation,
            control_generation = welcome.control_generation,
            control_incarnation = welcome.control_incarnation,
            lease_ttl_ms = welcome.lease_ttl_ms,
            settled_attempts = welcome.settled_attempts.len(),
            "mutually authenticated with kata-control over outbound WebSocket"
        );
        eprintln!(
            "KATA_WORKER_CONNECTED={}:{}",
            welcome.node_id, welcome.node_name
        );
        if first_hello {
            first_hello = false;
            if let Err(err) = kata_types::systemd_notify::notify_ready() {
                warn!(error = %err, "failed to deliver systemd READY=1 notification");
            }
            watchdog_handle = kata_types::systemd_notify::watchdog_interval().map(|period| {
                info!(
                    watchdog_period_ms = period.as_millis(),
                    "arming systemd WATCHDOG=1 heartbeat loop"
                );
                tokio::spawn(async move {
                    let mut ticker = tokio::time::interval(period);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        ticker.tick().await;
                        if let Err(err) = kata_types::systemd_notify::notify_watchdog() {
                            warn!(error = %err, "failed to deliver systemd WATCHDOG=1 notification");
                        }
                    }
                })
            });
        }

        let (resumable, supervisor_handle) =
            ResumableNodeTransport::spawn(ResumableSupervisorArgs {
                initial_client: client,
                base_client_cfg,
                control_cf_access,
                build_cache_available,
                availability: cfg.availability,
                suspend_window: cfg.suspend_window,
                active_cgroups: crate::oci_cgroup::process_active_capsule_cgroups().clone(),
                intake_journal: Arc::clone(&intake_journal),
                gateway_slices: Arc::clone(&gateway_slices),
                refiller: Arc::clone(&slice_refiller),
                active_attempts: Arc::clone(&active_attempts),
                queued_attempts: Arc::clone(&queued_attempts),
                settled_attempts: Arc::clone(&settled_attempts),
                lease_deadline_tx: lease_deadline_tx.clone(),
                control_identity_tx: control_identity_tx.clone(),
                process_shutdown_rx: process_shutdown_rx.clone(),
            });

        let transport: Arc<dyn WorkerSideTransport> = resumable;
        let loop_transport = Arc::clone(&transport);
        let loop_route = Arc::clone(&capsule_route);
        let heartbeat_period = cfg.heartbeat_period;
        let slots = cfg.slots.max(1);
        let hooks = WorkerLoopHooks {
            control_identity_rx: Some(control_identity_rx.clone()),
            active_attempts: Some(Arc::clone(&active_attempts)),
            queued_attempts: Some(Arc::clone(&queued_attempts)),
            settled_attempts: Some(Arc::clone(&settled_attempts)),
        };
        let mut loop_handle = tokio::spawn(async move {
            if let Err(err) = worker_loop_with_hooks(
                loop_transport,
                loop_route,
                heartbeat_period,
                (None, None),
                slots,
                hooks,
            )
            .await
            {
                error!("remote worker loop exited with error: {err}");
            }
        });

        tokio::select! {
            _ = &mut loop_handle => {
                info!("remote worker loop exited for current incarnation");
            }
            _ = process_shutdown_rx.changed() => {
                if *process_shutdown_rx.borrow() {
                    transport.shutdown().await.ok();
                    crate::worker_loop::drain_worker_loop(loop_handle).await;
                }
            }
        }

        let outcome = supervisor_handle
            .await
            .unwrap_or(ReconnectOutcome::Shutdown);
        slice_refiller.set_handle(None);
        match outcome {
            ReconnectOutcome::Shutdown => break,
            ReconnectOutcome::Revoked => {
                final_result = Err(anyhow::anyhow!(
                    "node_revoked: remote node session revoked by kata-control"
                ));
                break;
            }
            ReconnectOutcome::LeaseLapsed => {
                // `worker_loop` has already cancelled and drained every container.
                // Sweep stale provider cgroups so `subtree_clean = true` is honestly
                // verified before dialing the next incarnation with fresh `Hello`.
                let swept_after = crate::provider_supervisor::sweep_stale_provider_cgroups(
                    crate::sandbox_bounds::cgroup_delegation(),
                );
                if !swept_after.is_empty() {
                    warn!(
                        count = swept_after.len(),
                        cgroups = ?swept_after,
                        "swept stale provider cgroups after LeaseLapsed before fresh Hello"
                    );
                }
            }
        }
    }

    slice_refiller.terminate();
    break_with_err(&mut watchdog_handle, &signal_task);
    final_result
}

fn break_with_err(
    watchdog_handle: &mut Option<tokio::task::JoinHandle<()>>,
    signal_task: &tokio::task::JoinHandle<()>,
) {
    if let Some(handle) = watchdog_handle.take() {
        handle.abort();
    }
    signal_task.abort();
}

#[cfg(test)]
mod intermittent_suspend_tests {
    use super::*;
    use kata_node_session::{
        ControlSessionConfig, JOIN_TOKEN_TTL_SECS, NodeIsolationClass, NodeRegistry,
        RemoteNodeSessionServer,
    };

    #[test]
    fn compute_intermittent_suspend_deadline_clamps_and_refuses_already_expired() {
        let live = 10_000_000_000u64;
        let win = Duration::from_secs(30);
        let win_ns = 30_000_000_000u64;

        // Disconnected before live expiry -> extends from t_disc by suspend_window.
        assert_eq!(
            compute_intermittent_suspend_deadline_ns(8_000_000_000, live, win),
            Some(8_000_000_000 + win_ns)
        );
        // Already expired before disconnect -> None (immediate LeaseLapsed).
        assert_eq!(
            compute_intermittent_suspend_deadline_ns(live, live, win),
            None
        );
        assert_eq!(
            compute_intermittent_suspend_deadline_ns(live + 1, live, win),
            None
        );
    }

    #[tokio::test]
    async fn intermittent_disconnect_freezes_and_resumes_then_kills_on_suspend_window_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(NodeRegistry::open(dir.path().join("admission.db")).unwrap());
        let intake = Arc::new(NodeIntakeJournal::open_in_memory().unwrap());
        let control_sk = SigningKey::from_seed([51u8; 32]);
        let node_sk = SigningKey::from_seed([52u8; 32]);

        let token = registry
            .create_join_token(
                "laptop-test",
                2,
                &control_sk.verifying_key(),
                None,
                None,
                1_700_000_000,
                JOIN_TOKEN_TTL_SECS,
            )
            .unwrap();
        registry
            .admit_node(
                &token.token_id,
                &token.secret_hex,
                &node_sk.verifying_key(),
                1_700_000_001,
            )
            .unwrap();

        let server = Arc::new(
            RemoteNodeSessionServer::bind(
                "127.0.0.1:0",
                Arc::clone(&registry),
                ControlSessionConfig {
                    control_signing_key: control_sk.clone(),
                    control_incarnation: 1,
                    control_generation: 1,
                    expected_release: "0.0.1-test".to_owned(),
                    expected_executor_term_hex: None,
                    lease_ttl_ms: 4_000,
                    renew_interval_ms: 500,
                    kill_bound_ms: 200,
                    settlement_slack_ms: 200,
                },
            )
            .await
            .unwrap(),
        );

        // Create a mock cgroup dir with a background watcher syncing `cgroup.events`
        // to `cgroup.freeze` just like the Linux kernel cgroup v2 freezer.
        let cg_dir = dir.path().join("kata.oci.held-1");
        std::fs::create_dir(&cg_dir).unwrap();
        std::fs::write(cg_dir.join("cgroup.freeze"), "0").unwrap();
        std::fs::write(cg_dir.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        std::fs::write(cg_dir.join("cgroup.kill"), "0").unwrap();

        let sync_cg = cg_dir.clone();
        let sync_stop = Arc::new(AtomicBool::new(false));
        let sync_stop_flag = Arc::clone(&sync_stop);
        let sync_thread = std::thread::spawn(move || {
            while !sync_stop_flag.load(Ordering::Acquire) {
                if let Ok(raw) = std::fs::read_to_string(sync_cg.join("cgroup.freeze")) {
                    let expected = if raw.trim() == "1" {
                        "populated 1\nfrozen 1\n"
                    } else {
                        "populated 1\nfrozen 0\n"
                    };
                    let _ = std::fs::write(sync_cg.join("cgroup.events"), expected);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let attempt_id = Ulid::new();
        let active_cgroups = crate::oci_cgroup::ActiveCapsuleCgroups::new();
        let _cg_guard = active_cgroups.register(attempt_id.to_string(), cg_dir.clone());
        let active_attempts = Arc::new(Mutex::new(HashSet::from([attempt_id])));

        let base_cfg = NodeSessionClientConfig {
            control_ws_url: server.ws_url(),
            node_signing_key: node_sk,
            pinned_control_key: control_sk.verifying_key(),
            generation: 1,
            incarnation: 1,
            release: "0.0.1-test".to_owned(),
            executor_term_hex: "aa".repeat(32),
            isolation_class: NodeIsolationClass::Oci,
            availability: NodeAvailability::Intermittent,
            suspend_window_ms: 450,
            containment_certified: true,
            subtree_clean: true,
            slots: 2,
            prior_intake: Vec::new(),
            mode: HelloMode::Hello,
        };

        // 1. Initial Hello + spawn ResumableNodeTransport.
        let accept1 = tokio::spawn({
            let s = Arc::clone(&server);
            async move { s.accept_one().await.unwrap() }
        });
        let gateway_slices = Arc::new(Mutex::new(HashMap::new()));
        let initial_client = RemoteNodeClient::connect_with_shared_slices(
            base_cfg.clone(),
            Arc::clone(&gateway_slices),
            false,
        )
        .await
        .unwrap();
        let sess1 = accept1.await.unwrap();
        let (lease_tx, lease_rx) = watch::channel(0u64);
        let (ctrl_tx, _ctrl_rx) = watch::channel((0u64, 0u64));
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let (_transport, sup_handle) = ResumableNodeTransport::spawn(ResumableSupervisorArgs {
            initial_client,
            base_client_cfg: base_cfg,
            control_cf_access: None,
            build_cache_available: false,
            availability: NodeAvailability::Intermittent,
            suspend_window: Duration::from_millis(450),
            active_cgroups,
            intake_journal: intake,
            gateway_slices,
            refiller: Arc::new(ResumableSliceRefiller::new()),
            active_attempts,
            queued_attempts: Arc::new(Mutex::new(HashSet::new())),
            settled_attempts: Arc::new(Mutex::new(HashSet::new())),
            lease_deadline_tx: lease_tx,
            control_identity_tx: ctrl_tx,
            process_shutdown_rx: shutdown_rx,
        });

        // 2. Drop transport -> Intermittent node MUST freeze cgroup immediately,
        //    then Resume within the 450ms suspend window and thaw cgroup back to "0".
        let accept2 = tokio::spawn({
            let s = Arc::clone(&server);
            async move {
                // Delay acceptance briefly so freeze_cgroup is clearly observable on disk.
                tokio::time::sleep(Duration::from_millis(120)).await;
                s.accept_one().await.unwrap()
            }
        });
        let before_drop_lease = *lease_rx.borrow();
        let _ = kata_transport::WorkerTransport::shutdown(sess1.transport.as_ref()).await;

        // Observe `cgroup.freeze == "1"` while disconnected!
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if std::fs::read_to_string(cg_dir.join("cgroup.freeze"))
                    .unwrap_or_default()
                    .trim()
                    == "1"
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("Intermittent disconnect must write 1 to cgroup.freeze");
        assert!(
            *lease_rx.borrow() >= before_drop_lease,
            "suspend window must keep local lease alive during Resume"
        );

        let sess2 = accept2.await.unwrap();
        assert!(sess2.is_resume);

        // Observe `cgroup.freeze == "0"` (thawed) right after Resume + Welcome!
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if std::fs::read_to_string(cg_dir.join("cgroup.freeze"))
                    .unwrap_or_default()
                    .trim()
                    == "0"
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("Resume + Welcome within suspend window must thaw cgroup.freeze back to 0");
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("cgroup.kill"))
                .unwrap()
                .trim(),
            "0",
            "cgroup.kill must remain untouched when Resume succeeds within suspend window"
        );

        // 3. Drop transport again and stop accepting connections -> suspend window (450ms)
        //    expires -> MUST write cgroup.kill = 1 WITHOUT thawing and return LeaseLapsed!
        let _ = kata_transport::WorkerTransport::shutdown(sess2.transport.as_ref()).await;
        drop(server);

        let outcome = tokio::time::timeout(Duration::from_secs(5), sup_handle)
            .await
            .expect("supervisor must exit promptly when suspend window expires")
            .unwrap();
        assert_eq!(outcome, ReconnectOutcome::LeaseLapsed);
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("cgroup.freeze"))
                .unwrap()
                .trim(),
            "1",
            "expired suspend window must NOT thaw frozen cgroup before killing"
        );
        assert_eq!(
            std::fs::read_to_string(cg_dir.join("cgroup.kill"))
                .unwrap()
                .trim(),
            "1",
            "expired suspend window must write 1 to cgroup.kill"
        );

        sync_stop.store(true, Ordering::Release);
        let _ = sync_thread.join();
    }
}
