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
    GatewaySliceGrant, HelloMode, NodeIntakeJournal, NodeSessionClientConfig, RemoteNodeClient,
    SessionError, boottime_ns,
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
    /// Optional strict Model Gateway URL (`--gateway-url` / `KATA_GATEWAY_URL`).
    /// Enforces zero-credential gateway mode on this node's [`AgentCredentialSource`].
    pub gateway_url: Option<String>,
    /// Optional Cloudflare Access Service Token headers attached when dialing
    /// a Model Gateway behind Cloudflare Access Service Auth.
    pub gateway_cf_access: Option<kata_gateway_contract::CfAccessAuth>,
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

/// Validate a Model Gateway base URL (`http://`, `https://`, `ws://`, or `wss://`)
/// with a non-empty host and no userinfo, query, fragment, or control characters.
pub fn validate_gateway_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("--gateway-url (KATA_GATEWAY_URL) must not be empty");
    }
    if trimmed.contains(['\r', '\n']) {
        anyhow::bail!("--gateway-url (KATA_GATEWAY_URL) must not contain CR/LF");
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

struct ResumableSupervisorArgs {
    initial_client: RemoteNodeClient,
    base_client_cfg: NodeSessionClientConfig,
    build_cache_available: bool,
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
            build_cache_available,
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
        let mut current_deadline_ns = active_client.current_lease_deadline_ns();
        let _ = lease_deadline_tx.send(current_deadline_ns);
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
                                        if next_d > current_deadline_ns {
                                            current_deadline_ns = next_d;
                                            let _ = lease_deadline_tx.send(current_deadline_ns);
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
                return ReconnectOutcome::Revoked;
            }

            warn!(
                incarnation = base_client_cfg.incarnation,
                control_generation,
                last_control_incarnation,
                buffered_messages = retry_buffer.len(),
                "WebSocket to kata-control dropped; attempting Resume while lease remains valid"
            );

            // Reconnect loop with `HelloMode::Resume` while `boottime_ns() < current_deadline_ns`.
            let mut backoff_ms = 100u64;
            let resumed = loop {
                if *process_shutdown_rx.borrow() || *local_shutdown_rx.borrow() {
                    return ReconnectOutcome::Shutdown;
                }
                let now_ns = boottime_ns();
                if now_ns >= current_deadline_ns {
                    warn!(
                        incarnation = base_client_cfg.incarnation,
                        "local CLOCK_BOOTTIME lease deadline expired before Resume succeeded; \
                         draining containers for fresh Hello"
                    );
                    return ReconnectOutcome::LeaseLapsed;
                }
                let remaining = Duration::from_nanos(current_deadline_ns.saturating_sub(now_ns));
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
                if dial_now_ns >= current_deadline_ns {
                    warn!(
                        incarnation = base_client_cfg.incarnation,
                        "local CLOCK_BOOTTIME lease deadline expired during Resume backoff"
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

                // Bound dial/handshake strictly by the remaining local lease deadline
                // while continuing to drain `outbound_rx` and honour shutdown watches.
                let dial_remaining =
                    Duration::from_nanos(current_deadline_ns.saturating_sub(dial_now_ns));
                let dial_deadline = tokio::time::sleep(dial_remaining);
                tokio::pin!(dial_deadline);
                let connect_fut = RemoteNodeClient::connect_with_shared_slices(
                    resume_cfg,
                    Arc::clone(&gateway_slices),
                    build_cache_available,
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
                        () = &mut dial_deadline => {
                            warn!(
                                incarnation = base_client_cfg.incarnation,
                                "local CLOCK_BOOTTIME lease deadline expired during Resume dial/handshake"
                            );
                            return ReconnectOutcome::LeaseLapsed;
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
            if next_deadline > current_deadline_ns {
                current_deadline_ns = next_deadline;
                let _ = lease_deadline_tx.send(current_deadline_ns);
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
    let gateway_url = cfg
        .gateway_url
        .as_deref()
        .map(validate_gateway_url)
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
                let remote_planes = Arc::new(crate::remote_planes::RemotePlaneBackend::open(
                    url.clone(),
                    bearer_token.clone(),
                    &cache_dir,
                )?);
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
                    let remote_planes = Arc::new(crate::remote_planes::RemotePlaneBackend::open(
                        url.clone(),
                        bearer_token.clone(),
                        &cache_dir,
                    )?);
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

    loop {
        if *process_shutdown_rx.borrow() {
            break;
        }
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
            containment_certified: true,
            subtree_clean: true,
            slots: cfg.slots.max(1),
            prior_intake,
            mode: HelloMode::Hello,
        };

        let build_cache_available = cfg.build_cache_store.is_some();
        let client = loop {
            match RemoteNodeClient::connect_with_shared_slices(
                base_client_cfg.clone(),
                Arc::clone(&gateway_slices),
                build_cache_available,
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
                build_cache_available,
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
