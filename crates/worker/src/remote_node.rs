//! Outbound-dialing Remote Node Session runner for `kata-worker connect`
//! (ADR 0003 §3–§4, ADR 0005 Layer 3).
//!
//! Connects a standalone `kata-node` execution host outbound over WebSocket to
//! `kata-control --node-session-listen` (requiring zero inbound firewall ports
//! on the execution host), performs mutual Ed25519 authentication against the
//! pinned control-plane verifying key, maintains `CLOCK_BOOTTIME` lease
//! renewals, persists durable intake state, and runs [`crate::worker_loop`]
//! over the admitted [`CapsuleRoute`].
//!
//! Containment admission (`CapsuleRoute::admit_for`) runs BEFORE dialing
//! `kata-control`, so a host that cannot certify rootless-OCI containment on
//! pinned `youki` refuses locally before ever consuming a connection slot.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use kata_crypto::{SigningKey, VerifyingKey};
use kata_node_session::{HelloMode, NodeIntakeJournal, NodeSessionClientConfig, RemoteNodeClient};
use kata_transport::WorkerSideTransport;
use tracing::{error, info, warn};

use crate::capsule_route::CapsuleRoute;
use crate::owner_home::KataLoginsDir;
use crate::worker_loop::worker_loop;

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

/// Configuration for `kata-worker connect` dialing `kata-control` outbound.
#[derive(Debug, Clone)]
pub struct RemoteNodeConnectConfig {
    /// Outbound WebSocket URL of `kata-control` (`ws://...` or `wss://...`).
    pub control_url: String,
    /// Pinned Ed25519 verifying key of `kata-control`.
    pub control_public_key: VerifyingKey,
    /// Owner-only Ed25519 signing seed file for this node (`node.ed25519.key`).
    pub node_key_file: PathBuf,
    /// Owner-only state directory holding `intake_journal.db`, `incarnation.txt`, and cache.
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
}

/// Load an existing owner-only Ed25519 node signing key or generate a new one
/// (writing `0600` seed hex and sibling `.pub` verifying key hex).
pub fn load_or_create_node_key(key_path: &Path) -> Result<SigningKey> {
    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create node key directory {}", parent.display()))?;
    }
    let signing_key = if key_path.exists() {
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
        SigningKey::from_seed(seed)
    } else {
        let entropy = kata_crypto::generate_shared_secret();
        let digest = kata_crypto::blake3_bytes(entropy.as_bytes());
        let seed: [u8; 32] = digest
            .as_bytes()
            .try_into()
            .expect("blake3 digest is 32 bytes");
        let sk = SigningKey::from_seed(seed);
        std::fs::write(key_path, format!("{}\n", hex::encode(sk.to_bytes())))
            .with_context(|| format!("write node key {}", key_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("chmod 0600 {}", key_path.display()))?;
        }
        sk
    };
    let pub_path = key_path.with_extension("pub");
    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    std::fs::write(&pub_path, format!("{pub_hex}\n"))
        .with_context(|| format!("write node pubkey {}", pub_path.display()))?;
    Ok(signing_key)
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
        let bytes = ulid::Ulid::new().to_bytes();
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

/// Blocking entry point for `kata-worker connect`.
pub fn run_remote_node_daemon(cfg: RemoteNodeConnectConfig) -> Result<()> {
    let rt = tokio::runtime::Runtime::new().context("failed to build tokio runtime")?;
    rt.block_on(remote_node_loop(cfg))
}

/// Async body of `kata-worker connect`: certify rootless-OCI containment BEFORE
/// dialing, authenticate mutually with `kata-control`, and drive `worker_loop`.
pub async fn remote_node_loop(cfg: RemoteNodeConnectConfig) -> Result<()> {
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
                CapsuleRoute::admit_for(main_data_dir, cfg.logins_dir)?
            }
            RemoteNodePlanesMode::RemoteHttp { url, bearer_token } => {
                let cache_dir = cfg.state_dir.join("content-cache");
                let remote_planes = Arc::new(crate::remote_planes::RemotePlaneBackend::open(
                    url.clone(),
                    bearer_token.clone(),
                    &cache_dir,
                )?);
                CapsuleRoute::admit_remote(&cfg.state_dir, remote_planes, cfg.logins_dir)?
            }
        },
        kata_types::sandbox::IsolationClass::MicroVm => {
            let binaries = match cfg.firecracker_binaries {
                Some(b) => b,
                None => crate::firecracker_driver::FirecrackerBinaries::resolve(None, None, None)?,
            };
            match &cfg.planes {
                RemoteNodePlanesMode::LocalDataDir(main_data_dir) => {
                    CapsuleRoute::admit_firecracker_local(
                        main_data_dir,
                        binaries,
                        cfg.logins_dir,
                        cfg.firecracker_env_erofs,
                        cfg.firecracker_cache_dir,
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
                        cfg.firecracker_env_erofs,
                        cfg.firecracker_cache_dir,
                    )?
                }
            }
        }
    };
    info!(
        route = %capsule_route.describe(),
        isolation = cfg.isolation_class.as_str(),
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
    let (generation, incarnation) = next_durable_incarnation(&cfg.state_dir)?;
    let intake_journal = Arc::new(
        NodeIntakeJournal::open(cfg.state_dir.join("intake_journal.db"))
            .map_err(|err| anyhow::anyhow!("open node intake journal: {err}"))?,
    );
    let prior_intake = intake_journal
        .snapshot()
        .map_err(|err| anyhow::anyhow!("read node intake journal snapshot: {err}"))?;

    let mode = HelloMode::Hello;
    let is_fresh_hello = matches!(mode, HelloMode::Hello);
    let session_cfg = NodeSessionClientConfig {
        control_ws_url: cfg.control_url.clone(),
        node_signing_key: node_signing_key.clone(),
        pinned_control_key: cfg.control_public_key,
        generation,
        incarnation,
        release: cfg.release.clone(),
        executor_term_hex,
        isolation_class: cfg.isolation_class.into(),
        containment_certified: true,
        subtree_clean: true,
        slots: cfg.slots.max(1),
        prior_intake,
        mode,
    };

    let client = RemoteNodeClient::connect(session_cfg)
        .await
        .map_err(|err| anyhow::anyhow!("connect to kata-control {}: {err}", cfg.control_url))?;
    let welcome = client.welcome().payload.clone();
    capsule_route.bind_remote_gateway(crate::agent_credential::RemoteGatewayContext {
        node_signing_key,
        node_incarnation: welcome.incarnation,
        slices: client.gateway_slices(),
    });
    // ADR 0003 §4, once the welcome is VERIFIED (`connect` refused anything else) and
    // only for a fresh `Hello`: the welcome settled every prior-incarnation attempt
    // the `Hello` reported, so their journal entries are spent. From here every
    // admitted attempt is journaled under THIS incarnation, and every stage driver
    // forwards the node's renewed `CLOCK_BOOTTIME` lease to its provider.
    if is_fresh_hello {
        intake_journal
            .prune_before(welcome.generation, welcome.incarnation)
            .map_err(|err| anyhow::anyhow!("prune settled node intake entries: {err}"))?;
    }
    capsule_route.bind_remote_intake(crate::node_intake::NodeIntakeContext::new(
        Arc::clone(&intake_journal),
        welcome.incarnation,
        welcome.generation,
    ));
    capsule_route.bind_remote_lease(client.subscribe_lease_deadlines());
    info!(
        initial_lease_deadline_ns = client.current_lease_deadline_ns(),
        "node lease deadlines bound to the capsule route"
    );
    eprintln!(
        "KATA_WORKER_CONNECTED={}:{}",
        welcome.node_id, welcome.node_name
    );
    if let Err(err) = kata_types::systemd_notify::notify_ready() {
        warn!(error = %err, "failed to deliver systemd READY=1 notification");
    }
    let watchdog_handle = kata_types::systemd_notify::watchdog_interval().map(|period| {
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
    info!(
        node_id = %welcome.node_id,
        node_name = %welcome.node_name,
        incarnation = welcome.incarnation,
        lease_ttl_ms = welcome.lease_ttl_ms,
        settled_attempts = welcome.settled_attempts.len(),
        "mutually authenticated with kata-control over outbound WebSocket"
    );

    let transport: Arc<dyn WorkerSideTransport> = Arc::new(client);
    let loop_transport = Arc::clone(&transport);
    let heartbeat_period = cfg.heartbeat_period;
    // The SAME slot count the Hello advertised: the main places up to this many
    // attempts here at once, and the loop runs them concurrently.
    let slots = cfg.slots.max(1);
    let mut loop_handle = tokio::spawn(async move {
        if let Err(err) = worker_loop(
            loop_transport,
            capsule_route,
            heartbeat_period,
            (None, None),
            slots,
        )
        .await
        {
            error!("remote worker loop exited with error: {err}");
        }
    });

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm =
            signal(SignalKind::terminate()).context("failed to install SIGTERM handler")?;
        let mut sigint =
            signal(SignalKind::interrupt()).context("failed to install SIGINT handler")?;
        tokio::select! {
            _ = &mut loop_handle => {
                info!("remote worker loop exited");
            }
            _ = sigterm.recv() => {
                info!("received SIGTERM; remote worker exiting");
                let _ = kata_types::systemd_notify::notify_stopping();
                transport.shutdown().await.ok();
                crate::worker_loop::drain_worker_loop(loop_handle).await;
            }
            _ = sigint.recv() => {
                info!("received SIGINT; remote worker exiting");
                let _ = kata_types::systemd_notify::notify_stopping();
                transport.shutdown().await.ok();
                crate::worker_loop::drain_worker_loop(loop_handle).await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            _ = &mut loop_handle => {
                info!("remote worker loop exited");
            }
            _ = tokio::signal::ctrl_c() => {
                info!("received shutdown signal; remote worker exiting");
                let _ = kata_types::systemd_notify::notify_stopping();
                transport.shutdown().await.ok();
                crate::worker_loop::drain_worker_loop(loop_handle).await;
            }
        }
    }
    if let Some(handle) = watchdog_handle {
        handle.abort();
    }

    Ok(())
}
