//! `kata-effects` — isolated Linux VCS & forge effects worker (ADR 0003 §1, §7 & X1,
//! ADR 0005 Layer 5).
//!
//! Sole process touching the jj repositories and the dedicated `kata-effects`
//! host account's git / `gh` credentials. Serves [`ExecutionWorkspaceProvider`]
//! and [`Forge`] over an Ed25519-authenticated Unix domain socket (or TCP
//! listener), supporting both single-repository (`--repo`) and named
//! multi-repository (`--named-repo NAME=PATH`) routing with optional explicit
//! commit identity (`--commit-name` / `--commit-email`) and idle-timeout exit
//! for systemd socket activation (`Accept=no`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Parser;
use kata_effects_rpc::{
    DEFAULT_EFFECTS_REPO, DEFAULT_MAX_AUTH_SKEW_MS, EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS,
    EFFECTS_TUNNEL_MAX_FRAME_BYTES, EFFECTS_TUNNEL_MAX_INFLIGHT, EffectsRepoTarget,
    EffectsRpcServer, EffectsRpcServerConfig, EffectsTunnelClient, EffectsTunnelClientConfig,
    TunnelCfAccess, load_or_create_ed25519_key,
};
use kata_types::commit_identity::CommitIdentity;
use kata_vcs::{GhCliForge, JjBackend, VcsBackend};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::watch;

#[derive(Debug, Parser)]
#[command(
    name = "kata-effects",
    version,
    about = "Isolated Linux VCS & forge effects worker for kata"
)]
struct Args {
    /// Path to the default jj/git repository managed by this effects worker
    /// (registered under `"default"` unless `--named-repo` is used).
    #[arg(long, env = "KATA_EFFECTS_REPO")]
    repo: Option<PathBuf>,

    /// Additional named repositories as `NAME=PATH` (repeatable or comma-separated
    /// via `KATA_EFFECTS_REPOS`). Enables one `kata-effects` daemon to serve
    /// multiple repositories over a single authenticated socket.
    #[arg(long = "named-repo", env = "KATA_EFFECTS_REPOS", value_delimiter = ',')]
    named_repos: Vec<String>,

    /// Default repository name when a client omits `--effects-repo` on a
    /// multi-repo daemon (defaults to `"default"` when `--repo` is set, or the
    /// sole `--named-repo` when only one is given).
    #[arg(long, env = "KATA_EFFECTS_DEFAULT_REPO")]
    default_repo: Option<String>,

    /// Explicit git commit author/committer name applied to every mounted
    /// repository, bypassing ambient host `~/.gitconfig` probing. Requires
    /// `--commit-email`.
    #[arg(long, env = "KATA_EFFECTS_COMMIT_NAME")]
    commit_name: Option<String>,

    /// Explicit git commit author/committer email applied to every mounted
    /// repository, bypassing ambient host `~/.gitconfig` probing. Requires
    /// `--commit-name`.
    #[arg(long, env = "KATA_EFFECTS_COMMIT_EMAIL")]
    commit_email: Option<String>,

    /// Unix domain socket path to bind (mutually exclusive with `--listen` and `--control-url`).
    #[arg(long, env = "KATA_EFFECTS_SOCKET")]
    socket: Option<PathBuf>,

    /// TCP listen address (mutually exclusive with `--socket` and `--control-url`).
    #[arg(long, env = "KATA_EFFECTS_LISTEN")]
    listen: Option<SocketAddr>,

    /// Outbound WSS control-plane URL (`ws://...` or `wss://.../internal/effects-ws`)
    /// for zero-inbound-port reverse-tunnel mode (ADR 0009; mutually exclusive with
    /// `--socket` and `--listen`).
    #[arg(long, env = "KATA_EFFECTS_CONTROL_URL")]
    control_url: Option<String>,

    /// Pinned 64-hex Ed25519 verifying key of `kata-control` / `ControlDO` for
    /// mutual authentication in `--control-url` mode.
    #[arg(long, env = "KATA_EFFECTS_CONTROL_PUBLIC_KEY")]
    control_public_key: Option<String>,

    /// Stable peer identifier announced in `TunnelHello` in `--control-url` mode.
    #[arg(long, env = "KATA_EFFECTS_PEER_ID", default_value = "kata-effects")]
    effects_peer_id: String,

    /// Owner-only (`0600`) Ed25519 signing seed file identifying this `kata-effects`
    /// daemon in `--control-url` mode (created with `0600` if absent).
    #[arg(long, env = "KATA_EFFECTS_KEY_FILE")]
    effects_key_file: Option<PathBuf>,

    /// Optional owner-only (`0600`) file holding `CF-Access-Client-Id` for outbound
    /// `--control-url` WebSocket dials (fallback: `CF_ACCESS_CLIENT_ID`).
    #[arg(long, env = "KATA_EFFECTS_CF_ACCESS_CLIENT_ID_FILE")]
    cf_access_client_id_file: Option<PathBuf>,

    /// Optional owner-only (`0600`) file holding `CF-Access-Client-Secret` for outbound
    /// `--control-url` WebSocket dials (fallback: `CF_ACCESS_CLIENT_SECRET`).
    #[arg(long, env = "KATA_EFFECTS_CF_ACCESS_CLIENT_SECRET_FILE")]
    cf_access_client_secret_file: Option<PathBuf>,

    /// Authorized `kata-control` Ed25519 verifying key(s) in lowercase hex
    /// (comma-separated or repeated). Fail closed if empty in socket/listen mode.
    #[arg(
        long = "control-pubkey",
        env = "KATA_EFFECTS_CONTROL_PUBKEYS",
        value_delimiter = ','
    )]
    control_pubkeys: Vec<String>,

    /// Optional custom path to the `gh` binary (defaults to `gh` on PATH).
    #[arg(long, env = "KATA_EFFECTS_GH_BIN")]
    gh_bin: Option<PathBuf>,

    /// Optional idle exit timeout in seconds (for socket-activated `Accept=no`
    /// systemd units; omit or 0 to stay running indefinitely).
    #[arg(long, env = "KATA_EFFECTS_IDLE_TIMEOUT_SECS", default_value_t = 0)]
    idle_timeout_secs: u64,

    /// Maximum clock skew in milliseconds accepted on signed requests.
    #[arg(
        long,
        env = "KATA_EFFECTS_MAX_AUTH_SKEW_MS",
        default_value_t = DEFAULT_MAX_AUTH_SKEW_MS
    )]
    max_auth_skew_ms: u64,
}

fn parse_named_repo(spec: &str) -> anyhow::Result<(String, PathBuf)> {
    let Some((raw_name, raw_path)) = spec.split_once('=') else {
        bail!("invalid --named-repo {spec:?}: expected NAME=PATH");
    };
    let name = raw_name.trim();
    let path = raw_path.trim();
    if name.is_empty() || path.is_empty() {
        bail!("invalid --named-repo {spec:?}: both NAME and PATH must be non-empty");
    }
    Ok((name.to_owned(), PathBuf::from(path)))
}

fn parse_commit_identity(
    name: Option<String>,
    email: Option<String>,
) -> anyhow::Result<Option<CommitIdentity>> {
    let name = name.filter(|s| !s.trim().is_empty());
    let email = email.filter(|s| !s.trim().is_empty());
    match (name, email) {
        (None, None) => Ok(None),
        (Some(n), Some(e)) => Ok(Some(CommitIdentity::new(n, e))),
        _ => bail!(
            "explicit commit identity requires both --commit-name (KATA_EFFECTS_COMMIT_NAME) \
             and --commit-email (KATA_EFFECTS_COMMIT_EMAIL)"
        ),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let control_url = args
        .control_url
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let control_public_key = args
        .control_public_key
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mode_count = usize::from(args.socket.is_some())
        + usize::from(args.listen.is_some())
        + usize::from(control_url.is_some());
    if mode_count == 0 {
        bail!(
            "specify exactly one of --socket <path>, --listen <addr>, or --control-url <ws(s)://...>"
        );
    }
    if mode_count > 1 {
        bail!("--socket, --listen, and --control-url are mutually exclusive");
    }

    let mut allowed: BTreeSet<String> = args
        .control_pubkeys
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(pinned) = control_public_key.as_ref() {
        allowed.insert(pinned.clone());
    }
    if control_url.is_some() && control_public_key.is_none() {
        bail!(
            "--control-url requires --control-public-key (or KATA_EFFECTS_CONTROL_PUBLIC_KEY) \
             for mutual Ed25519 authentication"
        );
    }
    if allowed.is_empty() {
        bail!(
            "refusing to start kata-effects without at least one --control-pubkey \
             (or KATA_EFFECTS_CONTROL_PUBKEYS)"
        );
    }

    let explicit_identity = parse_commit_identity(args.commit_name, args.commit_email)?;

    let mut repo_paths: BTreeMap<String, PathBuf> = BTreeMap::new();
    if let Some(default_path) = args.repo {
        repo_paths.insert(DEFAULT_EFFECTS_REPO.to_owned(), default_path);
    }
    for spec in args.named_repos {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (name, path) = parse_named_repo(trimmed)?;
        if repo_paths.insert(name.clone(), path).is_some() {
            bail!("duplicate repository name {name:?} in kata-effects configuration");
        }
    }
    if repo_paths.is_empty() {
        bail!(
            "refusing to start kata-effects without --repo <PATH> or at least one \
             --named-repo NAME=PATH"
        );
    }

    let default_repo = args.default_repo.or_else(|| {
        if repo_paths.contains_key(DEFAULT_EFFECTS_REPO) {
            Some(DEFAULT_EFFECTS_REPO.to_owned())
        } else if repo_paths.len() == 1 {
            repo_paths.keys().next().cloned()
        } else {
            None
        }
    });

    let mut mounted: BTreeMap<String, EffectsRepoTarget> = BTreeMap::new();
    for (name, path) in &repo_paths {
        let backend = <JjBackend as VcsBackend>::open(path)
            .with_context(|| format!("open jj repository {name:?} at {}", path.display()))?
            .with_configured_identity(explicit_identity.clone())
            .with_context(|| format!("configure commit identity for repository {name:?}"))?;
        let forge = match &args.gh_bin {
            Some(program) => GhCliForge::with_program(program.clone(), path),
            None => GhCliForge::new(path),
        };
        mounted.insert(
            name.clone(),
            EffectsRepoTarget {
                provider: Arc::new(backend),
                forge: Some(Arc::new(forge)),
            },
        );
    }

    let idle_timeout =
        (args.idle_timeout_secs > 0).then(|| Duration::from_secs(args.idle_timeout_secs));
    let config = EffectsRpcServerConfig {
        allowed_control_pubkeys_hex: allowed,
        max_auth_skew_ms: args.max_auth_skew_ms,
        idle_timeout,
    };
    let server = Arc::new(
        EffectsRpcServer::multi_repo(mounted, default_repo.clone(), config)
            .context("construct multi-repo EffectsRpcServer")?,
    );
    let mounted_names: Vec<String> = repo_paths.keys().cloned().collect();

    // Install SIGTERM/SIGINT handlers synchronously on the main task before
    // binding, emitting `KATA_EFFECTS_LISTENING=`, or calling `notify_ready()`,
    // so an immediate shutdown signal never races task scheduling.
    let shutdown_signals = ShutdownSignals::install()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown_signals.wait().await;
        let _ = shutdown_tx.send(true);
    });

    let watchdog_task = kata_types::systemd_notify::watchdog_interval().map(|period| {
        tracing::info!(
            watchdog_period_ms = period.as_millis(),
            "arming systemd WATCHDOG=1 heartbeat loop"
        );
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                if let Err(err) = kata_types::systemd_notify::notify_watchdog() {
                    tracing::warn!(error = %err, "failed to deliver systemd WATCHDOG=1 notification");
                }
            }
        })
    });

    match (args.socket, args.listen, control_url) {
        (Some(socket_path), None, None) => {
            if let Some(parent) = socket_path.parent() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!(
                        "create parent directory for socket {}",
                        socket_path.display()
                    )
                })?;
            }
            if socket_path.exists() {
                std::fs::remove_file(&socket_path)
                    .with_context(|| format!("remove stale socket {}", socket_path.display()))?;
            }
            let listener = UnixListener::bind(&socket_path).with_context(|| {
                format!("bind kata-effects unix socket at {}", socket_path.display())
            })?;
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660))
                .with_context(|| format!("chmod 0660 {}", socket_path.display()))?;
            eprintln!("KATA_EFFECTS_LISTENING={}", socket_path.display());
            if let Err(err) = kata_types::systemd_notify::notify_ready() {
                tracing::warn!(error = %err, "failed to deliver systemd READY=1 notification");
            }
            tracing::info!(
                socket = %socket_path.display(),
                repos = ?mounted_names,
                default_repo = ?default_repo,
                explicit_identity = explicit_identity.is_some(),
                "kata-effects listening on unix socket"
            );
            server.serve_unix_listener(listener, shutdown_rx).await?;
            let _ = kata_types::systemd_notify::notify_stopping();
            if let Some(task) = watchdog_task {
                task.abort();
            }
            let _ = std::fs::remove_file(&socket_path);
        }
        (None, Some(addr), None) => {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind kata-effects tcp listener at {addr}"))?;
            let bound = listener.local_addr().context("read bound tcp addr")?;
            eprintln!("KATA_EFFECTS_LISTENING={bound}");
            if let Err(err) = kata_types::systemd_notify::notify_ready() {
                tracing::warn!(error = %err, "failed to deliver systemd READY=1 notification");
            }
            tracing::info!(
                listen = %bound,
                repos = ?mounted_names,
                default_repo = ?default_repo,
                explicit_identity = explicit_identity.is_some(),
                release_id = kata_release_digest::RELEASE_ID,
                "kata-effects listening on tcp"
            );
            server.serve_tcp_listener(listener, shutdown_rx).await?;
            let _ = kata_types::systemd_notify::notify_stopping();
            if let Some(task) = watchdog_task {
                task.abort();
            }
        }
        (None, None, Some(url)) => {
            let key_path = args
                .effects_key_file
                .unwrap_or_else(|| PathBuf::from("/var/lib/kata-effects/effects.ed25519.key"));
            let effects_signing_key = load_or_create_ed25519_key(&key_path).with_context(|| {
                format!("load/create effects tunnel key at {}", key_path.display())
            })?;
            let effects_pubkey_hex = hex::encode(effects_signing_key.verifying_key().to_bytes());
            eprintln!("KATA_EFFECTS_PUBKEY={effects_pubkey_hex}");

            let env_cf_id = std::env::var("CF_ACCESS_CLIENT_ID").ok();
            let env_cf_secret = std::env::var("CF_ACCESS_CLIENT_SECRET").ok();
            let cf_access = TunnelCfAccess::resolve_optional(
                args.cf_access_client_id_file.as_deref(),
                args.cf_access_client_secret_file.as_deref(),
                env_cf_id.as_deref(),
                env_cf_secret.as_deref(),
            )
            .context("resolve Cloudflare Access headers for outbound effects tunnel")?;

            let notified_ready = Arc::new(AtomicBool::new(false));
            let ready_flag = Arc::clone(&notified_ready);
            let tunnel_client = EffectsTunnelClient::new(
                server,
                EffectsTunnelClientConfig {
                    control_url: url.clone(),
                    control_public_key_hex: control_public_key
                        .expect("validated control_public_key above"),
                    peer_id: args.effects_peer_id.clone(),
                    effects_signing_key,
                    cf_access,
                    max_auth_skew_ms: EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS,
                    max_frame_bytes: EFFECTS_TUNNEL_MAX_FRAME_BYTES,
                    max_inflight: EFFECTS_TUNNEL_MAX_INFLIGHT,
                    on_connected: Some(Arc::new(move |peer_id| {
                        eprintln!("KATA_EFFECTS_TUNNEL_CONNECTED={peer_id}");
                        if !ready_flag.swap(true, Ordering::SeqCst)
                            && let Err(err) = kata_types::systemd_notify::notify_ready()
                        {
                            tracing::warn!(
                                error = %err,
                                "failed to deliver systemd READY=1 notification"
                            );
                        }
                    })),
                },
            )
            .context("configure kata-effects outbound WSS tunnel client")?;

            tracing::info!(
                control_url = %url,
                peer_id = %args.effects_peer_id,
                pubkey = %effects_pubkey_hex,
                repos = ?mounted_names,
                default_repo = ?default_repo,
                explicit_identity = explicit_identity.is_some(),
                member_transfer = "presigned_r2",
                release_id = kata_release_digest::RELEASE_ID,
                "kata-effects starting in zero-inbound-port outbound WSS tunnel mode (presigned R2 member transfers)"
            );
            tunnel_client
                .run(shutdown_rx)
                .await
                .context("run kata-effects outbound WSS tunnel")?;
            let _ = kata_types::systemd_notify::notify_stopping();
            if let Some(task) = watchdog_task {
                task.abort();
            }
        }
        _ => {
            if let Some(task) = watchdog_task {
                task.abort();
            }
            bail!("--socket, --listen, and --control-url are mutually exclusive");
        }
    }

    Ok(())
}

struct ShutdownSignals {
    #[cfg(unix)]
    sigterm: tokio::signal::unix::Signal,
    #[cfg(unix)]
    sigint: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    fn install() -> anyhow::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let sigterm = signal(SignalKind::terminate()).context("install SIGTERM handler")?;
            let sigint = signal(SignalKind::interrupt()).context("install SIGINT handler")?;
            Ok(Self { sigterm, sigint })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    async fn wait(self) {
        #[cfg(unix)]
        {
            let Self {
                mut sigterm,
                mut sigint,
            } = self;
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = sigint.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}
