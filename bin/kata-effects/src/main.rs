//! `kata-effects` — isolated Linux VCS & forge effects worker (ADR 0003 §1, §7 & X1,
//! ADR 0005 Layer 5).
//!
//! Sole process touching the jj repository and the dedicated `kata-effects`
//! host account's git / `gh` credentials. Serves [`ExecutionWorkspaceProvider`]
//! and [`Forge`] over an Ed25519-authenticated Unix domain socket (or TCP
//! listener), with optional idle-timeout exit for systemd socket activation
//! (`Accept=no`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Parser;
use kata_effects_rpc::{DEFAULT_MAX_AUTH_SKEW_MS, EffectsRpcServer, EffectsRpcServerConfig};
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
    /// Path to the jj/git repository managed by this effects worker.
    #[arg(long, env = "KATA_EFFECTS_REPO")]
    repo: PathBuf,

    /// Unix domain socket path to bind (mutually exclusive with `--listen`).
    #[arg(long, env = "KATA_EFFECTS_SOCKET")]
    socket: Option<PathBuf>,

    /// TCP listen address (mutually exclusive with `--socket`).
    #[arg(long, env = "KATA_EFFECTS_LISTEN")]
    listen: Option<SocketAddr>,

    /// Authorized `kata-control` Ed25519 verifying key(s) in lowercase hex
    /// (comma-separated or repeated). Fail closed if empty.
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let allowed: BTreeSet<String> = args
        .control_pubkeys
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if allowed.is_empty() {
        bail!(
            "refusing to start kata-effects without at least one --control-pubkey \
             (or KATA_EFFECTS_CONTROL_PUBKEYS)"
        );
    }

    let backend = Arc::new(
        <JjBackend as VcsBackend>::open(&args.repo)
            .with_context(|| format!("open jj repository at {}", args.repo.display()))?,
    );
    let forge = Arc::new(match args.gh_bin {
        Some(program) => GhCliForge::with_program(program, &args.repo),
        None => GhCliForge::new(&args.repo),
    });

    let idle_timeout =
        (args.idle_timeout_secs > 0).then(|| Duration::from_secs(args.idle_timeout_secs));
    let config = EffectsRpcServerConfig {
        allowed_control_pubkeys_hex: allowed,
        max_auth_skew_ms: args.max_auth_skew_ms,
        idle_timeout,
    };
    let server = Arc::new(EffectsRpcServer::new(backend, Some(forge), config));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });

    match (args.socket, args.listen) {
        (Some(socket_path), None) => {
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
            tracing::info!(
                socket = %socket_path.display(),
                repo = %args.repo.display(),
                "kata-effects listening on unix socket"
            );
            server.serve_unix_listener(listener, shutdown_rx).await?;
            let _ = std::fs::remove_file(&socket_path);
        }
        (None, Some(addr)) => {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind kata-effects tcp listener at {addr}"))?;
            let bound = listener.local_addr().context("read bound tcp addr")?;
            eprintln!("KATA_EFFECTS_LISTENING={bound}");
            tracing::info!(
                listen = %bound,
                repo = %args.repo.display(),
                "kata-effects listening on tcp"
            );
            server.serve_tcp_listener(listener, shutdown_rx).await?;
        }
        (Some(_), Some(_)) => {
            bail!("specify either --socket or --listen, not both");
        }
        (None, None) => {
            bail!("specify either --socket <path> or --listen <addr>");
        }
    }

    Ok(())
}
