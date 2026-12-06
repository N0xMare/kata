//! Standalone Linux Model Gateway binary (`kata-gateway`, ADR 0003 §5, ADR 0005 Layer 4).
//!
//! Runs under its own dedicated host UID with zero worker/agent/VCS crates
//! linked. Holds provider API keys (or forwards upstream through Cloudflare AI
//! Gateway), enforces per-attempt spend slices and cross-slice scope bounds,
//! fsyncs `OPEN`/`CLOSED`/`UNKNOWN` marks in `gateway.db`, and enforces node
//! revocations immediately.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context as _;
use clap::Parser;
use kata_gateway::{
    AdmissionMirror, GatewayJournal, GatewayServerConfig, GatewayServerState, ModelProtocol,
    UpstreamProvider, gateway_router, unix_now_ms,
};
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[command(
    name = "kata-gateway",
    version,
    about = "Kata Linux Model Gateway (credential injection, spend slices, durable marks, revocation mirror)"
)]
struct Cli {
    /// Listen address (`host:port`) for both control and node proxy routes.
    #[arg(long, env = "KATA_GATEWAY_LISTEN", default_value = "127.0.0.1:8460")]
    listen: String,

    /// Path to durable SQLite `gateway.db`.
    #[arg(
        long,
        env = "KATA_GATEWAY_DB",
        default_value = "/var/lib/kata-gateway/data/gateway.db"
    )]
    db: PathBuf,

    /// Separate owner-only (`0700`) identity directory holding `IDENTITY_FORMAT`
    /// and `admission_mirror.db` (ADR 0003 §2). Defaults to the sibling identity
    /// directory next to `--db`'s parent directory.
    #[arg(long, env = "KATA_GATEWAY_IDENTITY_DIR")]
    identity_dir: Option<PathBuf>,

    /// Print the canonical `schemars` JSON Schema bundle (`cloudflare/generated/gateway-schemas.json`) and exit.
    #[arg(long)]
    print_schemas: bool,

    /// Bearer token authenticating control-plane calls (`/control/v1/*`).
    #[arg(long, env = "KATA_GATEWAY_CONTROL_TOKEN", default_value = "")]
    control_token: String,

    /// Upstream OpenAI base URL (direct `https://api.openai.com` or Cloudflare AI Gateway URL).
    #[arg(
        long,
        env = "KATA_OPENAI_BASE_URL",
        default_value = "https://api.openai.com"
    )]
    openai_base_url: String,

    /// Gateway-held OpenAI API key (never exposed to execution nodes).
    #[arg(long, env = "OPENAI_API_KEY")]
    openai_api_key: Option<String>,

    /// Optional owner-only file containing the OpenAI API key (e.g., systemd LoadCredential
    /// or `~/.config/kata/logins/openai-api-key`). Overrides `--openai-api-key` when set.
    #[arg(long, env = "KATA_OPENAI_API_KEY_FILE")]
    openai_api_key_file: Option<PathBuf>,

    /// Upstream Anthropic base URL (direct `https://api.anthropic.com` or Cloudflare AI Gateway URL).
    #[arg(
        long,
        env = "KATA_ANTHROPIC_BASE_URL",
        default_value = "https://api.anthropic.com"
    )]
    anthropic_base_url: String,

    /// Gateway-held Anthropic API key (never exposed to execution nodes).
    #[arg(long, env = "ANTHROPIC_API_KEY")]
    anthropic_api_key: Option<String>,

    /// Optional owner-only file containing the Anthropic API key (e.g., systemd LoadCredential
    /// or `~/.config/kata/logins/anthropic-api-key`). Overrides `--anthropic-api-key` when set.
    #[arg(long, env = "KATA_ANTHROPIC_API_KEY_FILE")]
    anthropic_api_key_file: Option<PathBuf>,
}

fn read_secret_file(path: &PathBuf) -> anyhow::Result<String> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read API key file {}", path.display()))?;
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        anyhow::bail!("API key file {} is empty", path.display());
    }
    Ok(trimmed)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    if cli.print_schemas {
        let schemas = kata_gateway::export_gateway_schemas();
        println!("{}", serde_json::to_string_pretty(&schemas)?);
        return Ok(());
    }
    if cli.control_token.is_empty() {
        anyhow::bail!("--control-token / KATA_GATEWAY_CONTROL_TOKEN must be non-empty");
    }
    let identity_dir = cli.identity_dir.unwrap_or_else(|| {
        let db_parent = cli.db.parent().unwrap_or_else(|| std::path::Path::new("."));
        kata_types::identity_dir::default_sibling_identity_dir(db_parent)
    });
    kata_types::identity_dir::ensure_or_verify_identity_dir(&identity_dir).with_context(|| {
        format!(
            "verify gateway identity directory {}",
            identity_dir.display()
        )
    })?;
    let mirror = Arc::new(
        AdmissionMirror::open(identity_dir.join("admission_mirror.db")).with_context(|| {
            format!(
                "open gateway admission mirror at {}",
                identity_dir.join("admission_mirror.db").display()
            )
        })?,
    );
    let journal = Arc::new(
        GatewayJournal::open_with_mirror(&cli.db, mirror, unix_now_ms())
            .with_context(|| format!("open gateway journal at {}", cli.db.display()))?,
    );

    let openai_key = match cli.openai_api_key_file.as_ref() {
        Some(path) => Some(read_secret_file(path)?),
        None => cli.openai_api_key.filter(|k| !k.is_empty()),
    };
    let anthropic_key = match cli.anthropic_api_key_file.as_ref() {
        Some(path) => Some(read_secret_file(path)?),
        None => cli.anthropic_api_key.filter(|k| !k.is_empty()),
    };

    let mut upstreams = HashMap::new();
    if let Some(key) = openai_key {
        upstreams.insert(
            ModelProtocol::OpenAiResponses,
            UpstreamProvider::bearer(&cli.openai_base_url, key.clone()),
        );
        upstreams.insert(
            ModelProtocol::OpenAiChatCompletions,
            UpstreamProvider::bearer(&cli.openai_base_url, key),
        );
    }
    if let Some(key) = anthropic_key {
        upstreams.insert(
            ModelProtocol::AnthropicMessages,
            UpstreamProvider::anthropic_api_key(&cli.anthropic_base_url, key),
        );
    }

    let state = Arc::new(GatewayServerState::new(
        Arc::clone(&journal),
        GatewayServerConfig {
            control_bearer_token: cli.control_token,
            upstreams,
            max_auth_skew_ms: kata_gateway::MAX_AUTH_SKEW_MS,
        },
    )?);

    let listener = TcpListener::bind(&cli.listen)
        .await
        .with_context(|| format!("bind kata-gateway on {}", cli.listen))?;
    let bound_addr = listener.local_addr().context("read bound gateway addr")?;
    eprintln!("KATA_GATEWAY_LISTENING={bound_addr}");
    if let Err(err) = kata_types::systemd_notify::notify_ready() {
        tracing::warn!(error = %err, "failed to deliver systemd READY=1 notification");
    }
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
    tracing::info!(
        listen = %bound_addr,
        gateway_generation = journal.gateway_generation(),
        release_id = kata_release_digest::RELEASE_ID,
        "kata-gateway listening"
    );
    axum::serve(listener, gateway_router(state))
        .with_graceful_shutdown(async {
            wait_for_shutdown_signal().await;
            let _ = kata_types::systemd_notify::notify_stopping();
        })
        .await
        .context("serve kata-gateway")?;
    if let Some(task) = watchdog_task {
        task.abort();
    }
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
