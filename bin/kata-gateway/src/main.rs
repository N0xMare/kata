//! Standalone Linux Model Gateway binary (`kata-gateway`, ADR 0003 §5, ADR 0005 Layer 4).
//!
//! Runs under its own dedicated host UID with zero worker/agent/VCS crates
//! linked. Holds provider API keys AND owner-only (`0700`/`0600`) single-refresher
//! subscription OAuth credentials (`--login-dir`), enforces per-attempt spend
//! slices and cross-slice scope bounds, fsyncs `OPEN`/`CLOSED`/`UNKNOWN` marks
//! in `gateway.db`, and enforces node revocations immediately.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::{BufRead as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context as _;
use clap::{Parser, Subcommand};
use kata_gateway::{
    AdmissionMirror, DEFAULT_ANTIGRAVITY_BASE_URL, DEFAULT_CHATGPT_BACKEND_BASE_URL,
    DEFAULT_GOOGLE_GEMINI_BASE_URL, GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS,
    GATEWAY_TUNNEL_MAX_FRAME_BYTES, GATEWAY_TUNNEL_MAX_INFLIGHT, GatewayControlTunnelClient,
    GatewayControlTunnelClientConfig, GatewayJournal, GatewayLoginFile, GatewayLoginFileState,
    GatewayOAuthStore, GatewayServerConfig, GatewayServerState, ModelProtocol, OAuthIssuerConfig,
    UpstreamProvider, ensure_owner_only_dir, gateway_control_router, gateway_data_router,
    gateway_router, import_login_dir, import_login_file, inspect_login_dir,
    load_or_create_gateway_key, login_chatgpt_device_code, login_claude_manual, logout_provider,
    read_api_key_file, resolve_tunnel_cf_access, store_api_key, unix_now_ms,
};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Debug, Parser)]
#[command(
    name = "kata-gateway",
    version,
    about = "Kata Linux Model Gateway (credential injection, single-refresher OAuth, spend slices, durable marks, revocation mirror)"
)]
struct Cli {
    /// Listen address (`host:port`) for both control and node proxy routes.
    #[arg(long, env = "KATA_GATEWAY_LISTEN", default_value = "127.0.0.1:8460")]
    listen: String,

    /// Path to durable SQLite `gateway.db`. Defaults to
    /// `/var/lib/kata-gateway/data/gateway.db` when running as root, or
    /// `$XDG_DATA_HOME/kata-gateway/data/gateway.db`
    /// (`~/.local/share/kata-gateway/data/gateway.db`) for non-root users.
    #[arg(long, env = "KATA_GATEWAY_DB")]
    db: Option<PathBuf>,

    /// Separate owner-only (`0700`) identity directory holding `IDENTITY_FORMAT`
    /// and `admission_mirror.db` (ADR 0003 §2). Defaults to the sibling identity
    /// directory next to `--db` when `--db` is explicit or running as root, or
    /// `$XDG_CONFIG_HOME/kata-gateway/identity` (`~/.config/kata-gateway/identity`)
    /// for non-root users.
    #[arg(long, global = true, env = "KATA_GATEWAY_IDENTITY_DIR")]
    identity_dir: Option<PathBuf>,

    /// Owner-only (`0700`) login directory holding `0600` OAuth credential stores
    /// (`anthropic-claude.json`, `openai-chatgpt.json`, `google-antigravity.json`)
    /// and optional API-key files. Defaults to `<identity_dir>/logins`.
    #[arg(long, global = true, env = "KATA_GATEWAY_LOGIN_DIR")]
    login_dir: Option<PathBuf>,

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
    #[arg(long, env = "OPENAI_API_KEY", hide_env_values = true)]
    openai_api_key: Option<String>,

    /// Optional owner-only file containing the OpenAI API key (e.g., systemd LoadCredential
    /// or `<login-dir>/openai-api-key`). Overrides `--openai-api-key` when set.
    #[arg(long, env = "KATA_OPENAI_API_KEY_FILE")]
    openai_api_key_file: Option<PathBuf>,

    /// Upstream ChatGPT subscription backend base URL for `ChatGptOAuth` turns.
    #[arg(
        long,
        env = "KATA_CHATGPT_BASE_URL",
        default_value = DEFAULT_CHATGPT_BACKEND_BASE_URL
    )]
    chatgpt_base_url: String,

    /// Upstream Anthropic base URL (direct `https://api.anthropic.com` or Cloudflare AI Gateway URL).
    #[arg(
        long,
        env = "KATA_ANTHROPIC_BASE_URL",
        default_value = "https://api.anthropic.com"
    )]
    anthropic_base_url: String,

    /// Gateway-held Anthropic API key (never exposed to execution nodes).
    #[arg(long, env = "ANTHROPIC_API_KEY", hide_env_values = true)]
    anthropic_api_key: Option<String>,

    /// Optional owner-only file containing the Anthropic API key (e.g., systemd LoadCredential
    /// or `<login-dir>/anthropic-api-key`). Overrides `--anthropic-api-key` when set.
    #[arg(long, env = "KATA_ANTHROPIC_API_KEY_FILE")]
    anthropic_api_key_file: Option<PathBuf>,

    /// Upstream Google Gemini API base URL for `GoogleAntigravity` API-key turns.
    #[arg(
        long,
        env = "KATA_GOOGLE_BASE_URL",
        default_value = DEFAULT_GOOGLE_GEMINI_BASE_URL
    )]
    google_base_url: String,

    /// Gateway-held Google Gemini API key (never exposed to execution nodes).
    #[arg(long, env = "GEMINI_API_KEY", hide_env_values = true)]
    google_api_key: Option<String>,

    /// Optional owner-only file containing the Google Gemini API key.
    #[arg(long, env = "KATA_GOOGLE_API_KEY_FILE")]
    google_api_key_file: Option<PathBuf>,

    /// Upstream Google Antigravity subscription base URL for `GoogleOAuth` turns.
    #[arg(
        long,
        env = "KATA_ANTIGRAVITY_BASE_URL",
        default_value = DEFAULT_ANTIGRAVITY_BASE_URL
    )]
    antigravity_base_url: String,

    /// Outbound WSS control-plane URL (`ws://...` or `wss://.../internal/gateway-ws`)
    /// so `/control/v1/*` requests arrive over a mutually authenticated reverse tunnel
    /// without exposing an inbound control port (ADR 0009).
    #[arg(long, env = "KATA_GATEWAY_CONTROL_URL")]
    control_url: Option<String>,

    /// Pinned 64-hex Ed25519 verifying key of `kata-control` / `ControlDO` for
    /// mutual authentication in `--control-url` mode.
    #[arg(long, env = "KATA_GATEWAY_CONTROL_PUBLIC_KEY")]
    control_public_key: Option<String>,

    /// Canonical gateway identifier announced in `TunnelHello` and targeted by
    /// `tunnel://<gateway_id>` routes on `kata-control` / `ControlDO`.
    #[arg(long, env = "KATA_GATEWAY_ID")]
    gateway_id: Option<String>,

    /// Optional owner-only (`0600`) Ed25519 signing seed file identifying this
    /// gateway on `--control-url` (defaults to `<identity_dir>/gateway.ed25519.key`).
    #[arg(long, env = "KATA_GATEWAY_KEY_FILE")]
    gateway_key_file: Option<PathBuf>,

    /// Optional owner-only (`0600`) file holding `CF-Access-Client-Id` for outbound
    /// `--control-url` WebSocket dials (fallback: `CF_ACCESS_CLIENT_ID`).
    #[arg(long, env = "KATA_GATEWAY_CF_ACCESS_CLIENT_ID_FILE")]
    cf_access_client_id_file: Option<PathBuf>,

    /// Optional owner-only (`0600`) file holding `CF-Access-Client-Secret` for outbound
    /// `--control-url` WebSocket dials (fallback: `CF_ACCESS_CLIENT_SECRET`).
    #[arg(long, env = "KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE")]
    cf_access_client_secret_file: Option<PathBuf>,

    /// Strip `/control/v1/*` from `--listen` so the TCP listener serves ONLY worker
    /// `/v1/*` data-plane proxy routes and `/healthz`, forcing all control-plane
    /// traffic exclusively over `--control-url` (requires `--control-url`).
    #[arg(
        long,
        env = "KATA_GATEWAY_NO_CONTROL_LISTEN",
        action = clap::ArgAction::SetTrue
    )]
    no_control_listen: bool,

    /// Optional credential management subcommand (omit to run the Model Gateway server).
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Manage gateway-hosted owner-only OAuth logins and API keys (`--login-dir`).
    Login {
        #[command(subcommand)]
        action: LoginAction,
    },
    /// Remove stored gateway credentials for one provider (`openai`/`chatgpt`, `anthropic`/`claude`, `google`/`gemini`).
    Logout {
        /// Provider to remove: `openai` (`chatgpt`), `anthropic` (`claude`), or `google` (`gemini`).
        provider: String,
    },
}

#[derive(Debug, Subcommand)]
enum LoginAction {
    /// Print offline status of every login file inside `--login-dir` (never prints secrets).
    Status,
    /// Safely and non-destructively copy existing kata login file(s) into `--login-dir` (`0700`/`0600`).
    Import {
        /// Source directory containing `anthropic-claude.json`, `openai-chatgpt.json`, etc.
        #[arg(long, conflicts_with = "file")]
        from: Option<PathBuf>,
        /// Single source login file to copy non-destructively.
        #[arg(long, conflicts_with = "from")]
        file: Option<PathBuf>,
        /// Explicit file kind when `--file` uses a non-canonical basename
        /// (`openai-chatgpt`, `openai-api-key`, `anthropic-claude`, `anthropic-api-key`,
        /// `google-antigravity`, `google-api-key`).
        #[arg(long)]
        provider: Option<String>,
    },
    /// Log in to OpenAI (ChatGPT subscription device-code OAuth by default, or `--api-key`).
    #[command(alias = "chatgpt")]
    Openai {
        /// Store an OpenAI API key read from stdin instead of running device-code OAuth.
        #[arg(long)]
        api_key: bool,
        /// Explicitly select ChatGPT subscription device-code OAuth flow (default).
        #[arg(long, conflicts_with = "api_key")]
        device_code: bool,
    },
    /// Log in to Anthropic (Claude subscription PKCE manual code-paste OAuth by default, or `--api-key`).
    #[command(alias = "claude")]
    Anthropic {
        /// Store an Anthropic API key read from stdin instead of running Claude OAuth.
        #[arg(long)]
        api_key: bool,
        /// Explicitly select Claude subscription PKCE manual code-paste OAuth flow (default).
        #[arg(long, conflicts_with = "api_key")]
        manual: bool,
    },
    /// Store a Google Gemini API key read from stdin into `--login-dir/google-api-key`.
    #[command(alias = "gemini")]
    Google {
        /// Store a Gemini API key read from stdin.
        #[arg(long)]
        api_key: bool,
    },
}

fn read_secret_file(path: &Path) -> anyhow::Result<String> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read API key file {}", path.display()))?;
    let trimmed = raw.trim().to_owned();
    if trimmed.is_empty() {
        anyhow::bail!("API key file {} is empty", path.display());
    }
    Ok(trimmed)
}

fn read_line_prompt(prompt: &str) -> anyhow::Result<String> {
    let mut stderr = std::io::stderr();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("read input line from stdin")?;
    let trimmed = line.trim().to_owned();
    if trimmed.is_empty() {
        anyhow::bail!("empty input");
    }
    Ok(trimmed)
}

const SYSTEM_GATEWAY_DB_PATH: &str = "/var/lib/kata-gateway/data/gateway.db";

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedPaths {
    db: PathBuf,
    identity_dir: PathBuf,
    login_dir: PathBuf,
}

fn parse_effective_uid_from_proc_status(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Linux /proc/self/status format: `Uid:\treal\teffective\tsaved\tfs`
            return rest.split_whitespace().nth(1)?.parse::<u32>().ok();
        }
    }
    None
}

fn is_effective_root() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| parse_effective_uid_from_proc_status(&s))
            .is_some_and(|euid| euid == 0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn resolve_paths_with(
    cli_db: Option<&Path>,
    cli_identity_dir: Option<&Path>,
    cli_login_dir: Option<&Path>,
    is_root: bool,
    xdg_data_home: Option<&Path>,
    xdg_config_home: Option<&Path>,
    home: Option<&Path>,
) -> ResolvedPaths {
    let db = match cli_db {
        Some(p) => p.to_path_buf(),
        None if is_root => PathBuf::from(SYSTEM_GATEWAY_DB_PATH),
        None => {
            if let Some(base) = xdg_data_home.filter(|p| !p.as_os_str().is_empty()) {
                base.join("kata-gateway/data/gateway.db")
            } else if let Some(h) = home.filter(|p| !p.as_os_str().is_empty()) {
                h.join(".local/share/kata-gateway/data/gateway.db")
            } else {
                PathBuf::from(SYSTEM_GATEWAY_DB_PATH)
            }
        }
    };
    let identity_dir = match cli_identity_dir {
        Some(p) => p.to_path_buf(),
        None => {
            // Preserve sibling identity_dir beside an explicit `--db` (tests and custom
            // service layouts) and for root system daemons (ADR 0003 §2).
            if cli_db.is_some() || is_root {
                let db_parent = db.parent().unwrap_or_else(|| Path::new("."));
                kata_types::identity_dir::default_sibling_identity_dir(db_parent)
            } else if let Some(base) = xdg_config_home.filter(|p| !p.as_os_str().is_empty()) {
                base.join("kata-gateway/identity")
            } else if let Some(h) = home.filter(|p| !p.as_os_str().is_empty()) {
                h.join(".config/kata-gateway/identity")
            } else {
                let db_parent = db.parent().unwrap_or_else(|| Path::new("."));
                kata_types::identity_dir::default_sibling_identity_dir(db_parent)
            }
        }
    };
    let login_dir = cli_login_dir.map_or_else(|| identity_dir.join("logins"), Path::to_path_buf);
    ResolvedPaths {
        db,
        identity_dir,
        login_dir,
    }
}

fn resolve_paths(cli: &Cli) -> ResolvedPaths {
    let xdg_data_home = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from);
    let xdg_config_home = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    resolve_paths_with(
        cli.db.as_deref(),
        cli.identity_dir.as_deref(),
        cli.login_dir.as_deref(),
        is_effective_root(),
        xdg_data_home.as_deref(),
        xdg_config_home.as_deref(),
        home.as_deref(),
    )
}

/// Ensure `IDENTITY_FORMAT` exists before mutating `<identity_dir>/logins` so running
/// `kata-gateway login ...` on a fresh host before first daemon boot does not leave a
/// non-empty identity directory missing `IDENTITY_FORMAT`.
fn bootstrap_identity_dir_for_login(identity_dir: &Path, login_dir: &Path) -> anyhow::Result<()> {
    if login_dir == identity_dir.join("logins") {
        kata_types::identity_dir::ensure_or_verify_identity_dir(identity_dir).with_context(
            || {
                format!(
                    "initialize gateway identity directory {} before writing logins",
                    identity_dir.display()
                )
            },
        )?;
    }
    Ok(())
}

fn parse_login_file_kind(raw: &str) -> anyhow::Result<GatewayLoginFile> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "openai-chatgpt" | "openai-chatgpt.json" | "chatgpt" | "chat_gpt_oauth" => {
            Ok(GatewayLoginFile::OpenAiChatGpt)
        }
        "openai-api-key" | "openai_api_key" => Ok(GatewayLoginFile::OpenAiApiKey),
        "anthropic-claude" | "anthropic-claude.json" | "claude" | "claude_oauth" => {
            Ok(GatewayLoginFile::AnthropicClaude)
        }
        "anthropic-api-key" | "anthropic_api_key" => Ok(GatewayLoginFile::AnthropicApiKey),
        "google-antigravity" | "google-antigravity.json" | "google_oauth" => {
            Ok(GatewayLoginFile::GoogleAntigravity)
        }
        "google-api-key" | "google_api_key" => Ok(GatewayLoginFile::GoogleApiKey),
        other => anyhow::bail!(
            "unknown --provider {other:?}; expected one of: openai-chatgpt, openai-api-key, \
             anthropic-claude, anthropic-api-key, google-antigravity, google-api-key"
        ),
    }
}

fn format_unix_ms(ms: u64) -> String {
    i64::try_from(ms)
        .ok()
        .and_then(chrono::DateTime::from_timestamp_millis)
        .map_or_else(|| ms.to_string(), |dt| dt.to_rfc3339())
}

async fn run_login_command(login_dir: &Path, action: LoginAction) -> anyhow::Result<()> {
    match action {
        LoginAction::Status => {
            println!("gateway login dir: {}", login_dir.display());
            for entry in inspect_login_dir(login_dir) {
                let name = entry.file.file_name();
                match entry.state {
                    GatewayLoginFileState::Absent => println!("  {name}: absent"),
                    GatewayLoginFileState::Insecure(reason) => {
                        println!("  {name}: INSECURE ({reason})");
                    }
                    GatewayLoginFileState::Malformed(reason) => {
                        println!("  {name}: MALFORMED ({reason})");
                    }
                    GatewayLoginFileState::ApiKey => println!("  {name}: api-key (0600)"),
                    GatewayLoginFileState::OAuth {
                        revision,
                        account_id,
                        organization_id,
                        project,
                        expires_at_unix_ms,
                        has_refresh_token,
                    } => {
                        let exp = expires_at_unix_ms.map_or_else(
                            || "unknown".to_owned(),
                            |ms| {
                                let label = format_unix_ms(ms);
                                if ms <= unix_now_ms() {
                                    format!("{label} (expired; auto-refreshes on next turn)")
                                } else {
                                    label
                                }
                            },
                        );
                        let mut meta = vec![
                            format!("rev={revision}"),
                            format!("refresh={has_refresh_token}"),
                            format!("expires={exp}"),
                        ];
                        if let Some(acct) = account_id {
                            meta.push(format!("account={acct}"));
                        }
                        if let Some(org) = organization_id {
                            meta.push(format!("org={org}"));
                        }
                        if let Some(proj) = project {
                            meta.push(format!("project={proj}"));
                        }
                        println!("  {name}: oauth ({})", meta.join(", "));
                    }
                }
            }
            Ok(())
        }
        LoginAction::Import {
            from,
            file,
            provider,
        } => {
            if let Some(src_dir) = from {
                let imported = import_login_dir(login_dir, &src_dir)
                    .with_context(|| format!("import logins from {}", src_dir.display()))?;
                for kind in imported {
                    println!(
                        "imported {} -> {}",
                        kind.file_name(),
                        kind.path(login_dir).display()
                    );
                }
                Ok(())
            } else if let Some(src_file) = file {
                let explicit = provider.as_deref().map(parse_login_file_kind).transpose()?;
                let kind = import_login_file(login_dir, &src_file, explicit)
                    .with_context(|| format!("import login file {}", src_file.display()))?;
                println!(
                    "imported {} -> {}",
                    kind.file_name(),
                    kind.path(login_dir).display()
                );
                Ok(())
            } else {
                anyhow::bail!("pass either `--from <dir>` or `--file <path>`");
            }
        }
        LoginAction::Openai { api_key, .. } => {
            if api_key {
                let key = read_line_prompt("Paste OpenAI API key: ")?;
                store_api_key(login_dir, GatewayLoginFile::OpenAiApiKey, &key)?;
                println!(
                    "stored OpenAI API key in {}",
                    GatewayLoginFile::OpenAiApiKey.path(login_dir).display()
                );
                Ok(())
            } else {
                let issuer = OAuthIssuerConfig::default();
                let shutdown_signals = ShutdownSignals::install()?;
                let acct = login_chatgpt_device_code(
                    login_dir,
                    &issuer,
                    |prompt| {
                        eprintln!("Open: {}", prompt.verification_url);
                        eprintln!("Enter code: {}", prompt.user_code);
                        eprintln!(
                            "Waiting for approval (expires {})...",
                            format_unix_ms(prompt.expires_at_unix_ms)
                        );
                    },
                    shutdown_signals.wait(),
                )
                .await
                .context("ChatGPT device-code login")?;
                println!(
                    "stored ChatGPT OAuth login (account={acct}) in {}",
                    GatewayLoginFile::OpenAiChatGpt.path(login_dir).display()
                );
                Ok(())
            }
        }
        LoginAction::Anthropic { api_key, .. } => {
            if api_key {
                let key = read_line_prompt("Paste Anthropic API key: ")?;
                store_api_key(login_dir, GatewayLoginFile::AnthropicApiKey, &key)?;
                println!(
                    "stored Anthropic API key in {}",
                    GatewayLoginFile::AnthropicApiKey.path(login_dir).display()
                );
                Ok(())
            } else {
                let issuer = OAuthIssuerConfig::default();
                let (acct, org) = login_claude_manual(
                    login_dir,
                    &issuer,
                    |url| {
                        eprintln!("Open this URL in your browser and authorize:\n  {url}\n");
                    },
                    async {
                        read_line_prompt("Paste the `code#state` or callback URL: ")
                            .map_err(|e| e.to_string())
                    },
                )
                .await
                .context("Claude manual OAuth login")?;
                println!(
                    "stored Claude OAuth login (account={acct}, org={org}) in {}",
                    GatewayLoginFile::AnthropicClaude.path(login_dir).display()
                );
                Ok(())
            }
        }
        LoginAction::Google { api_key: _ } => {
            let key = read_line_prompt("Paste Google Gemini API key: ")?;
            store_api_key(login_dir, GatewayLoginFile::GoogleApiKey, &key)?;
            println!(
                "stored Google API key in {}",
                GatewayLoginFile::GoogleApiKey.path(login_dir).display()
            );
            Ok(())
        }
    }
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

    let ResolvedPaths {
        db,
        identity_dir,
        login_dir,
    } = resolve_paths(&cli);

    if let Some(cmd) = cli.command {
        return match cmd {
            Command::Login { action } => {
                if !matches!(action, LoginAction::Status) {
                    bootstrap_identity_dir_for_login(&identity_dir, &login_dir)?;
                }
                run_login_command(&login_dir, action).await
            }
            Command::Logout { provider } => {
                let removed = logout_provider(&login_dir, &provider)?;
                if removed.is_empty() {
                    println!(
                        "no stored {provider} credentials found in {}",
                        login_dir.display()
                    );
                } else {
                    for p in removed {
                        println!("removed {}", p.display());
                    }
                }
                Ok(())
            }
        };
    }

    if cli.control_token.is_empty() {
        anyhow::bail!("--control-token / KATA_GATEWAY_CONTROL_TOKEN must be non-empty");
    }
    kata_types::identity_dir::ensure_or_verify_identity_dir(&identity_dir).with_context(|| {
        format!(
            "verify gateway identity directory {}",
            identity_dir.display()
        )
    })?;
    ensure_owner_only_dir(&login_dir).with_context(|| {
        format!(
            "verify gateway owner-only login directory {}",
            login_dir.display()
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
        GatewayJournal::open_with_mirror(&db, mirror, unix_now_ms())
            .with_context(|| format!("open gateway journal at {}", db.display()))?,
    );

    let openai_key = match cli.openai_api_key_file.as_ref() {
        Some(path) => Some(read_secret_file(path)?),
        None => match cli.openai_api_key.filter(|k| !k.is_empty()) {
            Some(k) => Some(k),
            None => read_api_key_file(&login_dir, GatewayLoginFile::OpenAiApiKey)?,
        },
    };
    let anthropic_key = match cli.anthropic_api_key_file.as_ref() {
        Some(path) => Some(read_secret_file(path)?),
        None => match cli.anthropic_api_key.filter(|k| !k.is_empty()) {
            Some(k) => Some(k),
            None => read_api_key_file(&login_dir, GatewayLoginFile::AnthropicApiKey)?,
        },
    };
    let google_key = match cli.google_api_key_file.as_ref() {
        Some(path) => Some(read_secret_file(path)?),
        None => match cli.google_api_key.filter(|k| !k.is_empty()) {
            Some(k) => Some(k),
            None => read_api_key_file(&login_dir, GatewayLoginFile::GoogleApiKey)?,
        },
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
    if let Some(key) = google_key {
        upstreams.insert(
            ModelProtocol::GoogleAntigravity,
            UpstreamProvider::google_api_key(&cli.google_base_url, key),
        );
    }

    let oauth_store = Arc::new(
        GatewayOAuthStore::new(&login_dir, OAuthIssuerConfig::default())
            .with_context(|| format!("init gateway OAuth store at {}", login_dir.display()))?,
    );

    let state = Arc::new(
        GatewayServerState::new(
            Arc::clone(&journal),
            GatewayServerConfig {
                control_bearer_token: cli.control_token,
                upstreams,
                max_auth_skew_ms: kata_gateway::MAX_AUTH_SKEW_MS,
            },
        )?
        .with_oauth_store(oauth_store)
        .with_chatgpt_base_url(cli.chatgpt_base_url)
        .with_anthropic_base_url(cli.anthropic_base_url)
        .with_antigravity_base_url(cli.antigravity_base_url)
        .with_google_base_url(cli.google_base_url),
    );

    let control_url = cli
        .control_url
        .clone()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let control_public_key = cli
        .control_public_key
        .clone()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let gateway_id = cli
        .gateway_id
        .clone()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if cli.no_control_listen && control_url.is_none() {
        anyhow::bail!(
            "--no-control-listen requires --control-url (KATA_GATEWAY_CONTROL_URL) so \
             control-plane calls remain reachable over the outbound WSS tunnel"
        );
    }

    let tunnel_client = if let Some(url) = control_url.as_ref() {
        let pinned_key = control_public_key.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "--control-url requires --control-public-key (KATA_GATEWAY_CONTROL_PUBLIC_KEY)"
            )
        })?;
        let gw_id = gateway_id.as_deref().ok_or_else(|| {
            anyhow::anyhow!("--control-url requires --gateway-id (KATA_GATEWAY_ID)")
        })?;
        let key_path = cli
            .gateway_key_file
            .clone()
            .unwrap_or_else(|| identity_dir.join("gateway.ed25519.key"));
        let gateway_signing_key = load_or_create_gateway_key(&key_path)
            .with_context(|| format!("load/create gateway tunnel key at {}", key_path.display()))?;
        let gateway_pubkey_hex = hex::encode(gateway_signing_key.verifying_key().to_bytes());
        eprintln!("KATA_GATEWAY_PUBKEY={gateway_pubkey_hex}");

        let env_cf_id = std::env::var("CF_ACCESS_CLIENT_ID").ok();
        let env_cf_secret = std::env::var("CF_ACCESS_CLIENT_SECRET").ok();
        let cf_access = resolve_tunnel_cf_access(
            cli.cf_access_client_id_file.as_deref(),
            cli.cf_access_client_secret_file.as_deref(),
            env_cf_id.as_deref(),
            env_cf_secret.as_deref(),
        )
        .context("resolve Cloudflare Access headers for outbound gateway tunnel")?;

        let client = GatewayControlTunnelClient::new(
            gateway_control_router(Arc::clone(&state)),
            GatewayControlTunnelClientConfig {
                control_url: url.clone(),
                control_public_key_hex: pinned_key.to_owned(),
                gateway_id: gw_id.to_owned(),
                peer_id: gw_id.to_owned(),
                gateway_signing_key,
                cf_access,
                max_auth_skew_ms: GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS,
                max_frame_bytes: GATEWAY_TUNNEL_MAX_FRAME_BYTES,
                max_inflight: GATEWAY_TUNNEL_MAX_INFLIGHT,
                on_connected: Some(Arc::new(|connected_gw_id| {
                    eprintln!("KATA_GATEWAY_TUNNEL_CONNECTED={connected_gw_id}");
                })),
            },
        )
        .context("configure kata-gateway outbound WSS control tunnel")?;
        Some((url.clone(), gw_id.to_owned(), client))
    } else {
        None
    };

    let listener = TcpListener::bind(&cli.listen)
        .await
        .with_context(|| format!("bind kata-gateway on {}", cli.listen))?;
    let bound_addr = listener.local_addr().context("read bound gateway addr")?;
    // Install SIGTERM/SIGINT handlers before announcing readiness so an
    // immediate shutdown signal after `KATA_GATEWAY_LISTENING=` / `READY=1`
    // is buffered by Tokio and exits gracefully (exit 0).
    let shutdown_signals = ShutdownSignals::install()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        shutdown_signals.wait().await;
        let _ = shutdown_tx.send(true);
    });

    let tunnel_task = tunnel_client.map(|(url, gw_id, client)| {
        let rx = shutdown_rx.clone();
        tracing::info!(
            control_url = %url,
            gateway_id = %gw_id,
            no_control_listen = cli.no_control_listen,
            "starting kata-gateway outbound WSS control tunnel"
        );
        tokio::spawn(async move {
            if let Err(err) = client.run(rx).await {
                tracing::warn!(error = %err, "kata-gateway outbound control tunnel exited with error");
            }
        })
    });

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
        login_dir = %login_dir.display(),
        gateway_generation = journal.gateway_generation(),
        no_control_listen = cli.no_control_listen,
        release_id = kata_release_digest::RELEASE_ID,
        "kata-gateway listening"
    );
    let http_router = if cli.no_control_listen {
        gateway_data_router(state)
    } else {
        gateway_router(state)
    };
    let mut http_shutdown = shutdown_rx;
    axum::serve(listener, http_router)
        .with_graceful_shutdown(async move {
            while !*http_shutdown.borrow() {
                if http_shutdown.changed().await.is_err() {
                    break;
                }
            }
            let _ = kata_types::systemd_notify::notify_stopping();
        })
        .await
        .context("serve kata-gateway")?;
    if let Some(task) = tunnel_task {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
    }
    if let Some(task) = watchdog_task {
        task.abort();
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

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_temp_dir(label: &str) -> TempDirGuard {
        let dir = std::env::temp_dir().join(format!(
            "kata-gateway-bin-test-{}-{}-{}",
            label,
            std::process::id(),
            unix_now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test tempdir");
        TempDirGuard(dir)
    }

    #[test]
    fn parse_effective_uid_reads_second_column() {
        let root_status = "Name:\tkata-gateway\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n";
        assert_eq!(parse_effective_uid_from_proc_status(root_status), Some(0));

        let user_status = "Name:\tkata-gateway\nUid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(
            parse_effective_uid_from_proc_status(user_status),
            Some(1000)
        );

        let setuid_status = "Uid:\t1000\t0\t0\t0\n";
        assert_eq!(parse_effective_uid_from_proc_status(setuid_status), Some(0));
    }

    #[test]
    fn resolve_paths_defaults_to_xdg_for_non_root_and_var_lib_for_root() {
        let home = Path::new("/home/jm");
        let non_root = resolve_paths_with(None, None, None, false, None, None, Some(home));
        assert_eq!(
            non_root,
            ResolvedPaths {
                db: PathBuf::from("/home/jm/.local/share/kata-gateway/data/gateway.db"),
                identity_dir: PathBuf::from("/home/jm/.config/kata-gateway/identity"),
                login_dir: PathBuf::from("/home/jm/.config/kata-gateway/identity/logins"),
            }
        );

        let xdg = resolve_paths_with(
            None,
            None,
            None,
            false,
            Some(Path::new("/srv/data")),
            Some(Path::new("/srv/cfg")),
            Some(home),
        );
        assert_eq!(
            xdg,
            ResolvedPaths {
                db: PathBuf::from("/srv/data/kata-gateway/data/gateway.db"),
                identity_dir: PathBuf::from("/srv/cfg/kata-gateway/identity"),
                login_dir: PathBuf::from("/srv/cfg/kata-gateway/identity/logins"),
            }
        );

        let root = resolve_paths_with(None, None, None, true, None, None, Some(Path::new("/root")));
        assert_eq!(
            root,
            ResolvedPaths {
                db: PathBuf::from("/var/lib/kata-gateway/data/gateway.db"),
                identity_dir: PathBuf::from("/var/lib/kata-gateway/identity"),
                login_dir: PathBuf::from("/var/lib/kata-gateway/identity/logins"),
            }
        );
    }

    #[test]
    fn resolve_paths_preserves_sibling_identity_dir_when_db_is_explicit() {
        let explicit = resolve_paths_with(
            Some(Path::new("/tmp/test-gw/data/gateway.db")),
            None,
            None,
            false,
            None,
            None,
            Some(Path::new("/home/jm")),
        );
        assert_eq!(
            explicit,
            ResolvedPaths {
                db: PathBuf::from("/tmp/test-gw/data/gateway.db"),
                identity_dir: PathBuf::from("/tmp/test-gw/identity"),
                login_dir: PathBuf::from("/tmp/test-gw/identity/logins"),
            }
        );
    }

    #[test]
    fn cli_parses_claude_chatgpt_and_gemini_login_aliases() {
        let claude =
            Cli::try_parse_from(["kata-gateway", "login", "claude"]).expect("parse claude");
        assert!(matches!(
            claude.command,
            Some(Command::Login {
                action: LoginAction::Anthropic { api_key: false, .. }
            })
        ));

        let chatgpt =
            Cli::try_parse_from(["kata-gateway", "login", "chatgpt"]).expect("parse chatgpt");
        assert!(matches!(
            chatgpt.command,
            Some(Command::Login {
                action: LoginAction::Openai { api_key: false, .. }
            })
        ));

        let gemini =
            Cli::try_parse_from(["kata-gateway", "login", "gemini"]).expect("parse gemini");
        assert!(matches!(
            gemini.command,
            Some(Command::Login {
                action: LoginAction::Google { .. }
            })
        ));
    }

    #[test]
    fn login_bootstrap_prevents_identity_format_mismatch_before_first_boot() {
        let tmp = make_temp_dir("bootstrap");

        // Negative control: creating `<identity_dir>/logins` without bootstrapping
        // `IDENTITY_FORMAT` triggers `identity_format_mismatch` on daemon startup.
        let unbootstrapped_id = tmp.0.join("unbootstrapped");
        let unbootstrapped_logins = unbootstrapped_id.join("logins");
        ensure_owner_only_dir(&unbootstrapped_logins).expect("create logins dir");
        assert!(
            kata_types::identity_dir::ensure_or_verify_identity_dir(&unbootstrapped_id).is_err(),
            "expected identity_format_mismatch when logins dir exists without IDENTITY_FORMAT"
        );

        // Positive proof: bootstrapping before login leaves `<identity_dir>` valid for startup.
        let bootstrapped_id = tmp.0.join("bootstrapped");
        let bootstrapped_logins = bootstrapped_id.join("logins");
        bootstrap_identity_dir_for_login(&bootstrapped_id, &bootstrapped_logins)
            .expect("bootstrap identity dir");
        ensure_owner_only_dir(&bootstrapped_logins).expect("create logins dir");
        kata_types::identity_dir::ensure_or_verify_identity_dir(&bootstrapped_id)
            .expect("daemon startup verifies bootstrapped identity dir");
    }
}
