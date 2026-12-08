//! Single-command remote execution node onboarding (`kata-worker join <token>`).
//!
//! Consumes a signed, time-bounded `kata-join-v1.<b64url>` token minted by
//! `kata-control node join-token ...`, validates its Ed25519 signature and
//! expiry fail-closed BEFORE touching disk or network, initializes the node's
//! owner-only (`0700`/`0600`) identity and Ed25519 keypair, enrolls live against
//! `kata-control --node-session-listen` verifying the server's signed
//! `ControlJoinAccepted` response against the token's pinned control public key,
//! and writes ready-to-run `node.toml` (`0600`), `node.env` (`0600`), and
//! `kata-worker.service` files.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, ValueEnum};
use kata_node_session::{RemoteNodeClient, SignedJoinToken};
use serde::{Deserialize, Serialize};

/// Deployment mode for `kata-worker join`, governing default data directories
/// and generated systemd unit scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinMode {
    /// Per-user installation (`~/.local/share/kata/worker`, `systemctl --user`).
    User,
    /// System service installation (`/var/lib/kata/worker`, `systemctl`).
    System,
}

impl JoinMode {
    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::System => "system",
        }
    }
}

/// Output format for `kata-worker join`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum JoinOutputFormat {
    /// Human-readable status summary with exact next commands.
    Text,
    /// Machine-readable JSON report.
    Json,
}

/// CLI arguments for `kata-worker join`.
#[derive(Debug, Args)]
pub struct JoinArgs {
    /// Signed join token (`kata-join-v1.<payload>`), or `-` to read from stdin.
    /// Omit when passing `--token-file`.
    pub token: Option<String>,
    /// Owner-only file containing the signed join token (keeps token out of argv).
    #[arg(long, conflicts_with = "token")]
    pub token_file: Option<PathBuf>,
    /// Node data root holding `identity/`, `state/`, `node.toml`, `node.env`,
    /// and `kata-worker.service`. Defaults to `$XDG_DATA_HOME/kata/worker`
    /// (`--mode user`) or `/var/lib/kata/worker` (`--mode system`).
    #[arg(long, env = "KATA_WORKER_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
    /// Concurrent execution slot override (must be `1..=token.slots`).
    /// Defaults to the slot ceiling granted in the join token.
    #[arg(long)]
    pub slots: Option<u32>,
    /// Service installation scope (`user` or `system`).
    #[arg(long, value_enum, default_value_t = JoinMode::User)]
    pub mode: JoinMode,
    /// Output format (`text` or `json`).
    #[arg(long, value_enum, default_value_t = JoinOutputFormat::Text)]
    pub format: JoinOutputFormat,
}

/// Persisted ready-to-run node configuration written to `<data_dir>/node.toml` (`0600`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinedNodeConfig {
    /// Format version (1).
    pub version: u32,
    /// Control-assigned stable node ULID.
    pub node_id: String,
    /// Enrolled node name.
    pub node_name: String,
    /// Service mode (`user` or `system`).
    pub mode: JoinMode,
    /// Outbound WebSocket URL of `kata-control --node-session-listen`.
    pub control_url: String,
    /// Pinned Ed25519 verifying key of `kata-control` (64 lowercase hex chars).
    pub control_pubkey: String,
    /// Path to the pinned control pubkey file (`<identity_dir>/control.ed25519.pub`).
    pub control_pubkey_file: PathBuf,
    /// Owner-only state directory (`<data_dir>/state`).
    pub state_dir: PathBuf,
    /// Owner-only identity directory (`<data_dir>/identity`).
    pub identity_dir: PathBuf,
    /// Node's Ed25519 private signing key (`<identity_dir>/node.ed25519.key`, `0600`).
    pub node_key_file: PathBuf,
    /// Node's Ed25519 public verifying key (64 lowercase hex chars).
    pub node_pubkey: String,
    /// Effective concurrent execution slot ceiling (`1..=granted_slots`).
    pub slots: u32,
    /// Optional Content Plane base URL for zero-shared-FS execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_plane_url: Option<String>,
    /// Optional Model Gateway URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_url: Option<String>,
    /// Optional pinned Ed25519 verifying key of `kata-gateway`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_pubkey: Option<String>,
    /// Optional Cloudflare R2 endpoint hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r2_endpoint: Option<String>,
    /// Optional Cloudflare R2 bucket hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r2_bucket: Option<String>,
}

/// Result emitted by `kata-worker join` after successful live enrollment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinReport {
    /// Control-assigned stable node ULID.
    pub node_id: String,
    /// Enrolled node name.
    pub node_name: String,
    /// Node's Ed25519 verifying key (64 lowercase hex chars).
    pub node_pubkey: String,
    /// Control plane WebSocket URL verified during enrollment.
    pub control_url: String,
    /// Pinned control plane Ed25519 verifying key (64 lowercase hex chars).
    pub control_pubkey: String,
    /// Effective execution slots configured for this node.
    pub slots: u32,
    /// Granted slot ceiling in `kata-control`'s `admission.db`.
    pub granted_slots: u32,
    /// Service installation mode (`user` or `system`).
    pub mode: JoinMode,
    /// Node data root directory.
    pub data_dir: PathBuf,
    /// Owner-only (`0600`) TOML config path.
    pub config_path: PathBuf,
    /// Owner-only (`0600`) systemd `EnvironmentFile` path.
    pub env_file_path: PathBuf,
    /// Generated systemd unit path.
    pub service_unit_path: PathBuf,
    /// Direct foreground connect command.
    pub connect_command: String,
}

/// Execute `kata-worker join` end-to-end and render the result to stdout.
pub fn run_join_cmd(args: JoinArgs) -> Result<()> {
    let raw_token = read_token_input(args.token.as_deref(), args.token_file.as_deref())?;
    let data_dir = resolve_data_dir(args.data_dir, args.mode)?;
    let now_unix = u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("build tokio runtime for kata-worker join")?;
    let report = rt.block_on(execute_join(
        &raw_token,
        &data_dir,
        args.slots,
        args.mode,
        kata_release_digest::RELEASE_ID,
        now_unix,
    ))?;

    match args.format {
        JoinOutputFormat::Text => {
            println!("--- kata-worker join ---");
            println!("status     enrolled and verified against kata-control"); // kata-spacing: intentional
            println!("node_id    {}", report.node_id); // kata-spacing: intentional
            println!("node_name  {}", report.node_name); // kata-spacing: intentional
            println!("node_key   {}", report.node_pubkey); // kata-spacing: intentional
            println!("control    {}", report.control_url); // kata-spacing: intentional
            println!(
                "slots      {} (granted ceiling: {})", // kata-spacing: intentional
                report.slots, report.granted_slots
            );
            println!("mode       {}", report.mode.as_str()); // kata-spacing: intentional
            println!("config     {}", report.config_path.display()); // kata-spacing: intentional
            println!("env_file   {}", report.env_file_path.display()); // kata-spacing: intentional
            println!("systemd    {}", report.service_unit_path.display()); // kata-spacing: intentional
            println!("next       {}", report.connect_command); // kata-spacing: intentional
            println!("---");
        }
        JoinOutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).context("serialize JoinReport")?
            );
        }
    }
    Ok(())
}

/// Core testable implementation of `kata-worker join`.
///
/// Validates `raw_token` fail-closed at `now_unix`, resolves or generates the
/// node Ed25519 keypair in memory, and completes live enrollment against
/// `kata-control` BEFORE creating directories or mutating any files on disk.
/// Only after `ControlJoinAccepted` verifies against the token's pinned control
/// public key does it atomically commit owner-only `0700`/`0600` identity,
/// config, env, and systemd unit files.
pub async fn execute_join(
    raw_token: &str,
    data_dir: &Path,
    requested_slots: Option<u32>,
    mode: JoinMode,
    release: &str,
    now_unix: u64,
) -> Result<JoinReport> {
    // 1. Validate & verify token signature + expiration FAIL-CLOSED before touching disk.
    let (signed_token, control_vk) = SignedJoinToken::decode_and_verify(raw_token, now_unix)
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let payload = &signed_token.payload;

    // 2. Validate requested slot override before mutating disk or network.
    let effective_slots = match requested_slots {
        Some(0) => bail!("--slots must be >= 1"),
        Some(n) if n > payload.slots => bail!(
            "--slots {n} exceeds the join token's granted slot ceiling ({})",
            payload.slots
        ),
        Some(n) => n,
        None => payload.slots,
    };

    // 3. Load an existing node key read-only OR generate a fresh Ed25519 keypair
    //    purely in memory. Do NOT create directories or touch control.ed25519.pub
    //    until live enrollment succeeds.
    let state_dir = data_dir.join("state");
    let identity_dir = data_dir.join("identity");
    let node_key_file = identity_dir.join("node.ed25519.key");
    let (node_sk, generated_new_key) = if node_key_file.exists() {
        let sk = kata_worker::remote_node::load_node_key(&node_key_file)
            .with_context(|| format!("load existing node key {}", node_key_file.display()))?;
        (sk, false)
    } else {
        (kata_worker::remote_node::generate_node_key(), true)
    };
    let node_pubkey = hex::encode(node_sk.verifying_key().to_bytes());

    // 4. Perform live enrollment against kata-control and verify its signed ControlJoinAccepted
    //    frame against the token's pinned control Ed25519 verifying key + fresh nonce.
    let accepted = RemoteNodeClient::enroll(
        &payload.control_url,
        &control_vk,
        &node_sk,
        &payload.token_id,
        &payload.secret_hex,
        release,
    )
    .await
    .map_err(|err| {
        anyhow::anyhow!(
            "live enrollment against {} failed: {err}",
            payload.control_url
        )
    })?;

    let granted_slots = accepted.payload.slots;
    let final_slots = effective_slots.min(granted_slots.max(1));

    // 5. Commit owner-only (0700) directories and atomic (0600/0644) identity,
    //    config, EnvironmentFile, and systemd unit files ONLY after enroll succeeds.
    ensure_owner_only_dir(data_dir)?;
    ensure_owner_only_dir(&state_dir)?;
    kata_types::identity_dir::ensure_or_verify_identity_dir(&identity_dir)
        .with_context(|| format!("verify node identity directory {}", identity_dir.display()))?;

    if generated_new_key || !node_key_file.with_extension("pub").exists() {
        kata_worker::remote_node::write_node_key_atomic(&node_key_file, &node_sk)
            .with_context(|| format!("persist node key {}", node_key_file.display()))?;
    }

    let control_pubkey_file = identity_dir.join("control.ed25519.pub");
    write_file_atomic(
        &control_pubkey_file,
        format!("{}\n", payload.control_public_key_hex).as_bytes(),
        0o644,
    )
    .with_context(|| {
        format!(
            "write pinned control pubkey {}",
            control_pubkey_file.display()
        )
    })?;

    let config = JoinedNodeConfig {
        version: 1,
        node_id: accepted.payload.node_id.clone(),
        node_name: accepted.payload.node_name.clone(),
        mode,
        control_url: payload.control_url.clone(),
        control_pubkey: payload.control_public_key_hex.clone(),
        control_pubkey_file: control_pubkey_file.clone(),
        state_dir: state_dir.clone(),
        identity_dir: identity_dir.clone(),
        node_key_file: node_key_file.clone(),
        node_pubkey: node_pubkey.clone(),
        slots: final_slots,
        content_plane_url: payload.content_plane_url.clone(),
        gateway_url: payload.gateway_url.clone(),
        gateway_pubkey: payload.gateway_public_key_hex.clone(),
        r2_endpoint: payload.r2_endpoint.clone(),
        r2_bucket: payload.r2_bucket.clone(),
    };

    let config_path = data_dir.join("node.toml");
    let config_toml = toml::to_string_pretty(&config).context("serialize JoinedNodeConfig")?;
    write_file_atomic(&config_path, config_toml.as_bytes(), 0o600)
        .with_context(|| format!("write node config {}", config_path.display()))?;

    let env_file_path = data_dir.join("node.env");
    let env_contents = render_env_file(&config);
    write_file_atomic(&env_file_path, env_contents.as_bytes(), 0o600)
        .with_context(|| format!("write node env file {}", env_file_path.display()))?;

    let worker_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("kata-worker"));
    let service_unit_path = data_dir.join("kata-worker.service");
    let service_contents = render_systemd_unit(&config, &env_file_path, &worker_bin);
    write_file_atomic(&service_unit_path, service_contents.as_bytes(), 0o644)
        .with_context(|| format!("write systemd unit {}", service_unit_path.display()))?;

    let connect_command = render_connect_command(&config);

    Ok(JoinReport {
        node_id: accepted.payload.node_id,
        node_name: accepted.payload.node_name,
        node_pubkey,
        control_url: payload.control_url.clone(),
        control_pubkey: payload.control_public_key_hex.clone(),
        slots: final_slots,
        granted_slots,
        mode,
        data_dir: data_dir.to_path_buf(),
        config_path,
        env_file_path,
        service_unit_path,
        connect_command,
    })
}

fn read_token_input(token_arg: Option<&str>, token_file: Option<&Path>) -> Result<String> {
    match (token_arg, token_file) {
        (Some("-"), None) => {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .context("read join token from stdin")?;
            Ok(buf)
        }
        (Some(raw), None) => Ok(raw.to_owned()),
        (None, Some(path)) => std::fs::read_to_string(path)
            .with_context(|| format!("read join token file {}", path.display())),
        (None, None) => bail!(
            "missing join token: pass `kata-worker join <token>`, `kata-worker join -` (stdin), \
             or `kata-worker join --token-file <path>`"
        ),
        (Some(_), Some(_)) => {
            bail!("specify either a positional <token> or --token-file, not both")
        }
    }
}

fn resolve_data_dir(explicit: Option<PathBuf>, mode: JoinMode) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return Ok(dir);
    }
    match mode {
        JoinMode::System => Ok(PathBuf::from("/var/lib/kata/worker")),
        JoinMode::User => {
            if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
                return Ok(PathBuf::from(xdg).join("kata").join("worker"));
            }
            if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
                return Ok(PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("kata")
                    .join("worker"));
            }
            bail!(
                "cannot resolve default --data-dir for --mode user (neither XDG_DATA_HOME nor HOME is set); \
                 pass --data-dir explicitly"
            )
        }
    }
}

fn ensure_owner_only_dir(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("create directory {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 0700 {}", path.display()))?;
    }
    Ok(())
}

fn write_file_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let pid = std::process::id();

    let (tmp_path, mut file) = {
        let mut opened = None;
        for _ in 0..32 {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(mode);
            }
            match opts.open(&candidate) {
                Ok(f) => {
                    opened = Some((candidate, f));
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("create temp file {}", candidate.display()));
                }
            }
        }
        opened.ok_or_else(|| {
            anyhow::anyhow!("failed to allocate unique temp file for {}", path.display())
        })?
    };

    let write_res: Result<()> = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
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

fn render_env_file(cfg: &JoinedNodeConfig) -> String {
    let mut lines = vec![
        "# Generated by `kata-worker join` — owner-only (0600).".to_owned(),
        format!("KATA_CONTROL_URL={}", cfg.control_url),
        format!("KATA_CONTROL_PUBKEY={}", cfg.control_pubkey_file.display()),
        format!("KATA_STATE_DIR={}", cfg.state_dir.display()),
        format!("KATA_NODE_IDENTITY_DIR={}", cfg.identity_dir.display()),
        format!("KATA_NODE_KEY_FILE={}", cfg.node_key_file.display()),
        format!("KATA_NODE_SLOTS={}", cfg.slots),
    ];
    if let Some(cp) = cfg.content_plane_url.as_deref() {
        lines.push(format!("KATA_CONTENT_PLANE_URL={cp}"));
    }
    if let Some(gw) = cfg.gateway_url.as_deref() {
        lines.push(format!("KATA_GATEWAY_URL={gw}"));
    }
    if let Some(ep) = cfg.r2_endpoint.as_deref() {
        lines.push(format!("R2_ENDPOINT={ep}"));
    }
    if let Some(bucket) = cfg.r2_bucket.as_deref() {
        lines.push(format!("R2_BUCKET={bucket}"));
    }
    lines.push(String::new());
    lines.join("\n")
}

fn render_systemd_unit(cfg: &JoinedNodeConfig, env_file: &Path, worker_bin: &Path) -> String {
    let wanted_by = match cfg.mode {
        JoinMode::User => "default.target",
        JoinMode::System => "multi-user.target",
    };
    format!(
        "[Unit]\n\
         Description=Kata remote execution worker ({node_name})\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         EnvironmentFile={env_file}\n\
         ExecStart={worker_bin} connect\n\
         Restart=always\n\
         RestartSec=3\n\
         Delegate=yes\n\
         \n\
         [Install]\n\
         WantedBy={wanted_by}\n",
        node_name = cfg.node_name,
        env_file = env_file.display(),
        worker_bin = worker_bin.display(),
    )
}

fn render_connect_command(cfg: &JoinedNodeConfig) -> String {
    let mut parts = vec![
        "kata-worker connect".to_owned(),
        format!("--control-url {}", cfg.control_url),
        format!("--control-pubkey {}", cfg.control_pubkey_file.display()),
        format!("--state-dir {}", cfg.state_dir.display()),
        format!("--identity-dir {}", cfg.identity_dir.display()),
        format!("--slots {}", cfg.slots),
    ];
    if let Some(cp) = cfg.content_plane_url.as_deref() {
        parts.push(format!("--content-plane-url {cp}"));
    }
    parts.join(" ")
}
