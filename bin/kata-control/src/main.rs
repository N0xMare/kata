//! Dedicated Linux control-plane binary (`kata-control`,
//! ADR 0003 §1 & S1, ADR 0005 Layers 1–5).
//!
//! Owns durable workflow authority (`operational.db`, `stage_cache.db`/CAS,
//! `memory.db`, `ledger_events.db`) and `<identity_dir>` (`IDENTITY_FORMAT`,
//! `control.ed25519.{key,pub}`, `admission.db`), serves the REST/SSE
//! API and `GET /api/v1/deployment/facts`, compiles submitted [`SourceBundle`]s
//! inside a re-executed, seccomp-confined `kata-eval-child`, and wires the
//! backend-neutral protocol seams:
//! - Isolated VCS & forge effects worker (`--effects-socket` / `--effects-addr`)
//! - Model Gateway (`--gateway-url`, Linux `kata-gateway` or `cloudflare/gateway/`)
//! - Outbound-dialing Remote Node Sessions (`--node-session-listen`)
//! - Portable Content Plane (`--content-plane-listen` for Topology A Linux CAS)
//!
//! Links ZERO worker, agent, nanocode, Code Mode, QuickJS, or VCS (`kata-vcs`,
//! `jj-lib`, `gix`, `gix-pack`) crates (enforced by
//! `tests/dependency_closure_guard.rs` via `cargo tree`).

#![forbid(unsafe_code)]

mod install;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use kata_api::executor::WorkflowExecutor;
use kata_api::server::ApiServer;
use kata_api::state::AppState;
use kata_content_contract::AttemptPolicyRegistry;
use kata_content_plane::local::{
    LocalCasContentPlane, LocalContentServerState, local_content_router,
};
use kata_core::ConfigManager;
use kata_core::ledger::InFlightLedger;
use kata_core::operational::OperationalDb;
use kata_core::store::{SqliteNativeMemoryStore, SqliteWorkflowStore};
use kata_core::{SubsystemHealth, SubsystemId, SystemHealth};
use kata_crypto::{SigningKey, VerifyingKey};
use kata_effects_contract::{ExecutionWorkspaceProvider, Forge};
use kata_effects_rpc::{
    EffectsEndpoint, EffectsTunnelAcceptor, EffectsTunnelAcceptorConfig, RemoteEffectsClient,
};
use kata_eval_child::EvalChildProgram;
use kata_gateway::{
    GatewayControlClient, GatewayControlTunnelRegistry, GatewayControlTunnelRegistryConfig,
};
use kata_gateway_contract::{
    LoginMode, ModelProtocol, NodeRevocationSyncRequest, SliceGrantRequest,
};
use kata_node_session::{
    AdmittedNode, ControlSessionConfig, GatewaySliceGrant, GatewaySliceMinter, IncomingNodeStream,
    JoinToken, NodeRegistry, RemoteNodeSessionServer, SignedJoinToken, SignedJoinTokenParams,
};
use kata_transport::WorkerTransport;
use kata_transport::heartbeat::HeartbeatMonitor;
use kata_transport::supervisor::WorkerPoolSupervisor;
use kata_transport::types::DispatchFrame;
use kata_types::agent::AdapterKind;
use kata_types::containment_claim::ClaimedContainment;
use kata_types::deployment_facts::DeploymentFacts;
use kata_types::execution_contract::{Capsule, CapsuleProcess};
use kata_types::identity::{WorkerEffectDomain, WorkerMembraneId};
use kata_types::metering::CredentialMode;
use kata_types::primitives::ContentHash;
use kata_workflow::delivery_service::DeliveryService;
use kata_workflow::dispatcher::Dispatcher;
use kata_workflow::execution_lifecycle::ExecutionLifecycleFace;
use kata_workflow::reactor::ResultReactor;
use smol_str::SmolStr;
use ulid::Ulid;

const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
const DEFAULT_GITHUB_CHECK_NAME: &str = "kata";
const DEFAULT_WEBHOOK_SWEEP_INTERVAL_SECS: u64 = 30;

#[derive(Debug, Parser)]
#[command(
    name = "kata-control",
    version,
    about = "Kata control plane (durable authority + API + confined eval child + protocol seams)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Shared Model Gateway routing and control-plane auth CLI/env flags for
/// `kata-control serve` and `kata-control node revoke`.
#[derive(Debug, Clone, Args)]
#[allow(clippy::struct_field_names)]
struct GatewayRouteArgs {
    /// Default Model Gateway base URL (Linux `kata-gateway` or `cloudflare/gateway/`).
    #[arg(long, env = "KATA_GATEWAY_URL")]
    gateway_url: Option<String>,

    /// Optional Model Gateway URL dedicated to `api_key` slices (overrides `--gateway-url`).
    #[arg(long, env = "KATA_GATEWAY_URL_API_KEY")]
    gateway_url_api_key: Option<String>,

    /// Optional Model Gateway URL shorthand for all OAuth subscription modes
    /// (`claude_oauth`, `chat_gpt_oauth`, `google_oauth`).
    #[arg(long, env = "KATA_GATEWAY_URL_OAUTH")]
    gateway_url_oauth: Option<String>,

    /// Optional Model Gateway URL specifically for `claude_oauth` slices
    /// (overrides `--gateway-url-oauth`).
    #[arg(long, env = "KATA_GATEWAY_URL_CLAUDE_OAUTH")]
    gateway_url_claude_oauth: Option<String>,

    /// Optional Model Gateway URL specifically for `chat_gpt_oauth` slices
    /// (overrides `--gateway-url-oauth`).
    #[arg(long, env = "KATA_GATEWAY_URL_CHATGPT_OAUTH")]
    gateway_url_chatgpt_oauth: Option<String>,

    /// Optional Model Gateway URL specifically for `google_oauth` slices
    /// (overrides `--gateway-url-oauth`).
    #[arg(long, env = "KATA_GATEWAY_URL_GOOGLE_OAUTH")]
    gateway_url_google_oauth: Option<String>,

    /// Control-plane bearer token for `--gateway-url` / `--gateway-url-api-key`
    /// (and fallback for OAuth routes when `--gateway-control-token-oauth*` is unset).
    #[arg(long, env = "KATA_GATEWAY_CONTROL_TOKEN", default_value = "")]
    gateway_control_token: String,

    /// Optional owner-only (`0600`) file holding the control-plane bearer token
    /// for OAuth Model Gateway routes (`--gateway-url-oauth` / `--gateway-url-*-oauth`).
    #[arg(long, env = "KATA_GATEWAY_CONTROL_TOKEN_OAUTH_FILE")]
    gateway_control_token_oauth_file: Option<PathBuf>,

    /// Optional inline control-plane bearer token for OAuth Model Gateway routes
    /// (alternative to `--gateway-control-token-oauth-file`).
    #[arg(long, env = "KATA_GATEWAY_CONTROL_TOKEN_OAUTH")]
    gateway_control_token_oauth: Option<String>,

    /// Optional Cloudflare Access Service Token client ID (`CF-Access-Client-Id`)
    /// when a Model Gateway sits behind Cloudflare Access Service Auth.
    #[arg(long, env = "KATA_GATEWAY_CF_ACCESS_CLIENT_ID")]
    gateway_cf_access_client_id: Option<String>,

    /// Optional owner-only (`0600`) file holding the Cloudflare Access Service Token
    /// client secret (`CF-Access-Client-Secret`).
    #[arg(long, env = "KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE")]
    gateway_cf_access_client_secret_file: Option<PathBuf>,

    /// Optional inline Cloudflare Access Service Token client secret (alternative
    /// to `--gateway-cf-access-client-secret-file` for `kata-control`).
    #[arg(long, env = "KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET")]
    gateway_cf_access_client_secret: Option<String>,

    /// Omit Cloudflare Access headers on OAuth Model Gateway endpoints
    /// (`--gateway-url-oauth`, `--gateway-url-*-oauth`) while still sending them
    /// to the default / `--gateway-url-api-key` endpoint.
    #[arg(
        long,
        env = "KATA_GATEWAY_OAUTH_NO_CF_ACCESS",
        action = clap::ArgAction::SetTrue
    )]
    gateway_oauth_no_cf_access: bool,

    /// Send Cloudflare Access headers ONLY to the default `--gateway-url`
    /// endpoint, omitting them from mode-specific route overrides.
    #[arg(
        long,
        env = "KATA_GATEWAY_CF_ACCESS_ONLY_DEFAULT",
        action = clap::ArgAction::SetTrue
    )]
    gateway_cf_access_only_default: bool,

    /// Worker data-plane `http(s)://...` URL for each tunneled Model Gateway
    /// (`<gateway_id>=<http(s)://...>`, comma-separated or repeated; ADR 0009).
    /// Required whenever any gateway route uses `tunnel://<gateway_id>` so
    /// `GatewaySliceGrant.gateway_url` handed to `kata-worker` is always a valid
    /// HTTP(S) data-plane URL rather than `tunnel://...`.
    #[arg(
        long = "gateway-tunnel-data-url",
        env = "KATA_GATEWAY_TUNNEL_DATA_URLS",
        value_delimiter = ','
    )]
    gateway_tunnel_data_urls: Vec<String>,
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Node/control-plane configuration file (`kata.toml`).
    #[arg(long)]
    config: PathBuf,

    /// Separate owner-only (`0700`) identity directory holding `IDENTITY_FORMAT`,
    /// `control.ed25519.{key,pub}`, and `admission.db` (ADR 0003 §2).
    /// Overrides `[node] identity_dir` in `kata.toml` when set.
    #[arg(long, env = "KATA_CONTROL_IDENTITY_DIR")]
    identity_dir: Option<PathBuf>,

    /// Optional path to the owner-only Ed25519 signing seed file (64 hex chars).
    /// Defaults to `<identity_dir>/control.ed25519.key` (created if absent).
    #[arg(long, env = "KATA_CONTROL_KEY_FILE")]
    control_key_file: Option<PathBuf>,

    /// Optional Unix domain socket of an isolated `kata-effects` worker.
    #[arg(long, env = "KATA_EFFECTS_SOCKET")]
    effects_socket: Option<PathBuf>,

    /// Optional TCP address of an isolated `kata-effects` worker.
    #[arg(long, env = "KATA_EFFECTS_ADDR")]
    effects_addr: Option<SocketAddr>,

    /// Authorized Ed25519 verifying key(s) (64 hex chars, comma-separated or repeated)
    /// of outbound-dialing `kata-effects` peer(s) on `/internal/effects-ws` (ADR 0009;
    /// mutually exclusive with `--effects-socket` and `--effects-addr`).
    #[arg(
        long = "effects-tunnel-public-key",
        env = "KATA_EFFECTS_TUNNEL_PUBLIC_KEYS",
        value_delimiter = ','
    )]
    effects_tunnel_public_keys: Vec<String>,

    /// Per-gateway authorized Ed25519 verifying key bindings
    /// (`<gateway_id>=<64-hex-pubkey>`, comma-separated or repeated) of
    /// outbound-dialing `kata-gateway` peer(s) on `/internal/gateway-ws`
    /// (ADR 0009; required for `tunnel://<gateway_id>` gateway routes).
    #[arg(
        long = "gateway-tunnel-public-key",
        env = "KATA_GATEWAY_TUNNEL_PUBLIC_KEYS",
        value_delimiter = ','
    )]
    gateway_tunnel_public_keys: Vec<String>,

    /// Optional named repository on a multi-repo `kata-effects` daemon.
    #[arg(long, env = "KATA_EFFECTS_REPO_NAME")]
    effects_repo: Option<String>,

    /// Per-RPC socket read/write timeout, in seconds, for `kata-effects`. A
    /// timed-out effect may still complete on `kata-effects`; it is never
    /// retried, only reconciled. Zero is refused.
    #[arg(
        long,
        env = "KATA_EFFECTS_IO_TIMEOUT_SECS",
        default_value_t = kata_effects_rpc::DEFAULT_EFFECTS_IO_TIMEOUT_SECS
    )]
    effects_io_timeout_secs: u64,

    #[command(flatten)]
    gateway: GatewayRouteArgs,

    /// Per-slice token ceiling granted to remote nodes at the Model Gateway.
    #[arg(long, env = "KATA_GATEWAY_SLICE_MAX_TOKENS", default_value_t = 500_000)]
    gateway_slice_max_tokens: u64,

    /// Maximum token chunk escrowed per initial slice grant or automatic `SliceRefill`
    /// on token-bounded scopes (ADR 0003 §5, default 50_000 tokens).
    #[arg(
        long,
        env = "KATA_GATEWAY_SLICE_CHUNK_TOKENS",
        default_value_t = 50_000
    )]
    gateway_slice_chunk_tokens: u64,

    /// Maximum cost chunk (micro-USD) escrowed per initial slice grant or automatic
    /// `SliceRefill` on cost-bounded scopes (ADR 0003 §5, default 250_000 = $0.25).
    #[arg(
        long,
        env = "KATA_GATEWAY_SLICE_CHUNK_COST_MICROS",
        default_value_t = 250_000
    )]
    gateway_slice_chunk_cost_micros: u64,

    /// Grace window `G` (ms) that pre-settlement `SliceRevoke` waits for `SliceClosed`
    /// before marking a slice `unclosed` and freezing enclosing scopes (ADR 0003 §5,
    /// default 60_000 ms).
    #[arg(
        long,
        env = "KATA_GATEWAY_SETTLEMENT_GRACE_MS",
        default_value_t = kata_gateway_contract::DEFAULT_GATEWAY_SETTLEMENT_GRACE_MS
    )]
    gateway_settlement_grace_ms: u64,

    /// Optional listen address (`host:port`) for outbound-dialing `kata-node` WebSocket sessions.
    #[arg(long, env = "KATA_NODE_SESSION_LISTEN")]
    node_session_listen: Option<String>,

    /// Remote execution node lease TTL `L` in milliseconds (ADR 0003 §4, default 20_000 ms).
    #[arg(
        long,
        env = "KATA_NODE_LEASE_TTL_MS",
        default_value_t = kata_node_session::LEASE_TTL_MS
    )]
    node_lease_ttl_ms: u64,

    /// Remote execution node lease renewal cadence `T_renew` in milliseconds (default 5_000 ms).
    #[arg(
        long,
        env = "KATA_NODE_RENEW_INTERVAL_MS",
        default_value_t = kata_node_session::LEASE_RENEW_INTERVAL_MS
    )]
    node_renew_interval_ms: u64,

    /// Measured provider kill bound `K` in milliseconds used in settlement window `W` (default 2_000 ms).
    #[arg(long, env = "KATA_NODE_KILL_BOUND_MS", default_value_t = 2_000)]
    node_kill_bound_ms: u64,

    /// Safety slack in milliseconds added to settlement window `W = L*(1+ρ) + K + slack` (default 3_000 ms).
    #[arg(long, env = "KATA_NODE_SETTLEMENT_SLACK_MS", default_value_t = 3_000)]
    node_settlement_slack_ms: u64,

    /// Optional listen address (`host:port`) for the Topology A local CAS Content Plane HTTP API.
    #[arg(long, env = "KATA_CONTENT_PLANE_LISTEN")]
    content_plane_listen: Option<String>,

    /// Bearer token authenticating requests to `--content-plane-listen`.
    #[arg(long, env = "KATA_CONTENT_PLANE_TOKEN", default_value = "")]
    content_plane_token: String,

    /// Optional Topology B Cloudflare R2 S3 endpoint (e.g. `https://<acct>.r2.cloudflarestorage.com`).
    #[arg(long, env = "KATA_R2_ENDPOINT")]
    r2_endpoint: Option<String>,

    /// Optional Topology B Cloudflare R2 bucket name.
    #[arg(long, env = "KATA_R2_BUCKET")]
    r2_bucket: Option<String>,

    /// Signing region for `--r2-endpoint` (Cloudflare R2 uses `"auto"`).
    #[arg(long, env = "KATA_R2_REGION", default_value = "auto")]
    r2_region: String,

    /// R2 S3 access key ID (held ONLY by `kata-control`, never sent to workers).
    #[arg(long, env = "KATA_R2_ACCESS_KEY_ID", default_value = "")]
    r2_access_key_id: String,

    /// R2 S3 secret access key (held ONLY by `kata-control`, never sent to workers).
    #[arg(long, env = "KATA_R2_SECRET_ACCESS_KEY", default_value = "")]
    r2_secret_access_key: String,

    /// Optional local directory for ADR 0003 §10 continuous periodic snapshots.
    /// Zero off-host R2 backup credentials are held by `kata-control serve`.
    #[arg(long, env = "KATA_BACKUP_SPOOL_DIR")]
    backup_spool_dir: Option<PathBuf>,

    /// Interval in seconds between continuous local spool snapshots (default 300, min 10).
    #[arg(
        long,
        env = "KATA_BACKUP_SPOOL_INTERVAL_SECS",
        default_value_t = kata_core::store::backup::DEFAULT_SPOOL_INTERVAL_SECS
    )]
    backup_spool_interval_secs: u64,

    /// Number of committed local spool snapshots to retain after each commit (default 12, min 1).
    #[arg(
        long,
        env = "KATA_BACKUP_SPOOL_RETAIN",
        default_value_t = kata_core::store::backup::DEFAULT_SPOOL_RETENTION_COUNT
    )]
    backup_spool_retain: usize,

    /// Optional owner-only (`0600`) file holding the GitHub webhook HMAC-SHA256 shared secret.
    /// Enables `POST /api/v1/webhooks/github`, `/api/v1/triggers`, and the periodic sweeper.
    #[arg(long, env = "KATA_WEBHOOK_SECRET_FILE")]
    webhook_secret_file: Option<PathBuf>,

    /// Optional dedicated owner-only (`0700`) state directory holding `webhooks.db`
    /// (defaults to `<data_dir>/webhooks`; must never equal `<data_dir>` root).
    #[arg(long, env = "KATA_WEBHOOK_STATE_DIR")]
    webhook_state_dir: Option<PathBuf>,

    /// Optional owner-only (`0600`) file holding a GitHub token for ADR 0002 marked PR
    /// comment and Check Run reporting (requires `--webhook-secret-file`).
    #[arg(long, env = "KATA_GITHUB_TOKEN_FILE")]
    github_token_file: Option<PathBuf>,

    /// GitHub REST API base URL for PR comment and Check Run reporting
    /// (default `https://api.github.com`; requires `--github-token-file` when overridden).
    #[arg(long, env = "KATA_GITHUB_API_BASE", default_value = DEFAULT_GITHUB_API_BASE)]
    github_api_base: String,

    /// Interval in seconds between cron-trigger and GitHub report reconciliation sweeps
    /// (default 30; zero is refused).
    #[arg(
        long,
        env = "KATA_WEBHOOK_SWEEP_INTERVAL_SECS",
        default_value_t = DEFAULT_WEBHOOK_SWEEP_INTERVAL_SECS
    )]
    webhook_sweep_interval_secs: u64,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Boot and run the control-plane API and durable authority in the foreground.
    Serve(Box<ServeArgs>),
    /// Emit the self-verifying DeploymentFactsDocument JSON derived from a
    /// `kata.toml` configuration without starting a server.
    Facts {
        /// Configuration file (`kata.toml`).
        #[arg(long)]
        config: PathBuf,
        /// Optional output path (writes to stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Generate an owner-only Ed25519 control-plane identity keypair (`control.ed25519.key`
    /// and `control.ed25519.pub`) in `out_dir` and print the lowercase hex verifying key.
    Keygen {
        /// Directory in which to create `control.ed25519.key` (0600) and `control.ed25519.pub`.
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Manage remote execution nodes in `<identity_dir>/admission.db`
    /// and declared node Nix environments.
    Node {
        #[command(subcommand)]
        action: Box<NodeCommand>,
    },
    /// Validate a `kata.toml` control-plane configuration file.
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// Capture an offline database + CAS snapshot of `<node.data_dir>` and
    /// `<identity_dir>/admission.db`, or ship committed local spool snapshots off-host (`ship-r2`).
    Backup {
        /// Optional subcommand (`ship-r2`) for off-host backup spool operations.
        #[command(subcommand)]
        action: Option<Box<BackupCommand>>,
        /// Control-plane configuration file (`kata.toml`) for one-shot local capture.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Output directory for one-shot local capture artifact.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Separate owner-only identity directory override (ADR 0003 §2).
        #[arg(long, env = "KATA_CONTROL_IDENTITY_DIR")]
        identity_dir: Option<PathBuf>,
    },
    /// Restore a verified database + CAS snapshot into an empty offline target
    /// (from a local `--from <dir>` artifact or from off-host R2 with `--from-r2`).
    Restore(Box<RestoreArgs>),
    /// Preview or validate durable store & checked-program compatibility before boot.
    Upgrade {
        /// Control-plane data directory containing `operational.db`.
        #[arg(long, conflicts_with = "config")]
        data_dir: Option<PathBuf>,
        /// Control-plane configuration file (`kata.toml`) naming `node.data_dir`.
        #[arg(long, conflicts_with = "data_dir")]
        config: Option<PathBuf>,
        /// Read-only preview (default).
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        /// Acquire exclusive authority lock and validate current format.
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
    },
    /// Inspect or rebuild drifted operational.db projections from the transition chain.
    RepairNucleus {
        /// Control-plane data directory containing `operational.db`.
        #[arg(long, conflicts_with = "config")]
        data_dir: Option<PathBuf>,
        /// Control-plane configuration file (`kata.toml`) naming `node.data_dir`.
        #[arg(long, conflicts_with = "data_dir")]
        config: Option<PathBuf>,
        /// Apply repairable projection rebuilds under exclusive authority lock.
        #[arg(long)]
        apply: bool,
    },
    /// Self-install kata binaries, hardened systemd units, and owner-only config/identity dirs.
    Install(Box<install::InstallArgs>),
}

#[derive(Debug, Subcommand)]
enum BackupCommand {
    /// Ship unshipped committed snapshots from a local spool directory to Cloudflare R2
    /// idempotently (designed for a separate host-owned shipper unit per ADR 0003 §10).
    ShipR2 {
        /// Local backup spool directory populated by `kata-control serve --backup-spool-dir`.
        #[arg(long, env = "KATA_BACKUP_SPOOL_DIR")]
        spool_dir: PathBuf,
        /// S3-compatible R2 endpoint (`https://<account_id>.r2.cloudflarestorage.com`).
        #[arg(long, env = "R2_ENDPOINT")]
        r2_endpoint: String,
        /// Target R2 bucket name.
        #[arg(long, env = "R2_BUCKET")]
        r2_bucket: String,
        /// Optional R2 key prefix isolating this cluster's backups (default empty).
        #[arg(long, env = "R2_BACKUP_PREFIX", default_value = "")]
        r2_prefix: String,
        /// Signing region (Cloudflare R2 uses `"auto"`).
        #[arg(long, env = "R2_REGION", default_value = "auto")]
        r2_region: String,
        /// R2 S3 access key ID (from `R2_ACCESS_KEY_ID` env; prefer `--r2-access-key-id-file`).
        #[arg(long, env = "R2_ACCESS_KEY_ID", hide_env_values = true)]
        r2_access_key_id: Option<String>,
        /// Owner-only file containing the R2 S3 access key ID.
        #[arg(long)]
        r2_access_key_id_file: Option<PathBuf>,
        /// R2 S3 secret access key (from `R2_SECRET_ACCESS_KEY` env; prefer `--r2-secret-access-key-file`).
        #[arg(long, env = "R2_SECRET_ACCESS_KEY", hide_env_values = true)]
        r2_secret_access_key: Option<String>,
        /// Owner-only file containing the R2 S3 secret access key.
        #[arg(long)]
        r2_secret_access_key_file: Option<PathBuf>,
        /// Optional number of newest committed remote snapshots to retain (prunes older after commit).
        #[arg(long)]
        retain_remote: Option<usize>,
        /// Emit JSON output instead of human text.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct RestoreArgs {
    /// Path to a local backup artifact directory (required unless `--from-r2` is set).
    #[arg(long, conflicts_with = "from_r2")]
    from: Option<PathBuf>,
    /// Download, SHA-256-verify, and restore a committed backup snapshot from Cloudflare R2.
    #[arg(long)]
    from_r2: bool,
    /// Remote snapshot ID to restore when `--from-r2` is set (`<id>` or `"latest"`).
    #[arg(long, default_value = "latest")]
    snapshot_id: String,
    /// S3-compatible R2 endpoint (`https://<account_id>.r2.cloudflarestorage.com`).
    #[arg(long, env = "R2_ENDPOINT")]
    r2_endpoint: Option<String>,
    /// Source R2 bucket name.
    #[arg(long, env = "R2_BUCKET")]
    r2_bucket: Option<String>,
    /// Optional R2 key prefix matching the shipped backups (default empty).
    #[arg(long, env = "R2_BACKUP_PREFIX", default_value = "")]
    r2_prefix: String,
    /// Signing region (Cloudflare R2 uses `"auto"`).
    #[arg(long, env = "R2_REGION", default_value = "auto")]
    r2_region: String,
    /// R2 S3 access key ID (from `R2_ACCESS_KEY_ID` env; prefer `--r2-access-key-id-file`).
    #[arg(long, env = "R2_ACCESS_KEY_ID", hide_env_values = true)]
    r2_access_key_id: Option<String>,
    /// Owner-only file containing the R2 S3 access key ID.
    #[arg(long)]
    r2_access_key_id_file: Option<PathBuf>,
    /// R2 S3 secret access key (from `R2_SECRET_ACCESS_KEY` env; prefer `--r2-secret-access-key-file`).
    #[arg(long, env = "R2_SECRET_ACCESS_KEY", hide_env_values = true)]
    r2_secret_access_key: Option<String>,
    /// Owner-only file containing the R2 S3 secret access key.
    #[arg(long)]
    r2_secret_access_key_file: Option<PathBuf>,
    /// Target offline data directory for `--from-r2` restore (optional when `--config` is passed).
    #[arg(long)]
    target: Option<PathBuf>,
    /// Target control-plane configuration file (`kata.toml`).
    #[arg(long)]
    config: Option<PathBuf>,
    /// Also restore the bundled `kata.toml` file from the artifact.
    #[arg(long)]
    restore_config: bool,
    /// Separate owner-only identity directory override (ADR 0003 §2).
    #[arg(long, env = "KATA_CONTROL_IDENTITY_DIR")]
    identity_dir: Option<PathBuf>,
    /// Explicitly restore without an existing gateway revocation mirror (new host or
    /// lost gateway identity): drops all admitted node keys while preserving revocations
    /// and advancing `admission_seq` (ADR 0003 §2, `Restore.tla`).
    #[arg(long)]
    no_gateway_mirror: bool,
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Parse, validate, and judge every declared `[agents.*]` block in `kata.toml`.
    Check {
        /// Control-plane configuration file (`kata.toml`).
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum NodeEnvironmentCommand {
    /// Release an unbound promoted Nix node environment by 64-hex-digit id.
    Release {
        /// 64-hex-digit Nix environment id.
        environment: String,
        /// Control-plane data directory containing `operational.db`.
        #[arg(long, conflicts_with = "config")]
        data_dir: Option<PathBuf>,
        /// Control-plane configuration file (`kata.toml`) naming `node.data_dir`.
        #[arg(long, conflicts_with = "data_dir")]
        config: Option<PathBuf>,
        /// Emit JSON instead of human text.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct NodeJoinTokenArgs {
    /// Control-plane configuration file (`kata.toml`).
    #[arg(long)]
    config: PathBuf,
    /// Separate owner-only identity directory override (ADR 0003 §2).
    #[arg(long, env = "KATA_CONTROL_IDENTITY_DIR")]
    identity_dir: Option<PathBuf>,
    /// Optional path to the control signing key (defaults to `<identity_dir>/control.ed25519.key`).
    #[arg(long, env = "KATA_CONTROL_KEY_FILE")]
    control_key_file: Option<PathBuf>,
    /// Unique operator-chosen node name.
    #[arg(long)]
    name: String,
    /// Outbound WebSocket URL of `kata-control --node-session-listen` (`ws://...` or `wss://...`).
    #[arg(long, env = "KATA_CONTROL_URL")]
    control_url: String,
    /// Optional operator-assigned node identifier hint.
    #[arg(long)]
    node_id: Option<String>,
    /// Concurrent execution slots granted to this node.
    #[arg(long, default_value_t = 2)]
    slots: u32,
    /// Token lifetime in seconds (0 uses default 900s).
    #[arg(long, default_value_t = 900)]
    ttl_secs: u64,
    /// Optional Content Plane base URL (`http://...` or `https://...`).
    #[arg(long, env = "KATA_CONTENT_PLANE_URL")]
    content_plane_url: Option<String>,
    /// Optional Model Gateway URL embedded in the join token.
    #[arg(long, env = "KATA_GATEWAY_URL")]
    gateway_url: Option<String>,
    /// Optional pinned Ed25519 verifying key of `kata-gateway` (64 hex chars or `.pub` path).
    #[arg(long)]
    gateway_pubkey: Option<String>,
    /// Optional Cloudflare R2 S3 endpoint hint (`https://<account>.r2.cloudflarestorage.com`).
    #[arg(long, env = "R2_ENDPOINT")]
    r2_endpoint: Option<String>,
    /// Optional Cloudflare R2 bucket hint.
    #[arg(long, env = "R2_BUCKET")]
    r2_bucket: Option<String>,
    /// Emit JSON metadata (including `token` and `join_command`) instead of raw token string.
    #[arg(long)]
    json: bool,
    /// Optional path to write the token (`0600`) instead of stdout.
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum NodeCommand {
    /// Mint a signed, single-use copy-pasteable join token (`kata-join-v1.<b64url>`)
    /// for single-command `kata-worker join <token>` onboarding.
    JoinToken(Box<NodeJoinTokenArgs>),
    /// Mint a single-use enrollment token (`JoinToken` JSON on stdout).
    TokenCreate {
        /// Control-plane configuration file (`kata.toml`).
        #[arg(long)]
        config: PathBuf,
        /// Separate owner-only identity directory override (ADR 0003 §2).
        #[arg(long, env = "KATA_CONTROL_IDENTITY_DIR")]
        identity_dir: Option<PathBuf>,
        /// Optional path to the control signing key (defaults to `<identity_dir>/control.ed25519.key`).
        #[arg(long, env = "KATA_CONTROL_KEY_FILE")]
        control_key_file: Option<PathBuf>,
        /// Unique operator-chosen node name.
        #[arg(long)]
        name: String,
        /// Concurrent execution slots granted to this node.
        #[arg(long, default_value_t = 2)]
        slots: u32,
        /// Token lifetime in seconds (0 uses default 900s).
        #[arg(long, default_value_t = 900)]
        ttl_secs: u64,
        /// Optional gateway URL embedded in the join token.
        #[arg(long)]
        gateway_url: Option<String>,
        /// Optional path to write the `JoinToken` JSON (0600) instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Consume a single-use `JoinToken` file and admit a node's Ed25519 public key.
    Admit {
        /// Control-plane configuration file (`kata.toml`).
        #[arg(long)]
        config: PathBuf,
        /// Separate owner-only identity directory override (ADR 0003 §2).
        #[arg(long, env = "KATA_CONTROL_IDENTITY_DIR")]
        identity_dir: Option<PathBuf>,
        /// Path to the `JoinToken` JSON file produced by `node token-create`.
        #[arg(long)]
        token_file: PathBuf,
        /// Node's 64-char hex Ed25519 verifying key (or path to a `.pub` file).
        #[arg(long)]
        pubkey: String,
    },
    /// List all admitted and revoked nodes in `admission.db` as JSON.
    List {
        /// Control-plane configuration file (`kata.toml`).
        #[arg(long)]
        config: PathBuf,
        /// Separate owner-only identity directory override (ADR 0003 §2).
        #[arg(long, env = "KATA_CONTROL_IDENTITY_DIR")]
        identity_dir: Option<PathBuf>,
    },
    /// Update the granted concurrent execution slot ceiling for an admitted node.
    SetSlots {
        /// Control-plane configuration file (`kata.toml`).
        #[arg(long)]
        config: PathBuf,
        /// Separate owner-only identity directory override (ADR 0003 §2).
        #[arg(long, env = "KATA_CONTROL_IDENTITY_DIR")]
        identity_dir: Option<PathBuf>,
        /// Admitted node name (mutually exclusive with `--pubkey`).
        #[arg(long, required_unless_present = "pubkey", conflicts_with = "pubkey")]
        name: Option<String>,
        /// Admitted node's 64-char hex Ed25519 verifying key or path to a `.pub` file.
        #[arg(long, required_unless_present = "name", conflicts_with = "name")]
        pubkey: Option<String>,
        /// New granted concurrent execution slot ceiling (>= 1).
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        slots: u32,
    },
    /// Durably revoke an admitted node by name (`node_revoked` takes effect immediately).
    Revoke(Box<NodeRevokeArgs>),
    /// Manage declared Nix node environments in `<node.data_dir>/operational.db`.
    Environment {
        #[command(subcommand)]
        action: NodeEnvironmentCommand,
    },
}

#[derive(Debug, Args)]
struct NodeRevokeArgs {
    /// Control-plane configuration file (`kata.toml`).
    #[arg(long)]
    config: PathBuf,
    /// Separate owner-only identity directory override (ADR 0003 §2).
    #[arg(long, env = "KATA_CONTROL_IDENTITY_DIR")]
    identity_dir: Option<PathBuf>,
    /// Node name to revoke.
    #[arg(long)]
    name: String,
    #[command(flatten)]
    gateway: GatewayRouteArgs,
}

fn main() -> ExitCode {
    // Dispatch into the confined one-shot evaluation child FIRST, before any
    // CLI parse, config load, or thread spawn. Never returns when re-exec'd
    // with `kata_eval_child::EVAL_CHILD_ARGS`.
    kata_eval_child::run_if_eval_child();

    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("Error: failed to build tokio runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Serve(args) => {
            let ServeArgs {
                config,
                identity_dir,
                control_key_file,
                effects_socket,
                effects_addr,
                effects_tunnel_public_keys,
                gateway_tunnel_public_keys,
                effects_repo,
                effects_io_timeout_secs,
                gateway,
                gateway_slice_max_tokens,
                gateway_slice_chunk_tokens,
                gateway_slice_chunk_cost_micros,
                gateway_settlement_grace_ms,
                node_session_listen,
                node_lease_ttl_ms,
                node_renew_interval_ms,
                node_kill_bound_ms,
                node_settlement_slack_ms,
                content_plane_listen,
                content_plane_token,
                r2_endpoint,
                r2_bucket,
                r2_region,
                r2_access_key_id,
                r2_secret_access_key,
                backup_spool_dir,
                backup_spool_interval_secs,
                backup_spool_retain,
                webhook_secret_file,
                webhook_state_dir,
                github_token_file,
                github_api_base,
                webhook_sweep_interval_secs,
            } = *args;
            serve(ServeOpts {
                config_path: config,
                identity_dir,
                control_key_file,
                effects_socket,
                effects_addr,
                effects_tunnel_public_keys,
                gateway_tunnel_public_keys,
                effects_repo,
                effects_io_timeout_secs,
                gateway_args: gateway,
                gateway_slice_max_tokens,
                gateway_slice_chunk_tokens,
                gateway_slice_chunk_cost_micros,
                gateway_settlement_grace_ms,
                node_session_listen,
                node_lease_ttl_ms,
                node_renew_interval_ms,
                node_kill_bound_ms,
                node_settlement_slack_ms,
                content_plane_listen,
                content_plane_token,
                r2_endpoint,
                r2_bucket,
                r2_region,
                r2_access_key_id,
                r2_secret_access_key,
                backup_spool_dir,
                backup_spool_interval_secs,
                backup_spool_retain,
                webhook_secret_file,
                webhook_state_dir,
                github_token_file,
                github_api_base,
                webhook_sweep_interval_secs,
            })
            .await
        }
        Command::Facts { config, out } => emit_facts(&config, out.as_deref()),
        Command::Keygen { out_dir } => {
            kata_types::identity_dir::ensure_or_verify_identity_dir(&out_dir).with_context(
                || format!("verify control identity directory {}", out_dir.display()),
            )?;
            let key_path = out_dir.join("control.ed25519.key");
            let signing_key = load_or_create_control_key(&key_path)?;
            println!("{}", hex::encode(signing_key.verifying_key().to_bytes()));
            Ok(())
        }
        Command::Node { action } => run_node_command(*action).await,
        Command::Config {
            action: ConfigCommand::Check { config },
        } => kata_control::admin::config_check::config_check(&config),
        Command::Backup {
            action,
            config,
            out,
            identity_dir,
        } => match action.map(|b| *b) {
            Some(BackupCommand::ShipR2 {
                spool_dir,
                r2_endpoint,
                r2_bucket,
                r2_prefix,
                r2_region,
                r2_access_key_id,
                r2_access_key_id_file,
                r2_secret_access_key,
                r2_secret_access_key_file,
                retain_remote,
                json,
            }) => {
                kata_control::backup_spool::run_ship_r2_cmd(
                    kata_control::backup_spool::ShipR2Opts {
                        spool_dir,
                        r2_endpoint,
                        r2_bucket,
                        r2_prefix,
                        r2_region,
                        r2_access_key_id,
                        r2_access_key_id_file,
                        r2_secret_access_key,
                        r2_secret_access_key_file,
                        retain_remote,
                        json,
                    },
                )
                .await
            }
            None => {
                let config = config.ok_or_else(|| {
                    anyhow::anyhow!(
                        "kata-control backup requires --config <path> and --out <dir> (or subcommand `ship-r2`)"
                    )
                })?;
                let out = out.ok_or_else(|| {
                    anyhow::anyhow!(
                        "kata-control backup requires --config <path> and --out <dir> (or subcommand `ship-r2`)"
                    )
                })?;
                kata_control::admin::backup::run_backup_cmd(config, out, identity_dir)
            }
        },
        Command::Restore(args) => {
            let RestoreArgs {
                from,
                from_r2,
                snapshot_id,
                r2_endpoint,
                r2_bucket,
                r2_prefix,
                r2_region,
                r2_access_key_id,
                r2_access_key_id_file,
                r2_secret_access_key,
                r2_secret_access_key_file,
                target,
                config,
                restore_config,
                identity_dir,
                no_gateway_mirror,
            } = *args;
            if from_r2 {
                let r2_endpoint = r2_endpoint.ok_or_else(|| {
                    anyhow::anyhow!("restore --from-r2 requires --r2-endpoint <url>")
                })?;
                let r2_bucket = r2_bucket.ok_or_else(|| {
                    anyhow::anyhow!("restore --from-r2 requires --r2-bucket <bucket>")
                })?;
                kata_control::backup_spool::run_restore_from_r2_cmd(
                    kata_control::backup_spool::RestoreFromR2Opts {
                        snapshot_id,
                        r2_endpoint,
                        r2_bucket,
                        r2_prefix,
                        r2_region,
                        r2_access_key_id,
                        r2_access_key_id_file,
                        r2_secret_access_key,
                        r2_secret_access_key_file,
                        target,
                        config,
                        restore_config,
                        identity_dir,
                        no_gateway_mirror,
                    },
                )
                .await
            } else {
                let from = from
                    .ok_or_else(|| anyhow::anyhow!("restore requires --from <dir> or --from-r2"))?;
                let config = config.ok_or_else(|| {
                    anyhow::anyhow!("local restore --from <dir> requires --config <path>")
                })?;
                kata_control::admin::backup::run_restore_cmd(
                    from,
                    config,
                    restore_config,
                    identity_dir,
                    no_gateway_mirror,
                )
            }
        }
        Command::Upgrade {
            data_dir,
            config,
            dry_run,
            apply,
        } => kata_control::admin::upgrade::run_upgrade_cmd(data_dir, config, dry_run, apply),
        Command::RepairNucleus {
            data_dir,
            config,
            apply,
        } => kata_control::admin::repair_nucleus::run_repair_nucleus_cmd(data_dir, config, apply),
        Command::Install(args) => install::run_install(*args),
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn decode_verifying_key_arg(raw: &str) -> Result<VerifyingKey> {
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

fn resolve_identity_dir_for_config(
    cfg: &kata_types::KataConfig,
    override_dir: Option<&Path>,
) -> PathBuf {
    match override_dir {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => cfg.node.resolved_identity_dir(),
    }
}

/// Write a secret-bearing file atomically with `0600` permissions from
/// creation (sibling temp file created with `create_new` + `mode(0o600)`,
/// `write_all`, `sync_all`, and atomic `rename`), avoiding any window where the
/// secret is readable under the process umask.
fn write_secret_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create parent directory {}", parent.display()))?;
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", ulid::Ulid::new()));

    let write_res: Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .with_context(|| format!("create temp secret file {}", tmp_path.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("commit secret file {}", path.display()));
    }
    Ok(())
}

fn open_node_registry_for_config(
    config_path: &Path,
    identity_dir_override: Option<&Path>,
) -> Result<(PathBuf, NodeRegistry)> {
    let manager = ConfigManager::load(config_path)
        .with_context(|| format!("load config {}", config_path.display()))?;
    let cfg = manager.get();
    let identity_dir = resolve_identity_dir_for_config(&cfg, identity_dir_override);
    kata_types::identity_dir::ensure_or_verify_identity_dir(&identity_dir).with_context(|| {
        format!(
            "verify control identity directory {}",
            identity_dir.display()
        )
    })?;
    let registry = NodeRegistry::open(identity_dir.join("admission.db"))
        .map_err(|err| anyhow::anyhow!("open admission.db: {err}"))?;
    Ok((identity_dir, registry))
}

async fn run_node_command(action: NodeCommand) -> Result<()> {
    match action {
        NodeCommand::JoinToken(args) => {
            let NodeJoinTokenArgs {
                config,
                identity_dir,
                control_key_file,
                name,
                control_url,
                node_id,
                slots,
                ttl_secs,
                content_plane_url,
                gateway_url,
                gateway_pubkey,
                r2_endpoint,
                r2_bucket,
                json,
                out,
            } = *args;
            let (identity_dir, registry) =
                open_node_registry_for_config(&config, identity_dir.as_deref())?;
            let key_path =
                control_key_file.unwrap_or_else(|| identity_dir.join("control.ed25519.key"));
            let control_key = load_or_create_control_key(&key_path)?;
            let gateway_key = gateway_pubkey
                .as_deref()
                .map(decode_verifying_key_arg)
                .transpose()?;
            let signed = SignedJoinToken::mint_and_sign(
                &registry,
                &control_key,
                SignedJoinTokenParams {
                    node_name: name,
                    node_id,
                    slots,
                    control_url,
                    content_plane_url,
                    gateway_url,
                    gateway_key,
                    r2_endpoint,
                    r2_bucket,
                    ttl_secs,
                },
                unix_now_secs(),
            )
            .map_err(|err| anyhow::anyhow!("create signed join token: {err}"))?;
            let encoded = signed
                .encode()
                .map_err(|err| anyhow::anyhow!("encode signed join token: {err}"))?;
            let rendered = if json {
                serde_json::to_string_pretty(&serde_json::json!({
                    "token": encoded,
                    "token_id": signed.payload.token_id,
                    "node_name": signed.payload.node_name,
                    "slots": signed.payload.slots,
                    "control_url": signed.payload.control_url,
                    "control_public_key_hex": signed.payload.control_public_key_hex,
                    "content_plane_url": signed.payload.content_plane_url,
                    "gateway_url": signed.payload.gateway_url,
                    "r2_endpoint": signed.payload.r2_endpoint,
                    "r2_bucket": signed.payload.r2_bucket,
                    "issued_at_unix": signed.payload.issued_at_unix,
                    "expires_at_unix": signed.payload.expires_at_unix,
                    "join_command": format!("kata-worker join '{encoded}'"),
                }))
                .context("serialize join token output")?
            } else {
                encoded
            };
            if let Some(out_path) = out {
                write_secret_file_atomic(&out_path, format!("{rendered}\n").as_bytes())
                    .with_context(|| format!("write join token {}", out_path.display()))?;
            } else {
                println!("{rendered}");
            }
            Ok(())
        }
        NodeCommand::TokenCreate {
            config,
            identity_dir,
            control_key_file,
            name,
            slots,
            ttl_secs,
            gateway_url,
            out,
        } => {
            let (identity_dir, registry) =
                open_node_registry_for_config(&config, identity_dir.as_deref())?;
            let key_path =
                control_key_file.unwrap_or_else(|| identity_dir.join("control.ed25519.key"));
            let control_key = load_or_create_control_key(&key_path)?;
            let token = registry
                .create_join_token(
                    &name,
                    slots,
                    &control_key.verifying_key(),
                    None,
                    gateway_url,
                    unix_now_secs(),
                    ttl_secs,
                )
                .map_err(|err| anyhow::anyhow!("create join token: {err}"))?;
            let json = serde_json::to_string_pretty(&token).context("serialize JoinToken")?;
            if let Some(out_path) = out {
                write_secret_file_atomic(&out_path, format!("{json}\n").as_bytes())
                    .with_context(|| format!("write join token {}", out_path.display()))?;
            } else {
                println!("{json}");
            }
            Ok(())
        }
        NodeCommand::Admit {
            config,
            identity_dir,
            token_file,
            pubkey,
        } => {
            let (_identity_dir, registry) =
                open_node_registry_for_config(&config, identity_dir.as_deref())?;
            let token_raw = std::fs::read_to_string(&token_file)
                .with_context(|| format!("read join token {}", token_file.display()))?;
            let token: JoinToken = serde_json::from_str(&token_raw)
                .with_context(|| format!("parse JoinToken {}", token_file.display()))?;
            let node_key = decode_verifying_key_arg(&pubkey)?;
            let admitted = registry
                .admit_node(
                    &token.token_id,
                    &token.secret_hex,
                    &node_key,
                    unix_now_secs(),
                )
                .map_err(|err| anyhow::anyhow!("admit node: {err}"))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&admitted).context("serialize AdmittedNode")?
            );
            Ok(())
        }
        NodeCommand::List {
            config,
            identity_dir,
        } => {
            let (_identity_dir, registry) =
                open_node_registry_for_config(&config, identity_dir.as_deref())?;
            let nodes = registry
                .list_nodes()
                .map_err(|err| anyhow::anyhow!("list nodes: {err}"))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&nodes).context("serialize node list")?
            );
            Ok(())
        }
        NodeCommand::SetSlots {
            config,
            identity_dir,
            name,
            pubkey,
            slots,
        } => {
            let (_identity_dir, registry) =
                open_node_registry_for_config(&config, identity_dir.as_deref())?;
            let updated = if let Some(node_name) = name {
                registry
                    .set_node_slots(&node_name, slots)
                    .map_err(|err| anyhow::anyhow!("set slots for node {node_name:?}: {err}"))?
            } else if let Some(raw_pubkey) = pubkey {
                let node_key = decode_verifying_key_arg(&raw_pubkey)?;
                registry
                    .set_node_slots_by_key(&node_key, slots)
                    .map_err(|err| anyhow::anyhow!("set slots for node key: {err}"))?
            } else {
                anyhow::bail!("node set-slots requires --name or --pubkey");
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&updated).context("serialize AdmittedNode")?
            );
            Ok(())
        }
        NodeCommand::Revoke(args) => {
            let NodeRevokeArgs {
                config,
                identity_dir,
                name,
                gateway,
            } = *args;
            let routes = GatewayRouteTable::from_args(&gateway)?;
            let (_identity_dir, registry) =
                open_node_registry_for_config(&config, identity_dir.as_deref())?;
            let mut record = registry
                .revoke_node(&name, unix_now_secs())
                .map_err(|err| anyhow::anyhow!("revoke node {name:?}: {err}"))?;
            let admission_seq = registry
                .admission_seq()
                .map_err(|err| anyhow::anyhow!("read admission_seq: {err}"))?;
            let endpoints = routes.unique_endpoints();
            if !endpoints.is_empty() {
                for ep in endpoints {
                    ep.client
                        .sync_node_revocation(&NodeRevocationSyncRequest {
                            node_id: record.node_id.clone(),
                            node_public_key_hex: record.public_key_hex.clone(),
                            revoked_at_unix_ms: record.revoked_at_unix.saturating_mul(1000),
                            admission_seq,
                        })
                        .await
                        .map_err(|err| {
                            anyhow::anyhow!(
                                "mirror revocation to gateway {} ({}) for {name:?}: {err}",
                                ep.gateway_id,
                                ep.url
                            )
                        })?;
                }
                record = registry
                    .mark_revocation_mirrored(&record.node_id, unix_now_secs())
                    .map_err(|err| {
                        anyhow::anyhow!("mark revocation mirrored for {name:?}: {err}")
                    })?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&record).context("serialize RevocationRecord")?
            );
            Ok(())
        }
        NodeCommand::Environment {
            action:
                NodeEnvironmentCommand::Release {
                    environment,
                    data_dir,
                    config,
                    json,
                },
        } => kata_control::admin::node_environment::run_release_cmd(
            &environment,
            data_dir,
            config,
            json,
        ),
    }
}

fn parse_or_hash_executor_term(term_hex: &str) -> ContentHash {
    if let Ok(bytes) = hex::decode(term_hex.trim())
        && let Ok(arr) = <[u8; 32]>::try_from(bytes)
    {
        return ContentHash::new(arr);
    }
    let digest = blake3::hash(term_hex.as_bytes());
    ContentHash::new(*digest.as_bytes())
}

/// Derive all enclosing bounded gateway scopes (`exec:<id>`, `stage:<id>:<base>`,
/// `loop:<id>:<worker>`) for an attempt from the execution's durable checked
/// [`kata_program::execution_program::ExecutionProgram`] (ADR 0003 §5).
fn derive_gateway_budget_scopes(
    operational: &Arc<OperationalDb>,
    execution_id: Ulid,
    attempt_id: Ulid,
) -> std::result::Result<Vec<kata_core::operational::GatewayScopeSpec>, String> {
    let Some(program_bytes) =
        kata_core::operational::ExecutionLifecycleView::new(Arc::clone(operational))
            .program_json(execution_id)
            .map_err(|err| format!("read program_json for execution {execution_id}: {err}"))?
    else {
        return Ok(Vec::new());
    };
    let program =
        serde_json::from_slice::<kata_program::execution_program::ExecutionProgram>(&program_bytes)
            .map_err(|err| format!("decode program_json for execution {execution_id}: {err}"))?;
    let attempt_stage_id = operational
        .attempt(attempt_id)
        .map_err(|err| format!("read attempt {attempt_id}: {err}"))?
        .map(|a| a.stage_id);
    let base_stage_id = attempt_stage_id.as_deref().map(|raw| {
        let stripped = kata_program::loops::base_stage_name(&SmolStr::new(raw));
        kata_types::execution_contract::parse_child_invocation_stage_name(stripped.as_str())
            .map_or(stripped, |(base, _)| base)
    });

    let mut scopes = Vec::new();

    // 1. Execution scope: `workflow(bounds=[..])` + `workflow_budget` (halt).
    let mut exec_token_limit: Option<u64> = None;
    let mut exec_cost_limit: Option<u64> = None;
    for b in &program.bounds {
        match b {
            kata_types::bound::Bound::Tokens { tokens } => {
                exec_token_limit = Some(exec_token_limit.map_or(*tokens, |cur| cur.min(*tokens)));
            }
            kata_types::bound::Bound::Cost { micro_usd } => {
                exec_cost_limit =
                    Some(exec_cost_limit.map_or(*micro_usd, |cur| cur.min(*micro_usd)));
            }
            kata_types::bound::Bound::Time { .. } => {}
        }
    }
    if let kata_types::budget::BudgetPolicy::Halt { limit_micro_usd } = program.workflow_budget {
        exec_cost_limit =
            Some(exec_cost_limit.map_or(limit_micro_usd, |cur| cur.min(limit_micro_usd)));
    }
    if exec_token_limit.is_some() || exec_cost_limit.is_some() {
        scopes.push(kata_core::operational::GatewayScopeSpec {
            scope_id: format!("exec:{execution_id}"),
            token_limit: exec_token_limit,
            cost_limit_micros: exec_cost_limit,
        });
    }

    if let Some(ref base) = base_stage_id {
        let stage_key = kata_types::workflow::StageId(base.clone());

        // 2. Stage scope: per-stage `cost_budget("halt", ...)`.
        if let Some(stage) = program.stages.get(&stage_key)
            && let kata_types::budget::BudgetPolicy::Halt { limit_micro_usd } =
                stage.policies.cost_budget
        {
            scopes.push(kata_core::operational::GatewayScopeSpec {
                scope_id: format!("stage:{execution_id}:{base}"),
                token_limit: None,
                cost_limit_micros: Some(limit_micro_usd),
            });
        }

        // 3. Loop scope(s): any `review_loop` covering `base` with token or cost bounds.
        for review_loop in &program.review_loops {
            let covers_stage = review_loop.reviewer_stage == *base
                || review_loop
                    .effective_body_stages()
                    .iter()
                    .any(|s| s == &stage_key);
            if !covers_stage {
                continue;
            }
            let mut loop_token_limit: Option<u64> = None;
            let mut loop_cost_limit: Option<u64> = None;
            for b in &review_loop.bounds {
                match b {
                    kata_types::bound::Bound::Tokens { tokens } => {
                        loop_token_limit =
                            Some(loop_token_limit.map_or(*tokens, |cur| cur.min(*tokens)));
                    }
                    kata_types::bound::Bound::Cost { micro_usd } => {
                        loop_cost_limit =
                            Some(loop_cost_limit.map_or(*micro_usd, |cur| cur.min(*micro_usd)));
                    }
                    kata_types::bound::Bound::Time { .. } => {}
                }
            }
            if loop_token_limit.is_some() || loop_cost_limit.is_some() {
                scopes.push(kata_core::operational::GatewayScopeSpec {
                    scope_id: format!("loop:{execution_id}:{}", review_loop.worker_stage),
                    token_limit: loop_token_limit,
                    cost_limit_micros: loop_cost_limit,
                });
            }
        }
    }

    // 4. Cross-execution per-principal spend cap from signed v2 API token.
    if let Some((submitted_by, Some(cap_micros))) = operational
        .execution_submission_principal(execution_id)
        .map_err(|err| format!("read submission principal for execution {execution_id}: {err}"))?
    {
        scopes.push(kata_core::operational::GatewayScopeSpec {
            scope_id: format!("principal:{submitted_by}"),
            token_limit: None,
            cost_limit_micros: Some(cap_micros),
        });
    }

    Ok(scopes)
}

/// Build per-model integer micro-USD/MTok pricing rates shipped on
/// `SliceGrantRequest` and enforce fail-closed `metering_unavailable` when an
/// enclosing scope is cost-bounded on an unpriceable protocol/model/login mode
/// (ADR 0003 §5).
fn build_gateway_model_rates(
    protocol: ModelProtocol,
    login_mode: LoginMode,
    allowed_models: &[String],
    any_cost_bound: bool,
) -> std::result::Result<
    std::collections::BTreeMap<String, kata_gateway_contract::ModelPricingRate>,
    String,
> {
    let mut rates = std::collections::BTreeMap::new();
    if protocol == ModelProtocol::AnthropicMessages {
        for (model, r) in kata_types::pricing::effective_micro_usd_rates_for_backend(
            kata_types::agent::BillingBackend::Anthropic,
        ) {
            rates.insert(
                model,
                kata_gateway_contract::ModelPricingRate {
                    input_micro_usd_per_mtok: r.input_micro_usd_per_mtok,
                    output_micro_usd_per_mtok: r.output_micro_usd_per_mtok,
                    cache_read_micro_usd_per_mtok: r.cache_read_micro_usd_per_mtok,
                    cache_write_micro_usd_per_mtok: r.cache_write_micro_usd_per_mtok,
                },
            );
        }
    }

    if any_cost_bound {
        if login_mode.is_oauth() {
            return Err(format!(
                "metering_unavailable: cost_bound / cost_budget(\"halt\") is refused on \
                 subscription login (`{}`) because flat-rate plans have no per-token price",
                login_mode.as_str()
            ));
        }
        match protocol {
            ModelProtocol::AnthropicMessages => {
                for model in allowed_models {
                    if !rates.contains_key(model) {
                        return Err(format!(
                            "metering_unavailable: cost-bounded Anthropic model `{model}` has no \
                             list price in kata's price table or `[[pricing.models]]` overrides"
                        ));
                    }
                }
            }
            ModelProtocol::OpenAiResponses => {
                return Err(
                    "metering_unavailable: cost-bounded `open_ai_responses` has no built-in \
                     billing backend price table; use `token_bound` or an OpenRouter \
                     chat-completions provider that reports wire cost"
                        .to_owned(),
                );
            }
            ModelProtocol::GoogleAntigravity => {
                return Err(
                    "metering_unavailable: cost-bounded `google_antigravity` has no built-in \
                     billing backend price table; use `token_bound` or an OpenRouter \
                     chat-completions provider that reports wire cost"
                        .to_owned(),
                );
            }
            ModelProtocol::OpenAiChatCompletions => {
                // OpenRouter / OpenAI-compatible chat completions report wire `usage.cost`.
            }
        }
    }
    Ok(rates)
}

/// Choose an initial or refill escrow chunk size (`min(min_limit / 4, max_chunk).max(1)`),
/// keeping chunks small enough for concurrent sibling sharing while avoiding excessive
/// refill round-trips.
fn compute_escrow_chunk(min_scope_limit: Option<u64>, configured_chunk: u64) -> u64 {
    let Some(limit) = min_scope_limit else {
        return 0;
    };
    let quarter = (limit / 4).max(1);
    quarter.min(configured_chunk.max(1)).min(limit.max(1))
}

/// One configured Model Gateway control endpoint with a stable `gateway_id`
/// scoping its generation counter and adopted marks in `operational.db`.
#[derive(Clone)]
struct GatewayEndpoint {
    /// Control-plane identity (`https://...` or `tunnel://<gateway_id>`) scoping
    /// `operational.db` `gateway_slices`, `adopted_gateway_marks`, and generations.
    gateway_id: String,
    /// Canonical control endpoint URL (`http(s)://...` or `tunnel://<gateway_id>`).
    url: String,
    /// Canonical worker-facing HTTP(S) data-plane URL emitted on `GatewaySliceGrant.gateway_url`.
    /// For direct gateways this equals `url`; for `tunnel://<gateway_id>` routes this
    /// comes strictly from `--gateway-tunnel-data-url <gateway_id>=<http(s)://...>`.
    data_plane_url: String,
    client: Arc<GatewayControlClient>,
    is_tunnel: bool,
    tunnel_gateway_id: Option<String>,
}

impl GatewayRouteArgs {
    fn has_any_route(&self) -> bool {
        [
            self.gateway_url.as_deref(),
            self.gateway_url_api_key.as_deref(),
            self.gateway_url_oauth.as_deref(),
            self.gateway_url_claude_oauth.as_deref(),
            self.gateway_url_chatgpt_oauth.as_deref(),
            self.gateway_url_google_oauth.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|u| !u.trim().is_empty())
    }
}

/// Per-`LoginMode` Model Gateway routing table supporting hybrid deployments
/// (e.g. Cloudflare `GatewayDO` for `api_key` alongside a residential Linux
/// `kata-gateway` for `claude_oauth`/`chat_gpt_oauth`/`google_oauth` over
/// direct HTTP or an outbound WSS `tunnel://<gateway_id>`).
#[derive(Clone, Default)]
struct GatewayRouteTable {
    default: Option<GatewayEndpoint>,
    by_mode: std::collections::BTreeMap<&'static str, GatewayEndpoint>,
}

/// Parse and canonicalize a Model Gateway base URL so `gateway_id` and
/// endpoint deduplication are invariant under case, trailing slashes, and
/// default ports (`:80` for `http`, `:443` for `https`).
///
/// Accepts `http://`, `https://`, and `tunnel://<gateway_id>` (ADR 0009).
///
/// Refused set (fail-closed):
/// * Any scheme other than `http`, `https`, or `tunnel` (`ws://`, `ftp://`, `file://`, missing scheme).
/// * Embedded userinfo (`https://user:pass@host`), query strings (`?k=v`), or
///   fragments (`#frag`) — never persisted into `gateway_id` or forwarded.
/// * Missing host, internal whitespace, trailing empty port (`https://host:`),
///   or `tunnel://` URLs with a port, non-empty path, or non-canonical gateway ID.
fn canonicalize_gateway_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("gateway URL must not be empty");
    }
    if trimmed.chars().any(char::is_whitespace) {
        bail!("gateway URL {trimmed:?} must not contain whitespace");
    }
    if trimmed.contains('#') {
        bail!("gateway URL {trimmed:?} must not contain a fragment");
    }
    if trimmed.contains('?') {
        bail!("gateway URL {trimmed:?} must not contain a query string");
    }
    let uri: axum::http::Uri = trimmed
        .parse()
        .with_context(|| format!("invalid gateway URL {trimmed:?}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| {
            anyhow::anyhow!("gateway URL {trimmed:?} must use http://, https://, or tunnel://")
        })?
        .to_ascii_lowercase();
    if uri.query().is_some() {
        bail!("gateway URL {trimmed:?} must not contain a query string");
    }
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow::anyhow!("gateway URL {trimmed:?} must include a host"))?;
    if authority.as_str().contains('@') {
        bail!("gateway URL {trimmed:?} must not contain userinfo");
    }
    if authority.as_str().ends_with(':') {
        bail!("gateway URL {trimmed:?} has an empty port");
    }
    if scheme == "tunnel" {
        if authority.port_u16().is_some() {
            bail!("tunnel gateway URL {trimmed:?} must not specify a port");
        }
        let path = uri.path();
        if !path.is_empty() && path != "/" {
            bail!("tunnel gateway URL {trimmed:?} must not include a path");
        }
        let canonical_id = kata_gateway::validate_canonical_gateway_id(authority.host())
            .map_err(|msg| anyhow::anyhow!("invalid tunnel gateway URL {trimmed:?}: {msg}"))?;
        return Ok(format!("tunnel://{canonical_id}"));
    }
    if scheme != "http" && scheme != "https" {
        bail!(
            "gateway URL {trimmed:?} must use http://, https://, or tunnel:// scheme, got {scheme:?}"
        );
    }
    let host = authority.host().to_ascii_lowercase();
    if host.is_empty() {
        bail!("gateway URL {trimmed:?} must include a non-empty host");
    }
    let port = match (scheme.as_str(), authority.port_u16()) {
        ("http", Some(80)) | ("https", Some(443)) => None,
        (_, port) => port,
    };
    let path = uri.path().trim_end_matches('/');
    let mut canonical = format!("{scheme}://{host}");
    if let Some(p) = port {
        use std::fmt::Write as _;
        let _ = write!(canonical, ":{p}");
    }
    if !path.is_empty() {
        canonical.push_str(path);
    }
    Ok(canonical)
}

struct RegisteredGatewayEndpoint {
    endpoint: GatewayEndpoint,
    control_token: String,
    cf_access: Option<kata_gateway::CfAccessAuth>,
    first_route: &'static str,
}

impl GatewayRouteTable {
    fn from_args(args: &GatewayRouteArgs) -> Result<Self> {
        Self::from_args_with_tunnels(args, None)
    }

    fn from_args_with_tunnels(
        args: &GatewayRouteArgs,
        tunnel_registry: Option<&Arc<GatewayControlTunnelRegistry>>,
    ) -> Result<Self> {
        let gateway_cf_access = kata_gateway::CfAccessAuth::resolve_optional(
            args.gateway_cf_access_client_id.as_deref(),
            args.gateway_cf_access_client_secret_file.as_deref(),
            args.gateway_cf_access_client_secret.as_deref(),
        )
        .context("resolve Cloudflare Access credentials for Model Gateway")?;

        let oauth_control_token = match (
            args.gateway_control_token_oauth_file.as_deref(),
            args.gateway_control_token_oauth
                .as_deref()
                .filter(|s| !s.trim().is_empty()),
        ) {
            (Some(_), Some(_)) => {
                bail!(
                    "--gateway-control-token-oauth-file and --gateway-control-token-oauth are \
                     mutually exclusive"
                );
            }
            (Some(path), None) => {
                read_owner_only_secret_file(path, "--gateway-control-token-oauth-file")?
            }
            (None, Some(inline)) => inline.trim().to_owned(),
            (None, None) => args.gateway_control_token.clone(),
        };

        let tunnel_data_urls = parse_gateway_tunnel_data_urls(&args.gateway_tunnel_data_urls)?;

        let mut endpoints_by_key: std::collections::BTreeMap<String, RegisteredGatewayEndpoint> =
            std::collections::BTreeMap::new();

        let mut make_endpoint = |route_label: &'static str,
                                 raw_url: &str,
                                 token: &str,
                                 cf_access: Option<kata_gateway::CfAccessAuth>|
         -> Result<GatewayEndpoint> {
            let canonical = canonicalize_gateway_url(raw_url)
                .with_context(|| format!("invalid URL for gateway route {route_label}"))?;
            if let Some(existing) = endpoints_by_key.get(&canonical) {
                if existing.control_token != token || existing.cf_access != cf_access {
                    bail!(
                        "conflicting gateway credentials for canonical URL {canonical}: \
                         route {route_label} specifies a different control token or Cloudflare \
                         Access configuration than route {}",
                        existing.first_route
                    );
                }
                return Ok(existing.endpoint.clone());
            }
            let (client, is_tunnel, tunnel_gateway_id, data_plane_url) = if let Some(gw_id) =
                canonical.strip_prefix("tunnel://")
            {
                let registry = tunnel_registry.ok_or_else(|| {
                    anyhow::anyhow!(
                        "gateway route {route_label} uses {canonical}, which requires \
                         --gateway-tunnel-public-key and --node-session-listen"
                    )
                })?;
                let data_url = tunnel_data_urls.get(gw_id).cloned().ok_or_else(|| {
                    anyhow::anyhow!(
                        "gateway route {route_label} uses {canonical}, which requires a \
                         worker data-plane HTTP(S) URL via \
                         --gateway-tunnel-data-url {gw_id}=<http(s)://...>"
                    )
                })?;
                let client = Arc::new(
                    GatewayControlClient::via_tunnel(gw_id, token.to_owned(), Arc::clone(registry))
                        .map_err(|err| {
                            anyhow::anyhow!("init tunneled gateway client for {canonical}: {err}")
                        })?,
                );
                (client, true, Some(gw_id.to_owned()), data_url)
            } else {
                let client = Arc::new(
                    GatewayControlClient::new(&canonical, token.to_owned())
                        .map_err(|err| {
                            anyhow::anyhow!("init gateway client for {canonical}: {err}")
                        })?
                        .with_optional_cf_access(cf_access.clone()),
                );
                (client, false, None, canonical.clone())
            };
            let ep = GatewayEndpoint {
                gateway_id: canonical.clone(),
                url: canonical.clone(),
                data_plane_url,
                client,
                is_tunnel,
                tunnel_gateway_id,
            };
            endpoints_by_key.insert(
                canonical,
                RegisteredGatewayEndpoint {
                    endpoint: ep.clone(),
                    control_token: token.to_owned(),
                    cf_access,
                    first_route: route_label,
                },
            );
            Ok(ep)
        };

        let default = match args.gateway_url.as_deref().filter(|u| !u.trim().is_empty()) {
            Some(url) => Some(make_endpoint(
                "default (--gateway-url)",
                url,
                &args.gateway_control_token,
                gateway_cf_access.clone(),
            )?),
            None => None,
        };

        let mut by_mode = std::collections::BTreeMap::new();
        let api_key_cf = if args.gateway_cf_access_only_default {
            None
        } else {
            gateway_cf_access.clone()
        };
        if let Some(url) = args
            .gateway_url_api_key
            .as_deref()
            .filter(|u| !u.trim().is_empty())
        {
            let ep = make_endpoint(
                "api_key (--gateway-url-api-key)",
                url,
                &args.gateway_control_token,
                api_key_cf,
            )?;
            by_mode.insert(LoginMode::ApiKey.as_str(), ep);
        }

        let oauth_cf = if args.gateway_oauth_no_cf_access || args.gateway_cf_access_only_default {
            None
        } else {
            gateway_cf_access
        };
        let oauth_default_url = args
            .gateway_url_oauth
            .as_deref()
            .filter(|u| !u.trim().is_empty());
        for (mode, route_label, specific) in [
            (
                LoginMode::ClaudeOAuth,
                "claude_oauth",
                args.gateway_url_claude_oauth.as_deref(),
            ),
            (
                LoginMode::ChatGptOAuth,
                "chat_gpt_oauth",
                args.gateway_url_chatgpt_oauth.as_deref(),
            ),
            (
                LoginMode::GoogleOAuth,
                "google_oauth",
                args.gateway_url_google_oauth.as_deref(),
            ),
        ] {
            let chosen = specific
                .filter(|u| !u.trim().is_empty())
                .or(oauth_default_url);
            if let Some(url) = chosen {
                let ep = make_endpoint(route_label, url, &oauth_control_token, oauth_cf.clone())?;
                by_mode.insert(mode.as_str(), ep);
            }
        }

        Ok(Self { default, by_mode })
    }

    fn is_empty(&self) -> bool {
        self.default.is_none() && self.by_mode.is_empty()
    }

    fn resolve(&self, mode: LoginMode) -> Option<&GatewayEndpoint> {
        self.by_mode.get(mode.as_str()).or(self.default.as_ref())
    }

    fn by_gateway_id(&self, gateway_id: &str) -> Option<&GatewayEndpoint> {
        if gateway_id.is_empty() {
            return self.default.as_ref();
        }
        if let Some(ep) = self.default.as_ref()
            && ep.gateway_id == gateway_id
        {
            return Some(ep);
        }
        self.by_mode.values().find(|ep| ep.gateway_id == gateway_id)
    }

    fn unique_endpoints(&self) -> Vec<&GatewayEndpoint> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for ep in self.default.iter().chain(self.by_mode.values()) {
            if seen.insert(ep.gateway_id.as_str()) {
                out.push(ep);
            }
        }
        out
    }

    fn direct_unique_endpoints(&self) -> Vec<&GatewayEndpoint> {
        self.unique_endpoints()
            .into_iter()
            .filter(|ep| !ep.is_tunnel)
            .collect()
    }

    fn by_tunnel_gateway_id(&self, gateway_id: &str) -> Option<&GatewayEndpoint> {
        let target = gateway_id.trim().to_ascii_lowercase();
        self.unique_endpoints().into_iter().find(|ep| {
            ep.is_tunnel
                && ep
                    .tunnel_gateway_id
                    .as_deref()
                    .is_some_and(|id| id == target)
        })
    }
}

/// Control-plane Model Gateway slice minter invoked right before an `Agent`
/// capsule dispatch is transmitted to a remote `kata-node` over WebSocket.
struct ControlGatewaySliceMinter {
    routes: Arc<GatewayRouteTable>,
    operational: Arc<OperationalDb>,
    cas: Arc<kata_core::store::CasStore>,
    settler: Arc<ControlGatewaySliceSettler>,
    chunk_tokens: u64,
    chunk_cost_micros: u64,
}

#[async_trait::async_trait]
impl GatewaySliceMinter for ControlGatewaySliceMinter {
    async fn mint_for_dispatch(
        &self,
        node: &AdmittedNode,
        frame: &DispatchFrame,
    ) -> Result<Option<GatewaySliceGrant>, String> {
        let DispatchFrame::Capsule(assignment) = frame;
        let capsule_bytes = self
            .cas
            .get_verified_bounded(&assignment.capsule.object, assignment.capsule.size_bytes)
            .map_err(|err| format!("read capsule {} from CAS: {err}", assignment.capsule.id.0))?;
        let capsule: Capsule = serde_json::from_slice(&capsule_bytes)
            .map_err(|err| format!("decode capsule {}: {err}", assignment.capsule.id.0))?;
        let CapsuleProcess::Agent(turn) = capsule.process() else {
            return Ok(None);
        };
        let protocol = match turn.adapter {
            AdapterKind::NanocodeAnthropic => ModelProtocol::AnthropicMessages,
            AdapterKind::NanocodeOpenai => {
                if turn
                    .provider
                    .as_deref()
                    .is_some_and(kata_types::agent::AgentProviderConfig::uses_chat_completions)
                {
                    ModelProtocol::OpenAiChatCompletions
                } else {
                    ModelProtocol::OpenAiResponses
                }
            }
            AdapterKind::NanocodeAntigravity => ModelProtocol::GoogleAntigravity,
        };
        let login_mode = match (turn.adapter, turn.credential.as_ref().map(|c| c.mode)) {
            (AdapterKind::NanocodeAnthropic, Some(CredentialMode::Subscription)) => {
                LoginMode::ClaudeOAuth
            }
            (AdapterKind::NanocodeOpenai, Some(CredentialMode::Subscription)) => {
                LoginMode::ChatGptOAuth
            }
            (AdapterKind::NanocodeAntigravity, Some(CredentialMode::Subscription)) => {
                LoginMode::GoogleOAuth
            }
            _ => LoginMode::ApiKey,
        };
        let endpoint = self.routes.resolve(login_mode).ok_or_else(|| {
            format!(
                "no Model Gateway endpoint configured for login_mode `{}`",
                login_mode.as_str()
            )
        })?;
        let allowed_models = turn
            .model
            .as_ref()
            .map(|m| vec![m.to_string()])
            .unwrap_or_default();

        // Derive enclosing bounded scopes (execution, stage, loop) from the
        // durable checked ExecutionProgram and build per-model pricing rates.
        let scope_specs = derive_gateway_budget_scopes(
            &self.operational,
            assignment.execution_id,
            assignment.attempt_id,
        )?;
        let min_token_limit = scope_specs.iter().filter_map(|s| s.token_limit).min();
        let min_cost_limit = scope_specs.iter().filter_map(|s| s.cost_limit_micros).min();
        let model_rates = build_gateway_model_rates(
            protocol,
            login_mode,
            &allowed_models,
            min_cost_limit.is_some(),
        )?;

        // ADR 0003 §5 (`SliceBudget.tla::NewSliceAfterOwedRevokes`): flush owed
        // revokes and reconcile any gateway generation jump BEFORE debiting
        // escrow for a new slice.
        self.settler.flush_owed_revokes_inner().await?;

        let attempt_id = assignment.attempt_id.to_string();
        let slice_id = format!("slice-{attempt_id}");
        let now_ms = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis()),
        )
        .unwrap_or(0);
        let wall_ms = capsule.budgets().wall_time_ms.max(60_000);
        let deadline_unix_ms = now_ms.saturating_add(wall_ms);

        let desired_chunk_tokens = compute_escrow_chunk(min_token_limit, self.chunk_tokens);
        let desired_chunk_cost_micros =
            compute_escrow_chunk(min_cost_limit, self.chunk_cost_micros);

        let escrow_req = kata_core::operational::EscrowSliceRequest {
            slice_id: slice_id.clone(),
            execution_id: assignment.execution_id,
            attempt_id: assignment.attempt_id,
            node_id: node.node_id.clone(),
            node_public_key_hex: node.public_key_hex.clone(),
            node_incarnation: node.current_incarnation,
            gateway_id: endpoint.gateway_id.clone(),
            protocol: protocol.as_str().to_owned(),
            login_mode: login_mode.as_str().to_owned(),
            scopes: scope_specs.clone(),
            desired_chunk_tokens,
            desired_chunk_cost_micros,
            deadline_unix_ms: i64::try_from(deadline_unix_ms).unwrap_or(i64::MAX),
        };

        // Wait briefly for sibling slices holding escrowed budget to close and
        // return unspent headroom before declaring a bounded scope exhausted.
        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let escrowed_row = loop {
            match self
                .operational
                .escrow_gateway_slice(&escrow_req)
                .map_err(|err| format!("escrow_gateway_slice({slice_id}): {err}"))?
            {
                kata_core::operational::EscrowSliceOutcome::Escrowed(row) => break row,
                kata_core::operational::EscrowSliceOutcome::ScopeFrozen { scope_id, reason } => {
                    return Err(format!(
                        "gateway scope {scope_id} is frozen ({reason}); refusing new slice {slice_id}"
                    ));
                }
                kata_core::operational::EscrowSliceOutcome::BoundExhausted {
                    scope_id: _,
                    siblings_hold_escrow: true,
                } if tokio::time::Instant::now() < wait_deadline => {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(250),
                        self.settler.escrow_returned_notify.notified(),
                    )
                    .await;
                }
                kata_core::operational::EscrowSliceOutcome::BoundExhausted { scope_id, .. } => {
                    return Err(format!(
                        "gateway scope {scope_id} budget exhausted; refusing new slice {slice_id}"
                    ));
                }
            }
        };

        // Re-flush owed revokes immediately before `grant_slice` in case a
        // sibling entered `revoking`/`unclosed` while we waited for escrow, and
        // refuse to grant if this attempt already settled terminal.
        if let Err(err) = self.settler.flush_owed_revokes_inner().await {
            if self
                .operational
                .abort_pending_gateway_slice(&slice_id)
                .unwrap_or(false)
            {
                self.settler.escrow_returned_notify.notify_waiters();
            }
            return Err(err);
        }
        if self
            .operational
            .recovered_attempt(assignment.attempt_id)
            .map_err(|err| {
                format!(
                    "check attempt {} liveness before grant: {err}",
                    assignment.attempt_id
                )
            })?
            .is_some_and(|r| r.is_terminal())
        {
            if self
                .operational
                .abort_pending_gateway_slice(&slice_id)
                .unwrap_or(false)
            {
                self.settler.escrow_returned_notify.notify_waiters();
            }
            return Err(format!(
                "attempt {} settled terminal before grant_slice({slice_id})",
                assignment.attempt_id
            ));
        }

        let wire_scopes: Vec<kata_gateway_contract::ScopeBound> = scope_specs
            .iter()
            .map(|s| kata_gateway_contract::ScopeBound {
                scope_id: s.scope_id.clone(),
                max_tokens: s.token_limit,
                max_cost_micros: s.cost_limit_micros,
            })
            .collect();
        let req = SliceGrantRequest {
            slice_id: slice_id.clone(),
            attempt_id: attempt_id.clone(),
            lease_epoch: u64::try_from(assignment.lease_epoch.max(0)).unwrap_or(0),
            node_id: node.node_id.clone(),
            node_public_key_hex: node.public_key_hex.clone(),
            node_incarnation: node.current_incarnation,
            node_generation: node.generation,
            protocol,
            login_mode,
            allowed_models,
            deadline_unix_ms,
            scopes: wire_scopes,
            grant_tokens: escrowed_row.grant_tokens,
            grant_cost_micros: escrowed_row.grant_cost_micros,
            model_rates,
        };
        match endpoint.client.grant_slice(&req).await {
            Ok(resp) => match self
                .operational
                .confirm_gateway_slice_open(&slice_id, resp.gateway_generation)
            {
                Ok(true) => {}
                Ok(false) => {
                    // Attempt settled while `grant_slice` was in flight, or
                    // `reconcile_gateway_generation` inside `confirm_gateway_slice_open`
                    // froze an enclosing scope after a gateway data-loss bump.
                    // Revoke immediately on the gateway and never hand the slice to the node.
                    let _ = endpoint
                        .client
                        .revoke_slice(&slice_id, "late_or_fenced_grant")
                        .await;
                    if self
                        .operational
                        .abort_pending_gateway_slice(&slice_id)
                        .unwrap_or(false)
                    {
                        self.settler.escrow_returned_notify.notify_waiters();
                    }
                    return Err(format!(
                        "gateway slice {slice_id} rejected on confirm_open (attempt terminal or enclosing scope frozen)"
                    ));
                }
                Err(err) => {
                    let _ = self
                        .operational
                        .begin_gateway_slice_revoke(assignment.attempt_id);
                    return Err(format!("confirm_gateway_slice_open({slice_id}): {err}"));
                }
            },
            Err(err) => {
                if matches!(
                    err,
                    kata_gateway_contract::GatewayContractError::Refused { .. }
                ) {
                    let released = self
                        .operational
                        .abort_pending_gateway_slice(&slice_id)
                        .unwrap_or(false);
                    if released {
                        self.settler.escrow_returned_notify.notify_waiters();
                    }
                } else {
                    // Transport-ambiguous grant: leave the slice revocable so
                    // settlement / owed-revoke flush resolves it cleanly.
                    let _ = self
                        .operational
                        .begin_gateway_slice_revoke(assignment.attempt_id);
                }
                return Err(format!("grant_slice({slice_id}): {err}"));
            }
        }
        Ok(Some(GatewaySliceGrant {
            attempt_id,
            gateway_url: endpoint.data_plane_url.clone(),
            slice_id,
            login_mode: login_mode.as_str().to_owned(),
        }))
    }
}

/// Control-plane automatic `SliceRefill` handler servicing
/// `NodeToControlFrame::SliceRefillRequest` frames over the node session WS
/// (ADR 0003 §5, `SliceBudget.tla::Refill` & `NoRefillWhenFrozen`).
struct ControlGatewaySliceRefiller {
    routes: Arc<GatewayRouteTable>,
    operational: Arc<OperationalDb>,
    settler: Arc<ControlGatewaySliceSettler>,
    chunk_tokens: u64,
    chunk_cost_micros: u64,
}

#[async_trait::async_trait]
impl kata_node_session::GatewaySliceRefiller for ControlGatewaySliceRefiller {
    async fn refill_slice(
        &self,
        node: &AdmittedNode,
        slice_id: &str,
        _attempt_id: &str,
        requested_tokens: Option<u64>,
        requested_cost_micros: Option<u64>,
    ) -> kata_node_session::SliceRefillOutcome {
        use kata_core::operational::RefillEscrowOutcome;
        use kata_node_session::SliceRefillOutcome;

        // Flush owed revokes first so any recently-settled sibling returns
        // unspent escrow and `SliceBudget.tla::NewSliceAfterOwedRevokes` holds.
        if let Err(reason) = self.settler.flush_owed_revokes_inner().await {
            return SliceRefillOutcome::Denied {
                code: "slice_fenced".to_owned(),
                reason,
            };
        }

        let slice_gateway_id = match self.operational.gateway_slice_by_id(slice_id) {
            Ok(Some(row)) => row.gateway_id,
            Ok(None) => {
                return SliceRefillOutcome::Denied {
                    code: "slice_fenced".to_owned(),
                    reason: format!("unknown slice {slice_id}"),
                };
            }
            Err(err) => {
                return SliceRefillOutcome::Denied {
                    code: "slice_fenced".to_owned(),
                    reason: format!("lookup slice {slice_id}: {err}"),
                };
            }
        };
        let Some(endpoint) = self.routes.by_gateway_id(&slice_gateway_id) else {
            return SliceRefillOutcome::Denied {
                code: "slice_fenced".to_owned(),
                reason: format!(
                    "no Model Gateway route configured for gateway_id `{slice_gateway_id}`"
                ),
            };
        };

        let chunk_tokens = requested_tokens
            .filter(|&v| v > 0)
            .map_or(self.chunk_tokens, |v| v.min(self.chunk_tokens));
        let chunk_cost_micros = requested_cost_micros
            .filter(|&v| v > 0)
            .map_or(self.chunk_cost_micros, |v| v.min(self.chunk_cost_micros));

        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let decision = match self.operational.escrow_gateway_slice_refill(
                slice_id,
                &node.node_id,
                node.current_incarnation,
                chunk_tokens,
                chunk_cost_micros,
            ) {
                Ok(d) => d,
                Err(err) => {
                    return SliceRefillOutcome::Denied {
                        code: "slice_fenced".to_owned(),
                        reason: format!("escrow_gateway_slice_refill failed: {err}"),
                    };
                }
            };
            match decision {
                RefillEscrowOutcome::Granted {
                    added_tokens,
                    added_cost_micros,
                    new_grant_tokens,
                    new_grant_cost_micros,
                } => {
                    let rpc_req = kata_gateway_contract::SliceRefillRequest {
                        add_tokens: added_tokens,
                        add_cost_micros: added_cost_micros,
                        target_grant_tokens: new_grant_tokens,
                        target_grant_cost_micros: new_grant_cost_micros,
                    };
                    match endpoint.client.refill_slice(slice_id, &rpc_req).await {
                        Ok(()) => {
                            tracing::info!(
                                %slice_id,
                                gateway_id = %endpoint.gateway_id,
                                node_id = %node.node_id,
                                added_tokens,
                                added_cost_micros,
                                "escrowed and pushed Model Gateway SliceRefill"
                            );
                            return SliceRefillOutcome::Granted {
                                granted_tokens: (added_tokens > 0).then_some(added_tokens),
                                granted_cost_micros: (added_cost_micros > 0)
                                    .then_some(added_cost_micros),
                            };
                        }
                        Err(kata_gateway_contract::GatewayContractError::Refused {
                            code: kata_gateway_contract::GatewayRefusalCode::AttemptFenced,
                            message,
                            ..
                        }) => {
                            let _ = self.operational.mark_gateway_slice_lost(slice_id, &message);
                            if let Ok(Ok(Some(gw_gen))) = tokio::time::timeout(
                                Duration::from_secs(2),
                                endpoint.client.healthz_generation(),
                            )
                            .await
                            {
                                let _ = self
                                    .operational
                                    .reconcile_gateway_generation(&endpoint.gateway_id, gw_gen);
                            }
                            return SliceRefillOutcome::Denied {
                                code: "slice_fenced".to_owned(),
                                reason: message,
                            };
                        }
                        Err(kata_gateway_contract::GatewayContractError::Refused {
                            code:
                                kata_gateway_contract::GatewayRefusalCode::BoundUnprovableAfterUnknownUsage,
                            message,
                            ..
                        }) => {
                            let _ = self
                                .operational
                                .freeze_gateway_scopes_for_slice(slice_id, &message);
                            return SliceRefillOutcome::Denied {
                                code: "scope_frozen".to_owned(),
                                reason: message,
                            };
                        }
                        Err(kata_gateway_contract::GatewayContractError::Refused {
                            code:
                                kata_gateway_contract::GatewayRefusalCode::InvalidRequest
                                | kata_gateway_contract::GatewayRefusalCode::InvalidSignature,
                            message,
                            ..
                        }) => {
                            if self
                                .operational
                                .rollback_gateway_slice_refill(
                                    slice_id,
                                    added_tokens,
                                    added_cost_micros,
                                )
                                .unwrap_or(false)
                            {
                                self.settler.escrow_returned_notify.notify_waiters();
                            }
                            return SliceRefillOutcome::Denied {
                                code: "slice_fenced".to_owned(),
                                reason: message,
                            };
                        }
                        Err(err) => {
                            return SliceRefillOutcome::Denied {
                                code: "slice_fenced".to_owned(),
                                reason: format!("gateway refill_slice RPC failed: {err}"),
                            };
                        }
                    }
                }
                RefillEscrowOutcome::WaitForSibling { scope_id } => {
                    if tokio::time::Instant::now() >= wait_deadline {
                        return SliceRefillOutcome::Denied {
                            code: "bound_exhausted".to_owned(),
                            reason: format!(
                                "timed out waiting for sibling slice in scope {scope_id} to return escrow"
                            ),
                        };
                    }
                    let _ = tokio::time::timeout(
                        Duration::from_millis(250),
                        self.settler.escrow_returned_notify.notified(),
                    )
                    .await;
                }
                RefillEscrowOutcome::Exhausted { reason, .. } => {
                    return SliceRefillOutcome::Denied {
                        code: "bound_exhausted".to_owned(),
                        reason,
                    };
                }
                RefillEscrowOutcome::Frozen { reason, .. } => {
                    return SliceRefillOutcome::Denied {
                        code: "scope_frozen".to_owned(),
                        reason,
                    };
                }
                RefillEscrowOutcome::Fenced { reason } => {
                    return SliceRefillOutcome::Denied {
                        code: "slice_fenced".to_owned(),
                        reason,
                    };
                }
            }
        }
    }
}

fn convert_gateway_marks_to_adopted(
    gateway_id: &str,
    marks: &[kata_gateway_contract::MarkRecord],
) -> (Vec<kata_core::operational::NewAdoptedGatewayMark>, u64, u64) {
    let mut out = Vec::with_capacity(marks.len());
    let mut total_tokens_used = 0u64;
    let mut total_cost_micros_used = 0u64;
    for m in marks {
        let terminal = match &m.terminal {
            kata_gateway_contract::MarkTerminal::Completed { usage, delivered } => {
                total_tokens_used = total_tokens_used.saturating_add(usage.total_tokens());
                total_cost_micros_used =
                    total_cost_micros_used.saturating_add(usage.cost_micros.unwrap_or(0));
                kata_core::operational::AdoptedMarkTerminal::Completed {
                    input_tokens: usage.input_tokens,
                    output_tokens: usage.output_tokens,
                    cache_read_tokens: usage.cache_read_tokens,
                    cache_creation_tokens: usage.cache_creation_tokens,
                    cost_micros: usage.cost_micros,
                    delivered: *delivered,
                }
            }
            kata_gateway_contract::MarkTerminal::Rejected { .. } => {
                kata_core::operational::AdoptedMarkTerminal::Rejected { delivered: false }
            }
            kata_gateway_contract::MarkTerminal::NotForwarded { .. } => {
                kata_core::operational::AdoptedMarkTerminal::NotForwarded
            }
            kata_gateway_contract::MarkTerminal::Unknown { reason, delivered } => {
                kata_core::operational::AdoptedMarkTerminal::Unknown {
                    reason: reason.clone(),
                    delivered: *delivered,
                }
            }
            kata_gateway_contract::MarkTerminal::Open => {
                kata_core::operational::AdoptedMarkTerminal::Unknown {
                    reason: "open_at_slice_close".to_owned(),
                    delivered: true,
                }
            }
        };
        out.push(kata_core::operational::NewAdoptedGatewayMark {
            gateway_id: gateway_id.to_owned(),
            gateway_generation: m.gateway_generation,
            mark_seq: m.mark_seq,
            slice_id: m.slice_id.clone(),
            model: m.model.clone(),
            protocol: m.protocol.as_str().to_owned(),
            opened_at_ms: m.opened_at_unix_ms,
            closed_at_ms: m.closed_at_unix_ms,
            terminal,
        });
    }
    (out, total_tokens_used, total_cost_micros_used)
}

fn compute_gateway_stage_usage(
    marks: &[kata_core::operational::NewAdoptedGatewayMark],
    protocol: &str,
    login_mode: &str,
    has_unknown_usage: bool,
) -> kata_types::metering::StageUsage {
    use kata_types::agent::BillingBackend;
    use kata_types::cache::TokenUsage;
    use kata_types::metering::{MeteredCost, ProviderCost, StageUsage};

    let (billing_backend, adapter_label) = match protocol {
        "anthropic_messages" => (Some(BillingBackend::Anthropic), "nanocode_anthropic"),
        "open_ai_responses" | "open_ai_chat_completions" => (None, "nanocode_openai"),
        "google_antigravity" => (None, "nanocode_antigravity"),
        other => (None, other),
    };
    let primary_model = marks
        .iter()
        .find(|m| !m.model.trim().is_empty())
        .map_or("", |m| m.model.as_str());

    if has_unknown_usage
        || marks.iter().any(|m| {
            matches!(
                m.terminal,
                kata_core::operational::AdoptedMarkTerminal::Unknown { .. }
            )
        })
    {
        return StageUsage::unmetered(adapter_label, primary_model);
    }

    let mut uncached_input = 0u64;
    let mut output = 0u64;
    let mut cache_read = 0u64;
    let mut cache_write = 0u64;
    let mut completed_count = 0usize;
    let mut all_have_gateway_cost = true;
    let mut sum_gateway_cost = 0u64;

    for m in marks {
        if let kata_core::operational::AdoptedMarkTerminal::Completed {
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_creation_tokens,
            cost_micros,
            ..
        } = &m.terminal
        {
            completed_count += 1;
            let uncached = input_tokens
                .saturating_sub(*cache_read_tokens)
                .saturating_sub(*cache_creation_tokens);
            uncached_input = uncached_input.saturating_add(uncached);
            output = output.saturating_add(*output_tokens);
            cache_read = cache_read.saturating_add(*cache_read_tokens);
            cache_write = cache_write.saturating_add(*cache_creation_tokens);
            if let Some(c) = cost_micros {
                sum_gateway_cost = sum_gateway_cost.saturating_add(*c);
            } else {
                all_have_gateway_cost = false;
            }
        }
    }

    let total_tokens = uncached_input
        .saturating_add(output)
        .saturating_add(cache_read)
        .saturating_add(cache_write);
    if completed_count == 0
        || (total_tokens == 0 && (!all_have_gateway_cost || sum_gateway_cost == 0))
    {
        return StageUsage::unbilled();
    }

    let token_usage = TokenUsage {
        input: uncached_input,
        output,
        cache_read,
        cache_write,
    };
    let credential = if matches!(
        login_mode,
        "chat_gpt_oauth" | "claude_oauth" | "google_oauth"
    ) {
        CredentialMode::Subscription
    } else {
        CredentialMode::ApiKey
    };
    if credential == CredentialMode::Subscription {
        return StageUsage::metered(
            &token_usage,
            MeteredCost::Unavailable {
                backend: adapter_label.into(),
                model: primary_model.into(),
            },
            0,
        );
    }
    if all_have_gateway_cost {
        return StageUsage::metered(
            &token_usage,
            MeteredCost::Authoritative {
                micro_usd: sum_gateway_cost,
            },
            0,
        );
    }
    if let Some(backend) = billing_backend {
        let cost = kata_types::pricing::meter_call_pure(
            backend,
            primary_model,
            token_usage,
            ProviderCost::Unstated,
            credential,
        );
        return StageUsage::metered(&token_usage, cost, 0);
    }
    StageUsage::metered(
        &token_usage,
        MeteredCost::Unavailable {
            backend: adapter_label.into(),
            model: primary_model.into(),
        },
        0,
    )
}

fn adopted_records_to_new_marks(
    records: Vec<kata_core::operational::AdoptedGatewayMarkRecord>,
) -> Vec<kata_core::operational::NewAdoptedGatewayMark> {
    records
        .into_iter()
        .map(|r| kata_core::operational::NewAdoptedGatewayMark {
            gateway_id: r.gateway_id,
            gateway_generation: r.gateway_generation,
            mark_seq: r.mark_seq,
            slice_id: r.slice_id,
            model: r.model,
            protocol: r.protocol,
            opened_at_ms: r.opened_at_ms,
            closed_at_ms: r.closed_at_ms,
            terminal: r.terminal,
        })
        .collect()
}

fn evaluate_adopted_verdict(
    marks: &[kata_core::operational::NewAdoptedGatewayMark],
    node_reported_outcome: bool,
) -> kata_gateway_contract::SliceEffectVerdict {
    let any_delivered = marks.iter().any(|m| m.terminal.delivered());
    if !any_delivered {
        kata_gateway_contract::SliceEffectVerdict::ProvenNotPerformed
    } else if node_reported_outcome {
        kata_gateway_contract::SliceEffectVerdict::OutcomeReported
    } else {
        kata_gateway_contract::SliceEffectVerdict::ProvenAmbiguous
    }
}

/// Control-plane Model Gateway slice closer invoked **before** a capsule
/// attempt commits terminal settlement (ADR 0002, ADR 0003 §5, `SliceBudget.tla`).
struct ControlGatewaySliceSettler {
    routes: Arc<GatewayRouteTable>,
    operational: Arc<OperationalDb>,
    grace: Duration,
    escrow_returned_notify: Arc<tokio::sync::Notify>,
}

impl ControlGatewaySliceSettler {
    async fn flush_owed_revokes_inner(&self) -> std::result::Result<(), String> {
        for ep in self.routes.unique_endpoints() {
            if self
                .operational
                .has_unsettled_gateway_slices_for_gateway(&ep.gateway_id)
                .map_err(|err| {
                    format!(
                        "check unsettled gateway slices for {}: {err}",
                        ep.gateway_id
                    )
                })?
            {
                match tokio::time::timeout(Duration::from_secs(5), ep.client.healthz_generation())
                    .await
                {
                    Ok(Ok(Some(gw_gen))) => {
                        let lost = self
                            .operational
                            .reconcile_gateway_generation(&ep.gateway_id, gw_gen)
                            .map_err(|err| {
                                format!(
                                    "reconcile gateway_generation {gw_gen} for {}: {err}",
                                    ep.gateway_id
                                )
                            })?;
                        if lost > 0 {
                            tracing::warn!(
                                gateway_id = %ep.gateway_id,
                                gateway_generation = gw_gen,
                                lost_slices = lost,
                                "observed Model Gateway generation jump; marked stale slices lost and froze enclosing scopes"
                            );
                        }
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(err)) => {
                        return Err(format!(
                            "Model Gateway {} healthz probe failed before slice grant/refill: {err}",
                            ep.gateway_id
                        ));
                    }
                    Err(_) => {
                        return Err(format!(
                            "Model Gateway {} healthz probe timed out before slice grant/refill",
                            ep.gateway_id
                        ));
                    }
                }
            }
        }

        let owed = self
            .operational
            .owed_gateway_slice_revokes()
            .map_err(|err| format!("list owed gateway slice revokes: {err}"))?;
        for slice in owed {
            let Some(ep) = self.routes.by_gateway_id(&slice.gateway_id) else {
                return Err(format!(
                    "no Model Gateway endpoint configured for owed slice {} (gateway_id `{}`)",
                    slice.slice_id, slice.gateway_id
                ));
            };
            let rpc = tokio::time::timeout(
                Duration::from_secs(5),
                ep.client
                    .revoke_slice(&slice.slice_id, "owed_revoke_resend"),
            )
            .await;
            match rpc {
                Ok(Ok(closed)) => {
                    let _ = self
                        .operational
                        .reconcile_gateway_generation(&slice.gateway_id, closed.gateway_generation);
                    let (adopted_marks, total_tokens, total_cost) =
                        convert_gateway_marks_to_adopted(&slice.gateway_id, &closed.marks);
                    let any_unknown = closed.has_unknown_usage
                        || adopted_marks.iter().any(|m| {
                            matches!(
                                m.terminal,
                                kata_core::operational::AdoptedMarkTerminal::Unknown { .. }
                            )
                        });
                    match self.operational.complete_gateway_slice_close(
                        slice.attempt_id,
                        &slice.slice_id,
                        closed.gateway_generation,
                        &adopted_marks,
                        total_tokens,
                        total_cost,
                        any_unknown,
                    ) {
                        Ok(commit) => {
                            if commit.escrow_returned {
                                self.escrow_returned_notify.notify_waiters();
                            }
                            tracing::info!(
                                slice_id = %slice.slice_id,
                                attempt_id = %slice.attempt_id,
                                late_unclosed = commit.was_late_unclosed_close,
                                marks = commit.mark_summary.total_attempt_marks,
                                "flushed owed gateway slice revoke and adopted late marks"
                            );
                        }
                        Err(err) => {
                            tracing::warn!(
                                slice_id = %slice.slice_id,
                                error = %err,
                                "failed to commit late gateway slice close"
                            );
                            return Err(format!(
                                "failed to commit owed gateway slice close for {}: {err}",
                                slice.slice_id
                            ));
                        }
                    }
                }
                Ok(Err(kata_gateway_contract::GatewayContractError::Refused {
                    code: kata_gateway_contract::GatewayRefusalCode::AttemptFenced,
                    message,
                    ..
                })) => {
                    self.operational
                        .mark_gateway_slice_lost(&slice.slice_id, &message)
                        .map_err(|err| {
                            format!(
                                "mark owed gateway slice {} lost after AttemptFenced: {err}",
                                slice.slice_id
                            )
                        })?;
                }
                Ok(Err(err)) => {
                    tracing::debug!(
                        slice_id = %slice.slice_id,
                        error = %err,
                        "owed gateway slice revoke resend deferred (gateway unavailable)"
                    );
                    return Err(format!(
                        "owed gateway slice revoke for {} failed: {err}",
                        slice.slice_id
                    ));
                }
                Err(_) => {
                    tracing::debug!(
                        slice_id = %slice.slice_id,
                        "owed gateway slice revoke resend timed out; will retry"
                    );
                    return Err(format!(
                        "owed gateway slice revoke for {} timed out",
                        slice.slice_id
                    ));
                }
            }
        }
        Ok(())
    }
}

impl kata_workflow::dispatcher::GatewaySliceSettler for ControlGatewaySliceSettler {
    fn may_have_slice(&self, attempt_id: Ulid) -> bool {
        self.operational
            .gateway_slice_for_attempt(attempt_id)
            .ok()
            .flatten()
            .is_some()
    }

    fn close_before_settlement<'a>(
        &'a self,
        attempt_id: Ulid,
        node_reported_outcome: bool,
        reason: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = kata_workflow::dispatcher::GatewaySliceCloseOutcome>
                + Send
                + 'a,
        >,
    > {
        use kata_core::operational::GatewaySliceStatus;
        use kata_workflow::dispatcher::GatewaySliceCloseOutcome;

        Box::pin(async move {
            let slice = match self.operational.begin_gateway_slice_revoke(attempt_id) {
                Ok(Some(row)) => row,
                Ok(None) => return GatewaySliceCloseOutcome::NotGatewayAttempt,
                Err(err) => {
                    tracing::warn!(
                        %attempt_id,
                        error = %err,
                        "failed to begin gateway slice revoke; treating as unclosed past G"
                    );
                    return GatewaySliceCloseOutcome::TimedOutUnclosed {
                        slice_id: format!("slice-{attempt_id}"),
                        reason: format!("begin_gateway_slice_revoke failed: {err}"),
                    };
                }
            };

            match slice.status {
                GatewaySliceStatus::Closed => {
                    let adopted = match self.operational.adopted_gateway_marks(attempt_id) {
                        Ok(rows) => adopted_records_to_new_marks(rows),
                        Err(err) => {
                            tracing::warn!(
                                %attempt_id,
                                slice_id = %slice.slice_id,
                                error = %err,
                                "failed to read adopted_gateway_marks for closed slice; failing closed"
                            );
                            return GatewaySliceCloseOutcome::TimedOutUnclosed {
                                slice_id: slice.slice_id,
                                reason: format!("read adopted_gateway_marks failed: {err}"),
                            };
                        }
                    };
                    let verdict = evaluate_adopted_verdict(&adopted, node_reported_outcome);
                    let usage = compute_gateway_stage_usage(
                        &adopted,
                        &slice.protocol,
                        &slice.login_mode,
                        slice.has_unknown_usage,
                    );
                    return GatewaySliceCloseOutcome::Closed {
                        verdict,
                        has_unknown_usage: slice.has_unknown_usage,
                        gateway_usage: usage,
                        total_marks: adopted.len(),
                    };
                }
                GatewaySliceStatus::Lost => {
                    return GatewaySliceCloseOutcome::Lost {
                        slice_id: slice.slice_id,
                        reason: "gateway slice previously marked lost (AttemptFenced)".to_owned(),
                    };
                }
                GatewaySliceStatus::Unclosed => {
                    return GatewaySliceCloseOutcome::TimedOutUnclosed {
                        slice_id: slice.slice_id,
                        reason: "gateway slice previously marked unclosed past G".to_owned(),
                    };
                }
                GatewaySliceStatus::PendingGrant
                | GatewaySliceStatus::Open
                | GatewaySliceStatus::Revoking => {}
            }

            let Some(endpoint) = self.routes.by_gateway_id(&slice.gateway_id) else {
                let reason = format!(
                    "no Model Gateway endpoint configured for slice {} (gateway_id `{}`)",
                    slice.slice_id, slice.gateway_id
                );
                let _ = self
                    .operational
                    .mark_gateway_slice_unclosed(&slice.slice_id, &reason);
                return GatewaySliceCloseOutcome::TimedOutUnclosed {
                    slice_id: slice.slice_id,
                    reason,
                };
            };

            let deadline = tokio::time::Instant::now() + self.grace;
            let mut backoff_ms = 50u64;
            let mut last_error = String::from("gateway unreachable");

            loop {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break;
                }
                let remaining = deadline.saturating_duration_since(now);
                let rpc_timeout = remaining.min(Duration::from_secs(5));
                match tokio::time::timeout(
                    rpc_timeout,
                    endpoint.client.revoke_slice(&slice.slice_id, reason),
                )
                .await
                {
                    Ok(Ok(closed)) => {
                        let _ = self.operational.reconcile_gateway_generation(
                            &slice.gateway_id,
                            closed.gateway_generation,
                        );
                        let verdict = kata_gateway_contract::evaluate_slice_effect_verdict(
                            &closed.marks,
                            node_reported_outcome,
                        );
                        let (adopted_marks, total_tokens, total_cost) =
                            convert_gateway_marks_to_adopted(&slice.gateway_id, &closed.marks);
                        let effective_unknown = closed.has_unknown_usage
                            || adopted_marks.iter().any(|m| {
                                matches!(
                                    m.terminal,
                                    kata_core::operational::AdoptedMarkTerminal::Unknown { .. }
                                )
                            });
                        let total_marks = adopted_marks.len();
                        let gateway_usage = compute_gateway_stage_usage(
                            &adopted_marks,
                            &slice.protocol,
                            &slice.login_mode,
                            effective_unknown,
                        );
                        match self.operational.complete_gateway_slice_close(
                            attempt_id,
                            &slice.slice_id,
                            closed.gateway_generation,
                            &adopted_marks,
                            total_tokens,
                            total_cost,
                            effective_unknown,
                        ) {
                            Ok(commit) => {
                                if commit.escrow_returned {
                                    self.escrow_returned_notify.notify_waiters();
                                }
                                tracing::info!(
                                    %attempt_id,
                                    slice_id = %slice.slice_id,
                                    ?verdict,
                                    has_unknown_usage = effective_unknown,
                                    total_marks,
                                    "closed Model Gateway slice pre-settlement and adopted marks"
                                );
                                return GatewaySliceCloseOutcome::Closed {
                                    verdict,
                                    has_unknown_usage: effective_unknown,
                                    gateway_usage,
                                    total_marks,
                                };
                            }
                            Err(err) => {
                                let commit_err =
                                    format!("durable slice close commit failed: {err}");
                                tracing::warn!(
                                    %attempt_id,
                                    slice_id = %slice.slice_id,
                                    error = %err,
                                    "failed to durably commit closed gateway slice; marking unclosed and freezing scopes"
                                );
                                let _ = self
                                    .operational
                                    .mark_gateway_slice_unclosed(&slice.slice_id, &commit_err);
                                return GatewaySliceCloseOutcome::TimedOutUnclosed {
                                    slice_id: slice.slice_id,
                                    reason: commit_err,
                                };
                            }
                        }
                    }
                    Ok(Err(kata_gateway_contract::GatewayContractError::Refused {
                        code: kata_gateway_contract::GatewayRefusalCode::AttemptFenced,
                        message,
                        ..
                    })) => {
                        let _ = self
                            .operational
                            .mark_gateway_slice_lost(&slice.slice_id, &message);
                        tracing::warn!(
                            %attempt_id,
                            slice_id = %slice.slice_id,
                            %message,
                            "Model Gateway answered AttemptFenced on SliceRevoke; slice marked lost and enclosing scopes frozen"
                        );
                        return GatewaySliceCloseOutcome::Lost {
                            slice_id: slice.slice_id,
                            reason: message,
                        };
                    }
                    Ok(Err(err)) => {
                        last_error = err.to_string();
                    }
                    Err(_) => {
                        "revoke_slice RPC timed out".clone_into(&mut last_error);
                    }
                }
                let now_after = tokio::time::Instant::now();
                if now_after >= deadline {
                    break;
                }
                let sleep_for = Duration::from_millis(backoff_ms)
                    .min(deadline.saturating_duration_since(now_after));
                tokio::time::sleep(sleep_for).await;
                backoff_ms = (backoff_ms.saturating_mul(2)).min(2_000);
            }

            let timeout_reason = format!(
                "gateway did not answer SliceClosed within grace G={}ms ({last_error})",
                self.grace.as_millis()
            );
            let _ = self
                .operational
                .mark_gateway_slice_unclosed(&slice.slice_id, &timeout_reason);
            tracing::warn!(
                %attempt_id,
                slice_id = %slice.slice_id,
                reason = %timeout_reason,
                "gateway settlement grace G elapsed; slice marked unclosed and enclosing scopes frozen"
            );
            GatewaySliceCloseOutcome::TimedOutUnclosed {
                slice_id: slice.slice_id,
                reason: timeout_reason,
            }
        })
    }

    fn flush_owed_revokes(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if let Err(err) = self.flush_owed_revokes_inner().await {
                tracing::debug!(error = %err, "periodic owed gateway slice revoke flush deferred");
            }
        })
    }
}

struct ServeOpts {
    config_path: PathBuf,
    identity_dir: Option<PathBuf>,
    control_key_file: Option<PathBuf>,
    effects_socket: Option<PathBuf>,
    effects_addr: Option<SocketAddr>,
    effects_tunnel_public_keys: Vec<String>,
    gateway_tunnel_public_keys: Vec<String>,
    effects_repo: Option<String>,
    effects_io_timeout_secs: u64,
    gateway_args: GatewayRouteArgs,
    gateway_slice_max_tokens: u64,
    gateway_slice_chunk_tokens: u64,
    gateway_slice_chunk_cost_micros: u64,
    gateway_settlement_grace_ms: u64,
    node_session_listen: Option<String>,
    node_lease_ttl_ms: u64,
    node_renew_interval_ms: u64,
    node_kill_bound_ms: u64,
    node_settlement_slack_ms: u64,
    content_plane_listen: Option<String>,
    content_plane_token: String,
    r2_endpoint: Option<String>,
    r2_bucket: Option<String>,
    r2_region: String,
    r2_access_key_id: String,
    r2_secret_access_key: String,
    backup_spool_dir: Option<PathBuf>,
    backup_spool_interval_secs: u64,
    backup_spool_retain: usize,
    webhook_secret_file: Option<PathBuf>,
    webhook_state_dir: Option<PathBuf>,
    github_token_file: Option<PathBuf>,
    github_api_base: String,
    webhook_sweep_interval_secs: u64,
}

fn load_or_create_control_key(key_path: &Path) -> Result<SigningKey> {
    if let Some(parent) = key_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create key directory {}", parent.display()))?;
    }
    let signing_key = if key_path.exists() {
        let raw = std::fs::read_to_string(key_path)
            .with_context(|| format!("read control key {}", key_path.display()))?;
        let seed_bytes = hex::decode(raw.trim())
            .with_context(|| format!("decode hex seed in {}", key_path.display()))?;
        let seed: [u8; 32] = seed_bytes.try_into().map_err(|_| {
            anyhow::anyhow!(
                "control key {} must be 32 bytes (64 hex chars)",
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
        let seed_hex = format!("{}\n", hex::encode(sk.to_bytes()));
        std::fs::write(key_path, seed_hex)
            .with_context(|| format!("write control key {}", key_path.display()))?;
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
        .with_context(|| format!("write control pubkey {}", pub_path.display()))?;
    Ok(signing_key)
}

fn emit_facts(config_path: &Path, out: Option<&Path>) -> Result<()> {
    let manager = ConfigManager::load(config_path)
        .with_context(|| format!("load config {}", config_path.display()))?;
    let cfg = manager.get();
    let facts = DeploymentFacts::from_config(&cfg, None).map_err(|e| anyhow::anyhow!("{e}"))?;
    let json = facts.to_json_pretty().map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(out_path) = out {
        std::fs::write(out_path, json).with_context(|| format!("write {}", out_path.display()))?;
    } else {
        println!("{json}");
    }
    Ok(())
}

fn is_agent_capsule_attempt(
    operational: &OperationalDb,
    cas: &kata_core::store::CasStore,
    attempt_id: Ulid,
) -> bool {
    operational
        .recovered_attempt(attempt_id)
        .ok()
        .flatten()
        .and_then(|rec| {
            rec.arm().ok().and_then(|arm| match arm {
                kata_core::operational::AttemptArm::Capsule(occ_id) => Some(occ_id.0.0),
                kata_core::operational::AttemptArm::Main(_) => None,
            })
        })
        .and_then(|occ_id| operational.occurrence(occ_id).ok().flatten())
        .and_then(|occ| occ.capsule_id)
        .and_then(|cid| operational.capsule(cid).ok().flatten())
        .and_then(|row| {
            cas.get(&kata_types::primitives::ObjectId::new(
                row.capsule_object_id,
            ))
            .ok()
            .flatten()
        })
        .and_then(|bytes| serde_json::from_slice::<Capsule>(&bytes).ok())
        .is_some_and(|cap| matches!(cap.process(), CapsuleProcess::Agent(_)))
}

/// Durable control-plane authority hook enforcing `LeaseOrder.tla::cLapsed`
/// and committing `Hello` intake verdicts BEFORE `ControlWelcome` is sent
/// (ADR 0003 §4).
struct ControlSessionAuthorityHook {
    operational: Arc<OperationalDb>,
    cas: Arc<kata_core::store::CasStore>,
    dispatcher: Arc<Dispatcher>,
    gateway_enabled: bool,
}

#[async_trait::async_trait]
impl kata_node_session::SessionAuthorityHook for ControlSessionAuthorityHook {
    fn is_incarnation_lapsed(
        &self,
        node_id: &str,
        node_generation: u64,
        node_incarnation: u64,
    ) -> std::result::Result<bool, String> {
        self.operational
            .is_node_incarnation_lapsed(node_id, node_generation, node_incarnation)
            .map_err(|err| err.to_string())
    }

    fn open_attempts_for_node(
        &self,
        node_id: &str,
        node_name: &str,
        _prev_generation: u64,
        _prev_incarnation: u64,
    ) -> std::result::Result<Vec<kata_node_session::PriorOpenAttempt>, String> {
        let worker_id = format!("remote:{node_name}:{node_id}");
        let live = self
            .operational
            .live_attempts()
            .map_err(|err| err.to_string())?;
        let mut open = Vec::new();
        for recovered in live {
            if recovered.row.dispatched_at_ms.is_none()
                || recovered.row.worker_id.as_deref() != Some(worker_id.as_str())
            {
                continue;
            }
            if !matches!(
                recovered.arm(),
                Ok(kata_core::operational::AttemptArm::Capsule(_))
            ) {
                continue;
            }
            let attempt_id = recovered.row.attempt_id;
            let has_slice = self
                .operational
                .gateway_slice_for_attempt(attempt_id)
                .ok()
                .flatten()
                .is_some();
            let has_external_effects = !self
                .dispatcher
                .attempt_is_offline_without_external_effects(attempt_id);
            open.push(kata_node_session::PriorOpenAttempt {
                attempt_id: attempt_id.to_string(),
                uses_gateway_marks: has_slice
                    || (self.gateway_enabled
                        && is_agent_capsule_attempt(&self.operational, &self.cas, attempt_id)),
                has_external_effects,
                frame_written: !self.dispatcher.is_attempt_known_unsent(attempt_id),
            });
        }
        Ok(open)
    }

    async fn commit_hello_settlement(
        &self,
        node_id: &str,
        node_name: &str,
        prev_generation: u64,
        prev_incarnation: u64,
        settled: &[kata_node_session::SettledAttempt],
    ) -> std::result::Result<(), String> {
        let worker_id = format!("remote:{node_name}:{node_id}");
        let mut verdicts = Vec::with_capacity(settled.len());
        for entry in settled {
            let Ok(attempt_id) = Ulid::from_string(&entry.attempt_id) else {
                continue;
            };
            let v = match entry.verdict {
                kata_node_session::SettlementVerdict::ProvenNotPerformed => {
                    kata_workflow::dispatcher::RemoteHelloVerdict::ProvenNotPerformed
                }
                kata_node_session::SettlementVerdict::ProvenAmbiguous => {
                    kata_workflow::dispatcher::RemoteHelloVerdict::ProvenAmbiguous
                }
                kata_node_session::SettlementVerdict::DeferToMarks => {
                    kata_workflow::dispatcher::RemoteHelloVerdict::DeferToMarks
                }
                kata_node_session::SettlementVerdict::LostWithoutExternalEffect => {
                    kata_workflow::dispatcher::RemoteHelloVerdict::LostWithoutExternalEffect
                }
            };
            verdicts.push((attempt_id, v));
        }
        self.dispatcher
            .settle_hello_prior_attempts(&worker_id, &verdicts)
            .await
            .map_err(|err| err.to_string())?;
        if !node_id.is_empty() && prev_generation > 0 && prev_incarnation > 0 {
            let now_ms = i64::try_from(kata_types::time::now_ms()).unwrap_or(i64::MAX);
            self.operational
                .mark_node_incarnation_lapsed(node_id, prev_generation, prev_incarnation, now_ms)
                .map_err(|err| err.to_string())?;
        }
        Ok(())
    }

    fn node_lifecycle_lock(&self, node_id: &str, node_name: &str) -> Arc<tokio::sync::Mutex<()>> {
        let worker_id = format!("remote:{node_name}:{node_id}");
        self.dispatcher.remote_node_lifecycle_lock(&worker_id)
    }
}

fn validate_lease_timings(
    lease_ttl_ms: u64,
    renew_interval_ms: u64,
    kill_bound_ms: u64,
    settlement_slack_ms: u64,
) -> Result<()> {
    if lease_ttl_ms == 0 {
        bail!("--node-lease-ttl-ms (KATA_NODE_LEASE_TTL_MS) must be non-zero");
    }
    if renew_interval_ms == 0 || renew_interval_ms >= lease_ttl_ms {
        bail!(
            "--node-renew-interval-ms ({renew_interval_ms}) must be > 0 and < --node-lease-ttl-ms ({lease_ttl_ms})"
        );
    }
    if kill_bound_ms == 0 {
        bail!("--node-kill-bound-ms (KATA_NODE_KILL_BOUND_MS) must be non-zero");
    }
    if settlement_slack_ms == 0 {
        bail!("--node-settlement-slack-ms (KATA_NODE_SETTLEMENT_SLACK_MS) must be non-zero");
    }
    Ok(())
}

/// The `kata-effects` per-RPC I/O timeout `--effects-io-timeout-secs` names.
/// Zero is refused: a socket cannot wait zero seconds, and "no timeout" would
/// let one wedged effect hang the control plane forever.
fn effects_io_timeout(secs: u64) -> Result<Duration> {
    if secs == 0 {
        bail!(
            "--effects-io-timeout-secs (KATA_EFFECTS_IO_TIMEOUT_SECS) must be non-zero; \
             the default is {}",
            kata_effects_rpc::DEFAULT_EFFECTS_IO_TIMEOUT_SECS
        );
    }
    Ok(Duration::from_secs(secs))
}

struct PreparedWebhookBoot {
    secret: kata_api::webhooks::WebhookSecret,
    state_dir_override: Option<PathBuf>,
    reporter: Option<kata_api::webhooks::GitHubReporterConfig>,
    sweep_interval: Duration,
}

fn read_owner_only_secret_file(path: &Path, flag_name: &str) -> Result<String> {
    use std::io::Read as _;

    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("{flag_name}: stat {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        bail!(
            "{flag_name}: {} must be a regular non-symlink file",
            path.display()
        );
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .with_context(|| format!("{flag_name}: open {}", path.display()))?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)
        .with_context(|| format!("{flag_name}: open {}", path.display()))?;

    let fd_meta = file
        .metadata()
        .with_context(|| format!("{flag_name}: fstat {}", path.display()))?;
    if !fd_meta.is_file() {
        bail!("{flag_name}: {} must be a regular file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let euid = nix::unistd::geteuid().as_raw();
        let mode = fd_meta.mode() & 0o7777;
        if fd_meta.uid() != euid || mode & 0o7177 != 0 {
            bail!(
                "{flag_name}: {} must be owned by uid {euid} with mode 0600 (or 0400, no \
                 group/other/execute access); got uid {} mode {mode:04o}",
                path.display(),
                fd_meta.uid(),
            );
        }
    }

    let mut raw = String::new();
    file.take(64 * 1024 + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("{flag_name}: read {}", path.display()))?;
    if raw.len() > 64 * 1024 {
        bail!(
            "{flag_name}: {} exceeds 64 KiB secret limit",
            path.display()
        );
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{flag_name}: {} must not be empty", path.display());
    }
    if trimmed.contains(['\r', '\n']) {
        bail!(
            "{flag_name}: {} must contain a single-line secret without embedded CR/LF",
            path.display()
        );
    }
    Ok(trimmed.to_owned())
}

fn prepare_webhook_boot(
    secret_file: Option<&Path>,
    state_dir: Option<PathBuf>,
    github_token_file: Option<&Path>,
    github_api_base: &str,
    sweep_interval_secs: u64,
) -> Result<Option<PreparedWebhookBoot>> {
    if sweep_interval_secs == 0 {
        bail!(
            "--webhook-sweep-interval-secs (KATA_WEBHOOK_SWEEP_INTERVAL_SECS) must be non-zero; \
             the default is {DEFAULT_WEBHOOK_SWEEP_INTERVAL_SECS}"
        );
    }
    let api_base = github_api_base.trim();
    if api_base.is_empty() {
        bail!("--github-api-base (KATA_GITHUB_API_BASE) must not be empty");
    }
    let custom_api_base = api_base != DEFAULT_GITHUB_API_BASE;

    let Some(secret_path) = secret_file else {
        if github_token_file.is_some() {
            bail!("--github-token-file (KATA_GITHUB_TOKEN_FILE) requires --webhook-secret-file");
        }
        if state_dir.is_some() {
            bail!("--webhook-state-dir (KATA_WEBHOOK_STATE_DIR) requires --webhook-secret-file");
        }
        if custom_api_base {
            bail!(
                "--github-api-base (KATA_GITHUB_API_BASE) requires --webhook-secret-file and \
                 --github-token-file"
            );
        }
        return Ok(None);
    };

    if github_token_file.is_none() && custom_api_base {
        bail!("--github-api-base (KATA_GITHUB_API_BASE) requires --github-token-file");
    }

    let secret_raw = read_owner_only_secret_file(secret_path, "--webhook-secret-file")?;
    let secret = kata_api::webhooks::WebhookSecret::new(secret_raw)
        .map_err(|err| anyhow::anyhow!("--webhook-secret-file: {err}"))?;

    let reporter = if let Some(token_path) = github_token_file {
        let token = read_owner_only_secret_file(token_path, "--github-token-file")?;
        let cfg = kata_api::webhooks::GitHubReporterConfig {
            api_base: api_base.to_owned(),
            token,
            check_name: DEFAULT_GITHUB_CHECK_NAME.to_owned(),
        };
        kata_api::webhooks::GitHubReporter::new(cfg.clone())
            .map_err(|err| anyhow::anyhow!("invalid GitHub webhook reporter config: {err}"))?;
        Some(cfg)
    } else {
        None
    };

    Ok(Some(PreparedWebhookBoot {
        secret,
        state_dir_override: state_dir,
        reporter,
        sweep_interval: Duration::from_secs(sweep_interval_secs),
    }))
}

pub(crate) fn lexical_normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    normalized.pop();
                } else if !normalized.has_root() {
                    normalized.push(component.as_os_str());
                }
            }
            Component::Normal(seg) => normalized.push(seg),
        }
    }
    if normalized.as_os_str().is_empty() {
        normalized.push(".");
    }
    normalized
}

pub(crate) fn absolutize_and_normalize(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolve current working directory")?
            .join(path)
    };
    Ok(lexical_normalize_path(&abs))
}

fn split_longest_existing_ancestor(path: &Path) -> (PathBuf, Vec<std::ffi::OsString>) {
    let mut cur = path.to_path_buf();
    let mut tail = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !cur.pop() {
            break;
        }
    }
    tail.reverse();
    (cur, tail)
}

pub(crate) fn reject_symlink_ancestors(path: &Path, label: &str, original: &Path) -> Result<()> {
    use std::path::Component;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolve current working directory")?
            .join(path)
    };

    // Walk every existing prefix of the raw path BEFORE collapsing `..` so
    // `/dir/symlink/..` and `/dir/symlink/sub` both fail closed.
    let check_prefixes = |target: &Path| -> Result<()> {
        let mut cur = PathBuf::new();
        for component in target.components() {
            match component {
                Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
                Component::RootDir => cur.push(component.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    cur.pop();
                }
                Component::Normal(seg) => {
                    cur.push(seg);
                    match std::fs::symlink_metadata(&cur) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            bail!(
                                "{label} ({}) must not target or traverse symlink {}",
                                original.display(),
                                cur.display()
                            );
                        }
                        Ok(meta) if !meta.is_dir() => {
                            bail!(
                                "{label} ({}) has non-directory path component {}",
                                original.display(),
                                cur.display()
                            );
                        }
                        Ok(_) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                        Err(err) => {
                            return Err(err).with_context(|| {
                                format!(
                                    "{label} ({}): inspect {}",
                                    original.display(),
                                    cur.display()
                                )
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    };

    check_prefixes(&abs)?;
    let normalized = lexical_normalize_path(&abs);
    if normalized != abs {
        check_prefixes(&normalized)?;
    }
    Ok(())
}

fn same_directory(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let na = absolutize_and_normalize(a).unwrap_or_else(|_| lexical_normalize_path(a));
    let nb = absolutize_and_normalize(b).unwrap_or_else(|_| lexical_normalize_path(b));
    if na == nb {
        return true;
    }
    let (anc_a, tail_a) = split_longest_existing_ancestor(&na);
    let (anc_b, tail_b) = split_longest_existing_ancestor(&nb);
    if tail_a != tail_b {
        return false;
    }
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(&anc_a), std::fs::canonicalize(&anc_b))
        && ca == cb
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(&anc_a), std::fs::metadata(&anc_b))
            && ma.dev() == mb.dev()
            && ma.ino() == mb.ino()
        {
            return true;
        }
    }
    false
}

fn resolve_webhook_state_dir(
    data_dir: &Path,
    identity_dir: &Path,
    override_dir: Option<PathBuf>,
) -> Result<PathBuf> {
    let raw_candidate = match override_dir {
        Some(dir) => {
            if dir.as_os_str().is_empty() {
                bail!("--webhook-state-dir (KATA_WEBHOOK_STATE_DIR) must not be empty");
            }
            dir
        }
        None => data_dir.join("webhooks"),
    };
    reject_symlink_ancestors(&raw_candidate, "--webhook-state-dir", &raw_candidate)?;
    let candidate = absolutize_and_normalize(&raw_candidate)?;
    if same_directory(&candidate, data_dir) {
        bail!(
            "--webhook-state-dir ({}) must be a dedicated subdirectory (e.g. {}) and never \
             equal [node].data_dir ({}), because boot refuses undeclared databases in data_dir",
            raw_candidate.display(),
            data_dir.join("webhooks").display(),
            data_dir.display(),
        );
    }
    if same_directory(&candidate, identity_dir) {
        bail!(
            "--webhook-state-dir ({}) must not equal control identity directory ({})",
            raw_candidate.display(),
            identity_dir.display(),
        );
    }
    Ok(candidate)
}

#[allow(clippy::too_many_lines)]
async fn serve(opts: ServeOpts) -> Result<()> {
    let effects_io_timeout = effects_io_timeout(opts.effects_io_timeout_secs)?;
    validate_lease_timings(
        opts.node_lease_ttl_ms,
        opts.node_renew_interval_ms,
        opts.node_kill_bound_ms,
        opts.node_settlement_slack_ms,
    )?;
    let prepared_webhooks = prepare_webhook_boot(
        opts.webhook_secret_file.as_deref(),
        opts.webhook_state_dir,
        opts.github_token_file.as_deref(),
        &opts.github_api_base,
        opts.webhook_sweep_interval_secs,
    )?;
    let backup_spool_cfg = if let Some(spool_dir) = opts.backup_spool_dir {
        let cfg = kata_core::store::backup::SnapshotSpoolConfig {
            spool_dir,
            interval_secs: opts.backup_spool_interval_secs,
            retention_count: opts.backup_spool_retain,
            tier: kata_core::store::backup::SnapshotSpoolTier::Full,
        };
        cfg.validate()
            .context("validate --backup-spool-* configuration")?;
        Some(cfg)
    } else {
        None
    };
    let manager = Arc::new(
        ConfigManager::load(&opts.config_path)
            .with_context(|| format!("load config {}", opts.config_path.display()))?,
    );
    if let (Some(raw), Some(digest)) = (manager.initial_content(), manager.initial_content_digest())
    {
        kata_types::pricing::load_overrides_from_snapshot(raw, manager.path(), digest)
            .context("load [pricing] overrides from validated kata.toml snapshot")?;
    }
    let cfg = manager.get();

    // Install node-scoped policy facts (agents, ceilings, containment, egress)
    // so the check/authorization/capsule-assembly doors agree on what this
    // control plane declares.
    kata_types::containment_policy::install_node_containment_policy(cfg.containment);
    kata_types::node_profile::mark_node_installed();
    kata_types::node_profile::install_node_budget_ceilings(
        kata_types::node_profile::NodeBudgetCeilings {
            output_bytes: cfg.node.output_bytes_ceiling,
            work_delta_bytes: cfg.node.work_delta_bytes_ceiling,
            work_delta_entries: cfg.node.work_delta_entries_ceiling,
            capsule_memory_bytes: cfg.node.capsule_memory_bytes_ceiling,
            capsule_process_count: cfg.node.capsule_process_count_ceiling,
        },
    );
    kata_types::node_profile::install_node_profile_ceilings(cfg.node.profile_ceilings.clone());
    kata_types::node_profile::install_node_agents(cfg.agents.clone());
    let egress_allow = cfg
        .node
        .egress_allow
        .iter()
        .map(|spelling| {
            kata_types::execution_contract::EgressAuthority::from_authority_str(spelling)
                .with_context(|| {
                    format!("node.egress_allow entry `{spelling}` failed to parse at install")
                })
        })
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    kata_types::node_profile::install_node_egress_allow(egress_allow);

    // Verify the separate owner-only control identity directory (`IDENTITY_FORMAT = 1`)
    // BEFORE opening any durable database (ADR 0003 §2).
    let identity_dir = resolve_identity_dir_for_config(&cfg, opts.identity_dir.as_deref());
    kata_types::identity_dir::ensure_or_verify_identity_dir(&identity_dir).with_context(|| {
        format!(
            "verify control identity directory {}",
            identity_dir.display()
        )
    })?;

    // Open `<identity_dir>/admission.db` early so a restored control plane whose
    // mirror adoption is still pending fails closed BEFORE publishing a fresh
    // runtime `main-identity.json` if `--gateway-url` was omitted (ADR 0003 §2).
    let admission_registry = Arc::new(
        NodeRegistry::open(identity_dir.join("admission.db"))
            .map_err(|err| anyhow::anyhow!("open admission.db: {err}"))?,
    );
    let has_gateway_url = opts.gateway_args.has_any_route();
    if !has_gateway_url
        && admission_registry
            .is_restore_adoption_pending()
            .map_err(|err| anyhow::anyhow!("read restore_adoption_pending: {err}"))?
    {
        bail!(
            "control-plane startup refused: admission.db is pending post-restore gateway \
             mirror adoption (pass --gateway-url / KATA_GATEWAY_URL so kata-control can \
             adopt post-backup revocations from the live gateway, or re-run \
             `kata-control restore --no-gateway-mirror` to drop all admitted keys and \
             re-admit nodes manually)"
        );
    }

    // Acquire the exclusive kernel `flock(2)` on `<data_dir>/main.lock` before
    // opening any durable store. Every subsequent path derives from the
    // canonical locked directory.
    let authority_lock = kata_control::data_dir_lock::DataDirLock::acquire(
        &cfg.node.data_dir,
        Some(cfg.api.bind.clone()),
    )
    .with_context(|| {
        format!(
            "acquire exclusive control-plane authority lock for {}",
            cfg.node.data_dir.display()
        )
    })?;
    let data_dir = authority_lock.data_dir().to_path_buf();

    let webhooks_boot: Option<(Arc<kata_api::webhooks::WebhookService>, PathBuf, Duration)> =
        if let Some(prepared) = prepared_webhooks {
            let webhook_dir =
                resolve_webhook_state_dir(&data_dir, &identity_dir, prepared.state_dir_override)?;
            let has_reporter = prepared.reporter.is_some();
            let service =
                kata_api::webhooks::WebhookService::open(kata_api::webhooks::WebhookConfig {
                    state_dir: webhook_dir.clone(),
                    github_secret: Some(prepared.secret),
                    reporter: prepared.reporter,
                })
                .map_err(|err| anyhow::anyhow!("open webhook subsystem: {err}"))?;
            tracing::info!(
                webhook_state_dir = %webhook_dir.display(),
                reporter_enabled = has_reporter,
                sweep_interval_secs = prepared.sweep_interval.as_secs(),
                "webhook and cron trigger subsystem initialized"
            );
            Some((Arc::new(service), webhook_dir, prepared.sweep_interval))
        } else {
            None
        };

    // Refuse boot if any non-terminal execution retains a checked program this
    // binary cannot dispatch (same check and phrasing as `kata-control upgrade`).
    let blocking_programs =
        kata_control::admin::upgrade::execution_program_compatibility_plan(&data_dir)
            .context("inspect durable checked programs before startup")?;
    if !blocking_programs.is_empty() {
        bail!(
            "control-plane startup refused: {}",
            kata_control::admin::upgrade::blocking_programs_refusal(&blocking_programs)
        );
    }

    let key_path = opts
        .control_key_file
        .unwrap_or_else(|| identity_dir.join("control.ed25519.key"));
    let control_signing_key = load_or_create_control_key(&key_path)?;
    let control_pubkey_hex = hex::encode(control_signing_key.verifying_key().to_bytes());
    eprintln!("KATA_CONTROL_PUBKEY={control_pubkey_hex}");

    let effects_tunnel_pubkeys = parse_tunnel_pubkeys(
        &opts.effects_tunnel_public_keys,
        "--effects-tunnel-public-key",
    )?;
    let gateway_tunnel_pubkeys = parse_gateway_tunnel_pubkeys(
        &opts.gateway_tunnel_public_keys,
        "--gateway-tunnel-public-key",
    )?;
    if (!effects_tunnel_pubkeys.is_empty() || !gateway_tunnel_pubkeys.is_empty())
        && opts.node_session_listen.is_none()
    {
        bail!(
            "--effects-tunnel-public-key and --gateway-tunnel-public-key require \
             --node-session-listen (KATA_NODE_SESSION_LISTEN) to mount /internal/*-ws"
        );
    }

    // 1. Optional isolated `kata-effects` worker: direct Unix/TCP OR outbound WSS reverse tunnel.
    let effects_mode_count = usize::from(opts.effects_socket.is_some())
        + usize::from(opts.effects_addr.is_some())
        + usize::from(!effects_tunnel_pubkeys.is_empty());
    if effects_mode_count > 1 {
        bail!(
            "--effects-socket, --effects-addr, and --effects-tunnel-public-key are mutually exclusive"
        );
    }
    let mut effects_tunnel_acceptor: Option<Arc<EffectsTunnelAcceptor>> = None;
    let remote_effects: Option<Arc<RemoteEffectsClient>> =
        match (opts.effects_socket, opts.effects_addr) {
            (Some(sock), None) => {
                let mut client = RemoteEffectsClient::new(
                    EffectsEndpoint::Unix(sock.clone()),
                    control_signing_key.clone(),
                )
                .with_io_timeout(effects_io_timeout);
                if let Some(repo) = opts.effects_repo.as_deref() {
                    client = client.with_repo(repo);
                }
                let client = Arc::new(client);
                let ping_client = Arc::clone(&client);
                tokio::task::spawn_blocking(move || ping_client.ping())
                    .await
                    .context("join effects ping")?
                    .with_context(|| {
                        format!(
                            "authenticate against kata-effects unix socket {}",
                            sock.display()
                        )
                    })?;
                tracing::info!(
                    socket = %sock.display(),
                    repo = ?opts.effects_repo,
                    io_timeout_secs = opts.effects_io_timeout_secs,
                    "connected to isolated kata-effects"
                );
                Some(client)
            }
            (None, Some(addr)) => {
                let mut client = RemoteEffectsClient::new(
                    EffectsEndpoint::Tcp(addr),
                    control_signing_key.clone(),
                )
                .with_io_timeout(effects_io_timeout);
                if let Some(repo) = opts.effects_repo.as_deref() {
                    client = client.with_repo(repo);
                }
                let client = Arc::new(client);
                let ping_client = Arc::clone(&client);
                tokio::task::spawn_blocking(move || ping_client.ping())
                    .await
                    .context("join effects ping")?
                    .with_context(|| format!("authenticate against kata-effects tcp {addr}"))?;
                tracing::info!(
                    %addr,
                    repo = ?opts.effects_repo,
                    io_timeout_secs = opts.effects_io_timeout_secs,
                    "connected to isolated kata-effects"
                );
                Some(client)
            }
            (None, None) if !effects_tunnel_pubkeys.is_empty() => {
                let acceptor = EffectsTunnelAcceptor::new(EffectsTunnelAcceptorConfig {
                    control_signing_key: control_signing_key.clone(),
                    allowed_peer_pubkeys_hex: effects_tunnel_pubkeys,
                    max_auth_skew_ms: kata_effects_rpc::EFFECTS_TUNNEL_MAX_AUTH_SKEW_MS,
                    max_frame_bytes: kata_effects_rpc::EFFECTS_TUNNEL_MAX_FRAME_BYTES,
                    max_inflight: kata_effects_rpc::EFFECTS_TUNNEL_MAX_INFLIGHT,
                    on_connected: Some(Arc::new(|peer_id, _pubkey| {
                        eprintln!("KATA_EFFECTS_TUNNEL_CONNECTED={peer_id}");
                    })),
                });
                let mut client = RemoteEffectsClient::new(
                    EffectsEndpoint::Tunnel(acceptor.handle()),
                    control_signing_key.clone(),
                )
                .with_io_timeout(effects_io_timeout);
                if let Some(repo) = opts.effects_repo.as_deref() {
                    client = client.with_repo(repo);
                }
                tracing::info!(
                    repo = ?opts.effects_repo,
                    io_timeout_secs = opts.effects_io_timeout_secs,
                    "armed outbound WSS effects tunnel acceptor on /internal/effects-ws"
                );
                effects_tunnel_acceptor = Some(acceptor);
                Some(Arc::new(client))
            }
            (None, None) => None,
            (Some(_), Some(_)) => {
                bail!("specify either --effects-socket or --effects-addr, not both")
            }
        };

    // 2. Optional outbound WSS Model Gateway control-tunnel registry + route table.
    let (gateway_tunnel_registry, gateway_tunnel_connected_rx) =
        if gateway_tunnel_pubkeys.is_empty() {
            (None, None)
        } else {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<String>();
            let registry = GatewayControlTunnelRegistry::new(GatewayControlTunnelRegistryConfig {
                control_signing_key: control_signing_key.clone(),
                allowed_gateways: gateway_tunnel_pubkeys,
                max_auth_skew_ms: kata_gateway::GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS,
                max_frame_bytes: kata_gateway::GATEWAY_TUNNEL_MAX_FRAME_BYTES,
                max_inflight: kata_gateway::GATEWAY_TUNNEL_MAX_INFLIGHT,
                on_connected: Some(Arc::new(move |gateway_id, _peer_id, _pubkey| {
                    eprintln!("KATA_GATEWAY_TUNNEL_CONNECTED={gateway_id}");
                    let _ = tx.send(gateway_id);
                })),
            });
            tracing::info!(
                "armed outbound WSS gateway control tunnel acceptor on /internal/gateway-ws"
            );
            (Some(registry), Some(rx))
        };

    let gateway_routes = Arc::new(GatewayRouteTable::from_args_with_tunnels(
        &opts.gateway_args,
        gateway_tunnel_registry.as_ref(),
    )?);
    // Verify direct HTTP/HTTPS Model Gateway endpoints immediately at boot;
    // `tunnel://<gateway_id>` endpoints dial in after `--node-session-listen` binds
    // and reconcile their admission mirror & generation on connect.
    for ep in gateway_routes.direct_unique_endpoints() {
        ep.client
            .healthz()
            .await
            .map_err(|err| anyhow::anyhow!("verify model gateway at {}: {err}", ep.url))?;
        tracing::info!(
            gateway_id = %ep.gateway_id,
            gateway_url = %ep.url,
            "verified Model Gateway healthz"
        );
    }

    // 2b. Reconcile `<identity_dir>/admission.db` with every configured direct gateway's
    //     revocation mirror BEFORE accepting any node `Hello` or opening the API
    //     (ADR 0003 §2, `Restore.tla` M0 F4/F6).
    let boot_gateway_generations =
        reconcile_admission_mirror_on_boot(&admission_registry, &gateway_routes).await?;

    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);

    let supervisor = Arc::new(WorkerPoolSupervisor::new());
    let heartbeat = Arc::new(HeartbeatMonitor::new(
        Duration::from_millis(cfg.workers.heartbeat_interval_ms),
        Duration::from_millis(cfg.workers.heartbeat_grace_ms),
    ));

    let stage_cache = Arc::new(
        SqliteWorkflowStore::open(data_dir.join("stage_cache.db"))
            .context("open stage_cache.db / CAS")?
            .with_model_reuse_max_age(cfg.runtime.model_reuse_max_age_secs),
    );
    let ledger = InFlightLedger::open_at(&data_dir.join("ledger_events.db"))
        .context("open ledger_events.db")?;
    let operational = Arc::new(
        OperationalDb::open_with_cas(data_dir.join("operational.db"), stage_cache.shared_cas())
            .context("open operational.db")?,
    );
    for (gateway_id, boot_gw_gen) in boot_gateway_generations {
        let lost = operational
            .reconcile_gateway_generation(&gateway_id, boot_gw_gen)
            .with_context(|| {
                format!(
                    "reconcile persisted gateway slices for {gateway_id} against current \
                     gateway_generation"
                )
            })?;
        if lost > 0 {
            tracing::warn!(
                %gateway_id,
                gateway_generation = boot_gw_gen,
                lost_slices = lost,
                "gateway generation changed since prior control run; marked stale slices lost and froze enclosing scopes"
            );
        }
    }
    let gateway_tunnel_reconcile_task = gateway_tunnel_connected_rx.map(|mut rx| {
        let reconcile_registry = Arc::clone(&admission_registry);
        let reconcile_routes = Arc::clone(&gateway_routes);
        let reconcile_operational = Arc::clone(&operational);
        tokio::spawn(async move {
            while let Some(gw_id) = rx.recv().await {
                let Some(ep) = reconcile_routes.by_tunnel_gateway_id(&gw_id) else {
                    tracing::debug!(
                        gateway_id = %gw_id,
                        "connected gateway tunnel has no configured tunnel:// route; skipping auto-reconcile"
                    );
                    continue;
                };
                match reconcile_single_gateway_mirror(&reconcile_registry, ep, &reconcile_operational).await {
                    Ok(gw_gen) => {
                        eprintln!("KATA_GATEWAY_TUNNEL_RECONCILED={gw_id}");
                        tracing::info!(
                            gateway_id = %ep.gateway_id,
                            gateway_generation = gw_gen,
                            "reconciled admission mirror and gateway generation over outbound WSS tunnel"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            gateway_id = %ep.gateway_id,
                            error = %err,
                            "failed to reconcile admission mirror over outbound gateway WSS tunnel"
                        );
                    }
                }
            }
        })
    });

    // ADR 0003 §4: advance durable `control_incarnation` on every boot inside
    // the current `control_generation` so live nodes can `Resume` across a
    // normal restart while pre-restore nodes are refused `LeaseLapsed`.
    let control_meta = operational
        .advance_control_incarnation_on_boot()
        .context("advance durable control_plane_meta incarnation on boot")?;
    let is_restored_boot = control_meta.restored_at_ms.is_some();
    supervisor.set_control_plane_identity(
        control_meta.control_generation,
        control_meta.control_incarnation,
    );
    tracing::info!(
        control_generation = control_meta.control_generation,
        control_incarnation = control_meta.control_incarnation,
        is_restored_boot,
        "control plane durable incarnation committed"
    );
    ledger
        .bind_operational(&operational)
        .context("bind ledger to operational.db")?;
    let execution_lifecycle = ExecutionLifecycleFace::new(Arc::clone(&operational));

    let memory_store = Arc::new(
        SqliteNativeMemoryStore::open(data_dir.join("memory.db"))
            .context("open memory.db")?
            .with_compaction(
                cfg.runtime.memory_compaction_max_live_per_namespace,
                cfg.runtime.memory_compaction_write_interval,
            ),
    );

    // Bind declared `[node] environment` (Nix store closure) so every capsule
    // stage authorized by `kata-control` resolves its verified environment manifest
    // and remote nodes can fetch it over the Content Plane.
    let node_environment = match cfg.node.environment.as_ref() {
        Some(declaration) => {
            let bound = kata_core::environment::bind_node_environment(
                execution_lifecycle.db(),
                stage_cache.cas(),
                &kata_core::environment::NixStore::Daemon,
                &data_dir,
                declaration,
                kata_types::node_profile::node_platform().as_ref(),
            )
            .context("declare and promote control plane `[node] environment`")?;
            kata_types::node_profile::install_node_environment_programs(Some(
                kata_core::environment::environment_path_programs(
                    execution_lifecycle.db(),
                    stage_cache.cas(),
                    bound.environment,
                )
                .context("list bound node environment PATH programs")?,
            ));
            tracing::info!(
                environment_id = %bound.environment.0,
                platform_id = %bound.platform.0,
                label = %declaration.label,
                "control-plane node environment bound and promoted"
            );
            Some(bound)
        }
        None => None,
    };

    // Install SIGTERM/SIGINT handlers before emitting any `KATA_*_LISTENING=`
    // marker or `sd_notify(READY=1)` so an immediate signal on readiness is
    // buffered by Tokio and triggers graceful shutdown (exit 0).
    let shutdown_signals = ShutdownSignals::install()?;

    // 3. Optional Topology A local CAS Content Plane HTTP listener.
    let content_plane_task = if let Some(listen) = opts.content_plane_listen.as_deref() {
        let token = if opts.content_plane_token.is_empty() {
            kata_crypto::generate_shared_secret()
        } else {
            opts.content_plane_token
        };
        let policies = Arc::new(AttemptPolicyRegistry::new());
        let plane = Arc::new(LocalCasContentPlane::new(
            stage_cache.shared_cas(),
            Arc::clone(&policies),
        ));
        let mut cp_state =
            LocalContentServerState::new(plane, token).with_operational(Arc::clone(&operational));
        if let (Some(endpoint), Some(bucket)) = (
            opts.r2_endpoint.as_deref().filter(|s| !s.trim().is_empty()),
            opts.r2_bucket.as_deref().filter(|s| !s.trim().is_empty()),
        ) {
            if opts.r2_access_key_id.trim().is_empty()
                || opts.r2_secret_access_key.trim().is_empty()
            {
                bail!(
                    "--r2-endpoint and --r2-bucket require KATA_R2_ACCESS_KEY_ID and KATA_R2_SECRET_ACCESS_KEY"
                );
            }
            let r2 = Arc::new(
                kata_content_plane::r2::R2ContentPlane::new(
                    kata_content_plane::r2::R2Config {
                        endpoint: endpoint.to_owned(),
                        bucket: bucket.to_owned(),
                        region: opts.r2_region.clone(),
                        access_key_id: opts.r2_access_key_id.clone(),
                        secret_access_key: opts.r2_secret_access_key.clone(),
                        presign_ttl_secs: kata_content_plane::r2::DEFAULT_R2_PRESIGN_TTL_SECS,
                    },
                    Arc::clone(&policies),
                )
                .map_err(|err| anyhow::anyhow!("init R2ContentPlane for {bucket}: {err}"))?,
            );
            eprintln!("KATA_CONTENT_PLANE_R2={bucket}@{endpoint}");
            tracing::info!(
                bucket,
                endpoint,
                "attached Topology B Cloudflare R2 presign broker"
            );
            cp_state = cp_state.with_r2(r2);
        }
        let cp_state = Arc::new(cp_state);
        let cp_listener = tokio::net::TcpListener::bind(listen)
            .await
            .with_context(|| format!("bind content-plane listener on {listen}"))?;
        let cp_addr = cp_listener
            .local_addr()
            .context("read bound content-plane addr")?;
        eprintln!("KATA_CONTENT_PLANE_LISTENING={cp_addr}");
        tracing::info!(%cp_addr, "kata-control local content-plane listening");
        Some(tokio::spawn(async move {
            let _ = axum::serve(cp_listener, local_content_router(cp_state)).await;
        }))
    } else {
        None
    };

    let dispatcher_base = Dispatcher::new(
        Arc::clone(&supervisor),
        Arc::clone(&heartbeat),
        Arc::clone(&ledger),
    )
    .with_execution_lifecycle(execution_lifecycle.clone())
    .with_send_timeout(Duration::from_millis(cfg.workers.dispatch_deadline_ms))
    .with_max_concurrent_dispatches(cfg.runtime.max_concurrent_dispatches);
    let dispatcher_base = match node_environment {
        Some(bound) => dispatcher_base.with_node_environment(bound),
        None => dispatcher_base,
    };
    let escrow_returned_notify = Arc::new(tokio::sync::Notify::new());
    let control_gateway_settler: Option<Arc<ControlGatewaySliceSettler>> =
        (!gateway_routes.is_empty()).then(|| {
            Arc::new(ControlGatewaySliceSettler {
                routes: Arc::clone(&gateway_routes),
                operational: Arc::clone(&operational),
                grace: Duration::from_millis(opts.gateway_settlement_grace_ms.max(1)),
                escrow_returned_notify: Arc::clone(&escrow_returned_notify),
            })
        });
    let dispatcher_base = match control_gateway_settler.as_ref() {
        Some(settler) => dispatcher_base.with_gateway_slice_settler(
            Arc::clone(settler) as Arc<dyn kata_workflow::dispatcher::GatewaySliceSettler>
        ),
        None => dispatcher_base,
    };
    let dispatcher_base = if opts.node_session_listen.is_some() || is_restored_boot {
        dispatcher_base.with_remote_lease_hold(kata_workflow::dispatcher::RemoteLeaseConfig {
            lease_ttl_ms: opts.node_lease_ttl_ms,
            kill_bound_ms: opts.node_kill_bound_ms,
            settlement_slack_ms: opts.node_settlement_slack_ms,
            is_restored_boot,
            boottime_ns: Arc::new(kata_node_session::boottime_ns),
        })
    } else {
        dispatcher_base
    };
    let (dispatcher_base, startup_recovery_guard) =
        dispatcher_base
            .with_startup_recovery_fence()
            .context("arm startup recovery fence before sharing dispatcher")?;
    let dispatcher = Arc::new(dispatcher_base);

    // Seed admitted remote nodes from `admission.db` BEFORE `recover_in_flight_runs`
    // so deferred boot hold `W` knows each node's `(node_id, generation, incarnation)`.
    if opts.node_session_listen.is_some() {
        let seeds: Vec<kata_workflow::dispatcher::PriorRemoteNodeSeed> = admission_registry
            .list_nodes()
            .unwrap_or_default()
            .into_iter()
            .map(|n| kata_workflow::dispatcher::PriorRemoteNodeSeed {
                worker_id: SmolStr::new(format!("remote:{}:{}", n.node_name, n.node_id)),
                node_id: n.node_id,
                node_generation: n.generation,
                node_incarnation: n.current_incarnation,
            })
            .collect();
        dispatcher.seed_prior_remote_nodes(seeds);
    }

    // 4. Optional Remote Node Session WebSocket listener (outbound-dialing `kata-node`s).
    // Bound early so the port is known, but waits for `startup_recovery_dispatch`
    // before accepting connections so recovered runners are already active when
    // any `Resume` or `Hello` frame lands (ADR 0003 §4).
    let node_session_task = if let Some(listen) = opts.node_session_listen.as_deref() {
        let registry = Arc::clone(&admission_registry);
        let session_cfg = ControlSessionConfig {
            control_signing_key: control_signing_key.clone(),
            control_incarnation: control_meta.control_incarnation,
            control_generation: control_meta.control_generation,
            expected_release: kata_release_digest::RELEASE_ID.to_owned(),
            expected_executor_term_hex: None,
            lease_ttl_ms: opts.node_lease_ttl_ms,
            renew_interval_ms: opts.node_renew_interval_ms,
            kill_bound_ms: opts.node_kill_bound_ms,
            settlement_slack_ms: opts.node_settlement_slack_ms,
        };
        let authority_hook: Arc<dyn kata_node_session::SessionAuthorityHook> =
            Arc::new(ControlSessionAuthorityHook {
                operational: Arc::clone(&operational),
                cas: stage_cache.shared_cas(),
                dispatcher: Arc::clone(&dispatcher),
                gateway_enabled: !gateway_routes.is_empty(),
            });
        let node_server = Arc::new(
            RemoteNodeSessionServer::bind(listen, registry, session_cfg)
                .await
                .map_err(|err| anyhow::anyhow!("bind node-session listener on {listen}: {err}"))?
                .with_authority_hook(authority_hook),
        );
        let ws_addr = node_server.local_addr();
        eprintln!("KATA_NODE_SESSION_LISTENING={ws_addr}");
        tracing::info!(%ws_addr, "kata-control node-session WebSocket listener active");
        let accept_supervisor = Arc::clone(&supervisor);
        let accept_dispatcher = Arc::clone(&dispatcher);
        let accept_heartbeat = Arc::clone(&heartbeat);
        let source_main_id = cfg.node.id.clone();
        let effective_chunk_tokens = opts
            .gateway_slice_chunk_tokens
            .min(opts.gateway_slice_max_tokens.max(1))
            .max(1);
        let effective_chunk_cost_micros = opts.gateway_slice_chunk_cost_micros.max(1);
        let slice_minter: Option<Arc<dyn GatewaySliceMinter>> =
            control_gateway_settler.as_ref().map(|settler| {
                Arc::new(ControlGatewaySliceMinter {
                    routes: Arc::clone(&gateway_routes),
                    operational: Arc::clone(&operational),
                    cas: stage_cache.shared_cas(),
                    settler: Arc::clone(settler),
                    chunk_tokens: effective_chunk_tokens,
                    chunk_cost_micros: effective_chunk_cost_micros,
                }) as Arc<dyn GatewaySliceMinter>
            });
        let slice_refiller: Option<Arc<dyn kata_node_session::GatewaySliceRefiller>> =
            control_gateway_settler.as_ref().map(|settler| {
                Arc::new(ControlGatewaySliceRefiller {
                    routes: Arc::clone(&gateway_routes),
                    operational: Arc::clone(&operational),
                    settler: Arc::clone(settler),
                    chunk_tokens: effective_chunk_tokens,
                    chunk_cost_micros: effective_chunk_cost_micros,
                }) as Arc<dyn kata_node_session::GatewaySliceRefiller>
            });
        let effects_ws_router = effects_tunnel_acceptor
            .as_ref()
            .map(|acc| Arc::clone(acc).router());
        let gateway_ws_router = gateway_tunnel_registry
            .as_ref()
            .map(|reg| Arc::clone(reg).router());
        let accept_admission_registry = Arc::clone(&admission_registry);
        Some(tokio::spawn(async move {
            loop {
                let stream = match node_server.accept_tcp().await {
                    Ok(stream) => stream,
                    Err(err) => {
                        tracing::warn!(error = %err, "remote kata-node TCP accept error");
                        continue;
                    }
                };
                let conn_server = Arc::clone(&node_server);
                let conn_slice_minter = slice_minter.clone();
                let conn_slice_refiller = slice_refiller.clone();
                let conn_supervisor = Arc::clone(&accept_supervisor);
                let conn_dispatcher = Arc::clone(&accept_dispatcher);
                let conn_heartbeat = Arc::clone(&accept_heartbeat);
                let conn_source_main_id = source_main_id.clone();
                let conn_effects_router = effects_ws_router.clone();
                let conn_gateway_router = gateway_ws_router.clone();
                let conn_admission_registry = Arc::clone(&accept_admission_registry);
                // Spawn per-connection handshake & reconciliation so one slow
                // node handshake never stalls cluster-wide accepts or renewals.
                tokio::spawn(async move {
                    match peek_http_request_path(&stream, Duration::from_secs(5)).await {
                        PeekRoute::EffectsWs => {
                            if let Some(router) = conn_effects_router {
                                kata_effects_rpc::ws_tunnel::serve_http1_ws_connection(
                                    stream, router,
                                )
                                .await;
                            } else {
                                write_http_not_found(stream).await;
                            }
                            return;
                        }
                        PeekRoute::GatewayWs => {
                            if let Some(router) = conn_gateway_router {
                                kata_gateway::control_tunnel::serve_http1_ws_connection(
                                    stream, router,
                                )
                                .await;
                            } else {
                                write_http_not_found(stream).await;
                            }
                            return;
                        }
                        PeekRoute::Close => {
                            return;
                        }
                        PeekRoute::NodeSession => {}
                    }
                    conn_dispatcher.wait_for_startup_recovery_dispatch().await;
                    if conn_admission_registry
                        .is_restore_adoption_pending()
                        .unwrap_or(true)
                    {
                        tracing::warn!(
                            "refusing remote kata-node session while post-restore gateway mirror adoption is still pending"
                        );
                        return;
                    }
                    let connected = match conn_server.accept_or_enroll_stream(stream).await {
                        Ok(IncomingNodeStream::Session(connected)) => connected,
                        Ok(IncomingNodeStream::Enrolled(admitted)) => {
                            eprintln!(
                                "KATA_NODE_ENROLLED={}:{}",
                                admitted.node_id, admitted.node_name
                            );
                            tracing::info!(
                                node_id = %admitted.node_id,
                                node_name = %admitted.node_name,
                                slots = admitted.slots,
                                "remote kata-node enrolled via single-use join token"
                            );
                            return;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "remote kata-node handshake rejected");
                            return;
                        }
                    };
                    let lifecycle_guard = connected.lifecycle_guard;
                    if let Some(minter) = &conn_slice_minter {
                        connected.transport.set_slice_minter(Arc::clone(minter));
                    }
                    if let Some(refiller) = &conn_slice_refiller {
                        connected.transport.set_slice_refiller(Arc::clone(refiller));
                    }
                    let node_id = connected.node.node_id.clone();
                    let node_name = connected.node.node_name.clone();
                    let worker_id = SmolStr::new(format!("remote:{node_name}:{node_id}"));
                    let enrollment = Ulid::from_string(&node_id).unwrap_or_else(|_| Ulid::new());
                    let domain = WorkerEffectDomain {
                        source_main: conn_source_main_id,
                        membrane: WorkerMembraneId(enrollment),
                        enrollment,
                    };
                    let executor_term = parse_or_hash_executor_term(&connected.executor_term_hex);
                    let (isolation_cap, isolation_desc) = match connected.isolation_class {
                        kata_node_session::NodeIsolationClass::Oci => (
                            kata_workflow::dispatcher::ISOLATION_OCI_CAPABILITY,
                            "rootless-OCI",
                        ),
                        kata_node_session::NodeIsolationClass::MicroVm => (
                            kata_workflow::dispatcher::ISOLATION_MICROVM_CAPABILITY,
                            "Firecracker microVM",
                        ),
                    };
                    let containment = ClaimedContainment::Available {
                        evidence: format!(
                            "remote node {node_name} ({node_id}) attested certified {isolation_desc} containment in signed NodeHello"
                        ),
                    };
                    let node_generation = connected.node.generation;
                    let node_incarnation = connected.node.current_incarnation;
                    let mut slots_rx = connected.transport.subscribe_effective_slots();
                    let initial_slots = *slots_rx.borrow_and_update();
                    let lease_handle = connected.transport.lease_tracker_handle();
                    let transport: Arc<dyn WorkerTransport> = connected.transport;
                    let mut capabilities = vec!["agent:shell".to_owned(), isolation_cap.to_owned()];
                    if connected.build_cache_available {
                        capabilities
                            .push(kata_workflow::dispatcher::BUILD_CACHE_CAPABILITY.to_owned());
                    }
                    if connected.availability == kata_node_session::NodeAvailability::Intermittent {
                        capabilities.push(
                            kata_workflow::dispatcher::AVAILABILITY_INTERMITTENT_CAPABILITY
                                .to_owned(),
                        );
                    }
                    let recovery_peer = conn_supervisor
                        .register_worker_with_effect_domain_and_incarnation(
                            worker_id.clone(),
                            Arc::clone(&transport),
                            capabilities,
                            containment,
                            initial_slots,
                            executor_term,
                            domain,
                            node_incarnation,
                        );
                    conn_dispatcher.register_remote_node_lease(
                        worker_id.clone(),
                        node_id.clone(),
                        node_generation,
                        node_incarnation,
                        Arc::new(move |now_ns| lease_handle.lock().try_mark_lapsed(now_ns)),
                        Arc::clone(&transport),
                    );
                    if connected.is_resume {
                        let held: std::collections::HashSet<String> =
                            connected.held_attempts.into_iter().collect();
                        let intake: std::collections::HashMap<
                            String,
                            kata_workflow::dispatcher::RemoteIntakePhase,
                        > = connected
                            .prior_intake
                            .into_iter()
                            .map(|entry| {
                                let phase = match entry.state {
                                    kata_node_session::IntakeRecordState::Accepted { .. } => {
                                        kata_workflow::dispatcher::RemoteIntakePhase::Accepted
                                    }
                                    kata_node_session::IntakeRecordState::Started { .. } => {
                                        kata_workflow::dispatcher::RemoteIntakePhase::Started
                                    }
                                };
                                (entry.attempt_id, phase)
                            })
                            .collect();
                        if let Err(err) = conn_dispatcher
                            .reconcile_resumed_remote_node(
                                &worker_id,
                                node_incarnation,
                                &held,
                                &intake,
                            )
                            .await
                        {
                            tracing::warn!(
                                %worker_id,
                                error = %err,
                                "failed to reconcile resumed remote node attempts"
                            );
                        }
                        eprintln!("KATA_NODE_RESUMED={node_id}:{node_name}");
                    }
                    // Release per-node lifecycle guard only AFTER lease registration
                    // and Resume reconciliation have committed.
                    drop(lifecycle_guard);
                    eprintln!("KATA_NODE_CONNECTED={node_id}:{node_name}");
                    tracing::info!(
                        %worker_id,
                        %node_id,
                        %node_name,
                        node_generation,
                        node_incarnation,
                        is_resume = connected.is_resume,
                        availability = ?connected.availability,
                        suspend_window_ms = connected.suspend_window_ms,
                        slots = initial_slots,
                        "remote kata-node authenticated and registered in worker pool"
                    );
                    let reactor = ResultReactor::new(
                        worker_id.clone(),
                        transport,
                        Arc::clone(&conn_dispatcher),
                        Arc::clone(&conn_heartbeat),
                    )
                    .with_connection_incarnation(node_incarnation)
                    .with_lease_managed_disconnect();
                    let slots_supervisor = Arc::clone(&conn_supervisor);
                    let slots_peer = recovery_peer.clone();
                    let slots_worker_id = worker_id.clone();
                    let slots_task = tokio::spawn(async move {
                        while slots_rx.changed().await.is_ok() {
                            let updated = *slots_rx.borrow_and_update();
                            if !slots_supervisor.update_worker_slots(&slots_peer, updated) {
                                break;
                            }
                            tracing::info!(
                                worker_id = %slots_worker_id,
                                slots = updated,
                                "updated live remote kata-node effective slots"
                            );
                        }
                    });
                    reactor.run().await;
                    slots_task.abort();
                    conn_supervisor.unregister_recovery_peer(&recovery_peer);
                    eprintln!("KATA_NODE_DISCONNECTED={node_id}");
                    tracing::info!(%worker_id, %node_id, "remote kata-node unregistered");
                });
            }
        }))
    } else {
        None
    };

    let delivery_service = Arc::new(DeliveryService::new(
        Arc::clone(execution_lifecycle.db()),
        Arc::clone(&ledger),
    ));
    delivery_service
        .catch_up()
        .context("catch up delivery service")?;
    let delivery_task = {
        let svc = Arc::clone(&delivery_service);
        tokio::spawn(async move {
            svc.run().await;
        })
    };
    let bookkeeper_task = {
        let disp = Arc::clone(&dispatcher);
        tokio::spawn(async move {
            disp.run_bookkeeper().await;
        })
    };
    let deadline_sweep_task = {
        let disp = Arc::clone(&dispatcher);
        let interval = Duration::from_millis(cfg.workers.heartbeat_interval_ms.max(250));
        tokio::spawn(async move {
            disp.run_assignment_deadline_sweep(interval).await;
        })
    };
    let lease_sweep_task = if opts.node_session_listen.is_some() {
        let disp = Arc::clone(&dispatcher);
        Some(tokio::spawn(async move {
            disp.run_lease_settlement_sweep(Duration::from_millis(250))
                .await;
        }))
    } else {
        None
    };

    let deployment_facts = DeploymentFacts::from_config(
        &cfg,
        kata_types::node_profile::installed_node_environment_programs(),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    let mut executor_builder = WorkflowExecutor::new(Arc::clone(&dispatcher), supervisor)
        .with_execution_lifecycle(execution_lifecycle)
        .with_cache_store(stage_cache)
        .with_memory_store(Arc::clone(&memory_store))
        .with_deployment_facts(deployment_facts.clone())
        .with_eval_child_program(EvalChildProgram::this_executable())
        .with_work_tree_input_bounds(kata_types::tree_artifact::WorkTreeInputBounds {
            max_bytes: cfg.node.work_tree_max_bytes,
            max_entries: cfg.node.work_tree_max_entries,
        })
        .with_git_view_config(cfg.git_view.clone())
        .with_active_execution_budget(
            cfg.runtime.max_active_executions,
            cfg.runtime.max_active_execution_bytes,
        )
        .context("install active execution budget")?;
    if let Some(effects) = remote_effects {
        let provider: Arc<dyn ExecutionWorkspaceProvider> = effects.clone();
        let forge: Arc<dyn Forge> = effects;
        executor_builder = executor_builder
            .with_workspace_provider(provider)
            .with_forge(Some(forge));
    }
    let workflow_executor = Arc::new(executor_builder);
    workflow_executor.install_child_spawning();

    // Durable crash recovery behind the construction-time startup fence:
    // reconcile every non-terminal execution, settle interrupted attempts
    // cleanly as PROVEN AMBIGUOUS (never double-executing an in-flight stage),
    // activate recovered runners, and only then open dispatch and the HTTP API.
    let recovery = workflow_executor
        .recover_in_flight_runs_async(startup_recovery_guard)
        .await
        .context("recover durable in-flight executions before readiness")?;
    let reconcile = workflow_executor.reconcile_claimed_controller_applications_at_boot();
    if reconcile.scanned > 0 {
        tracing::info!(
            scanned = reconcile.scanned,
            "boot reconcile: claimed controller-application sweep completed"
        );
    }
    let startup_guard = workflow_executor
        .activate_recovered_runs(recovery)
        .context("activate recovered durable executions")?;
    startup_guard
        .release(&dispatcher)
        .context("release startup recovery fence")?;

    let mut state = AppState::with_executor(health, workflow_executor)
        .with_memory_store(memory_store)
        .with_version_info(kata_control::build_info::version_info())
        .with_deployment_facts(deployment_facts)
        .with_eval_child_program(EvalChildProgram::this_executable())
        .with_runtime_status(cfg.node.id.clone());
    if let Some(repo) = opts.effects_repo.as_deref() {
        state = state.with_repo_name(repo);
    }
    let webhook_sweeper_cfg = if let Some((service, webhook_dir, sweep_interval)) = webhooks_boot {
        state = state.with_webhooks(service);
        Some((state.clone(), webhook_dir, sweep_interval))
    } else {
        None
    };

    let listener = tokio::net::TcpListener::bind(&cfg.api.bind)
        .await
        .with_context(|| format!("bind API listener on {}", cfg.api.bind))?;
    let bound_addr = listener.local_addr().context("read bound API address")?;

    let mut api_cfg = cfg.api.clone();
    api_cfg.bind = bound_addr.to_string();
    let server = ApiServer::build(&api_cfg, state).context("build ApiServer")?;
    let mut server_task = server.spawn_on(listener);
    let webhook_sweeper_task = webhook_sweeper_cfg.map(|(sweeper_state, webhook_dir, period)| {
        eprintln!("KATA_WEBHOOKS_ENABLED={}", webhook_dir.display());
        kata_api::webhooks::spawn_sweeper(sweeper_state, period)
    });

    eprintln!("KATA_CONTROL_LISTENING={bound_addr}");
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
    let backup_spool_task = match backup_spool_cfg {
        Some(spool_cfg) => Some(
            kata_control::backup_spool::spawn_backup_spool_loop(
                data_dir.clone(),
                identity_dir.clone(),
                Arc::clone(&manager),
                spool_cfg,
            )
            .context("start continuous local backup spool loop")?,
        ),
        None => None,
    };

    tracing::info!(%bound_addr, node_id = %cfg.node.id, "kata-control listening");

    shutdown_signals.wait().await;

    let _ = kata_types::systemd_notify::notify_stopping();
    if let Some(task) = watchdog_task {
        task.abort();
    }
    if let Some(task) = webhook_sweeper_task {
        task.abort();
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
    if let Some(spool) = backup_spool_task {
        spool.shutdown(Duration::from_secs(5)).await;
    }
    let _ = server_task.finish_shutdown(Duration::from_secs(5)).await;
    if let Some(task) = content_plane_task {
        task.abort();
    }
    if let Some(acceptor) = effects_tunnel_acceptor {
        acceptor.handle().disconnect_active();
    }
    if let Some(registry) = gateway_tunnel_registry {
        registry.disconnect_all();
    }
    if let Some(task) = node_session_task {
        task.abort();
    }
    if let Some(task) = gateway_tunnel_reconcile_task {
        task.abort();
    }
    delivery_task.abort();
    bookkeeper_task.abort();
    deadline_sweep_task.abort();
    if let Some(task) = lease_sweep_task {
        task.abort();
    }
    drop(authority_lock);
    Ok(())
}

fn build_admission_mirror_sync_request(
    registry: &NodeRegistry,
) -> Result<kata_gateway_contract::AdmissionMirrorSyncRequest> {
    let (admission_seq, nodes) = registry
        .snapshot_for_mirror()
        .map_err(|err| anyhow::anyhow!("snapshot admission.db for gateway mirror: {err}"))?;
    let mut admitted_nodes = Vec::new();
    let mut revoked_nodes = Vec::new();
    for node in nodes {
        match node.state {
            kata_node_session::NodeState::Admitted => {
                admitted_nodes.push(kata_gateway_contract::MirroredAdmittedNode {
                    node_id: node.node_id,
                    node_name: node.node_name,
                    public_key_hex: node.public_key_hex,
                    slots: node.slots,
                    admitted_at_unix_ms: node.admitted_at_unix.saturating_mul(1000),
                });
            }
            kata_node_session::NodeState::Revoked => {
                revoked_nodes.push(kata_gateway_contract::MirroredRevocation {
                    node_id: node.node_id,
                    node_name: node.node_name,
                    public_key_hex: node.public_key_hex,
                    revoked_at_unix_ms: node
                        .revoked_at_unix
                        .unwrap_or(node.admitted_at_unix)
                        .saturating_mul(1000),
                    mirrored_at_unix_ms: node
                        .gateway_mirrored_at_unix
                        .unwrap_or(0)
                        .saturating_mul(1000),
                });
            }
        }
    }
    Ok(kata_gateway_contract::AdmissionMirrorSyncRequest {
        admission_seq,
        admitted_nodes,
        revoked_nodes,
    })
}

fn mirror_revocations_to_inputs(
    revoked: &[kata_gateway_contract::MirroredRevocation],
) -> Vec<kata_node_session::MirrorRevocationInput> {
    revoked
        .iter()
        .map(|r| kata_node_session::MirrorRevocationInput {
            node_id: r.node_id.clone(),
            node_name: r.node_name.clone(),
            public_key_hex: r.public_key_hex.clone(),
            revoked_at_unix: r.revoked_at_unix_ms / 1000,
        })
        .collect()
}

/// Reconcile `<identity_dir>/admission.db` against every configured Model
/// Gateway's durable admission mirror before accepting any node `Hello` or API
/// traffic (ADR 0003 §2, `Restore.tla` M0 F4/F6).
///
/// Runs in two passes across all unique endpoints: first adopts any newer
/// revocations from every gateway into `admission.db`, then pushes the merged
/// union back to every gateway and collects each gateway's independent
/// `(gateway_id, gateway_generation)`.
async fn reconcile_admission_mirror_on_boot(
    registry: &NodeRegistry,
    routes: &GatewayRouteTable,
) -> Result<Vec<(String, u64)>> {
    let pending = registry
        .is_restore_adoption_pending()
        .map_err(|err| anyhow::anyhow!("read restore_adoption_pending: {err}"))?;
    let endpoints = routes.direct_unique_endpoints();
    if endpoints.is_empty() {
        if pending && routes.is_empty() {
            bail!(
                "control-plane startup refused: admission.db is pending post-restore gateway \
                 mirror adoption (pass --gateway-url / KATA_GATEWAY_URL so kata-control can \
                 adopt post-backup revocations from the live gateway, or re-run \
                 `kata-control restore --no-gateway-mirror` to drop all admitted keys and \
                 re-admit nodes manually)"
            );
        }
        return Ok(Vec::new());
    }

    // Pass 1: adopt revocations from every configured gateway endpoint.
    let mut still_pending = pending;
    for ep in &endpoints {
        let mirror = ep.client.get_admission_mirror().await.map_err(|err| {
            anyhow::anyhow!(
                "fetch gateway admission mirror from {} on boot: {err}",
                ep.url
            )
        })?;
        let (local_seq, local_nodes) = registry
            .snapshot_for_mirror()
            .map_err(|err| anyhow::anyhow!("read local admission snapshot: {err}"))?;
        let local_revoked_keys: std::collections::BTreeSet<String> = local_nodes
            .iter()
            .filter(|n| n.state == kata_node_session::NodeState::Revoked)
            .map(|n| n.public_key_hex.to_ascii_lowercase())
            .collect();
        let mirror_has_unadopted_revocation = mirror
            .revoked_nodes
            .iter()
            .any(|r| !local_revoked_keys.contains(&r.public_key_hex.to_ascii_lowercase()));

        if still_pending || mirror.admission_seq > local_seq || mirror_has_unadopted_revocation {
            let rev_inputs = mirror_revocations_to_inputs(&mirror.revoked_nodes);
            let outcome = registry
                .adopt_gateway_mirror(mirror.admission_seq, &rev_inputs, unix_now_secs())
                .map_err(|err| {
                    anyhow::anyhow!(
                        "adopt gateway admission mirror from {} on boot: {err}",
                        ep.url
                    )
                })?;
            tracing::info!(
                gateway_id = %ep.gateway_id,
                previous_seq = outcome.previous_seq,
                adopted_seq = outcome.adopted_seq,
                added_revocations = outcome.added_revocations,
                was_pending_restore = still_pending,
                "adopted gateway admission/revocation mirror before opening node sessions"
            );
            still_pending = false;
        }
    }

    // Pass 2: push the merged admission snapshot back to every unique gateway.
    let mut generations = Vec::with_capacity(endpoints.len());
    for ep in endpoints {
        for attempt in 0..2 {
            let req = build_admission_mirror_sync_request(registry)?;
            match ep.client.sync_admission_mirror(&req).await.map_err(|err| {
                anyhow::anyhow!("sync admission mirror to gateway {} on boot: {err}", ep.url)
            })? {
                kata_gateway_contract::AdmissionMirrorSyncResponse::Accepted {
                    admission_seq,
                    gateway_generation,
                    ..
                } => {
                    tracing::info!(
                        gateway_id = %ep.gateway_id,
                        admission_seq,
                        gateway_generation,
                        "synchronized admission mirror with Model Gateway"
                    );
                    generations.push((ep.gateway_id.clone(), gateway_generation));
                    break;
                }
                kata_gateway_contract::AdmissionMirrorSyncResponse::AdmissionRolledBack {
                    mirror: newer,
                } => {
                    if attempt == 1 {
                        bail!(
                            "gateway {} admission mirror stayed ahead of control plane after \
                             adoption (mirror_seq={})",
                            ep.url,
                            newer.admission_seq
                        );
                    }
                    let rev_inputs = mirror_revocations_to_inputs(&newer.revoked_nodes);
                    let outcome = registry
                        .adopt_gateway_mirror(newer.admission_seq, &rev_inputs, unix_now_secs())
                        .map_err(|err| {
                            anyhow::anyhow!("adopt rolled-back gateway mirror: {err}")
                        })?;
                    tracing::warn!(
                        gateway_id = %ep.gateway_id,
                        previous_seq = outcome.previous_seq,
                        adopted_seq = outcome.adopted_seq,
                        added_revocations = outcome.added_revocations,
                        "gateway detected admission rollback; adopted newer revocation mirror"
                    );
                }
            }
        }
    }
    Ok(generations)
}

async fn reconcile_single_gateway_mirror(
    registry: &NodeRegistry,
    ep: &GatewayEndpoint,
    operational: &OperationalDb,
) -> Result<u64> {
    let pending = registry
        .is_restore_adoption_pending()
        .map_err(|err| anyhow::anyhow!("read restore_adoption_pending: {err}"))?;
    let mirror =
        ep.client.get_admission_mirror().await.map_err(|err| {
            anyhow::anyhow!("fetch gateway admission mirror from {}: {err}", ep.url)
        })?;
    let (local_seq, local_nodes) = registry
        .snapshot_for_mirror()
        .map_err(|err| anyhow::anyhow!("read local admission snapshot: {err}"))?;
    let local_revoked_keys: std::collections::BTreeSet<String> = local_nodes
        .iter()
        .filter(|n| n.state == kata_node_session::NodeState::Revoked)
        .map(|n| n.public_key_hex.to_ascii_lowercase())
        .collect();
    let mirror_has_unadopted_revocation = mirror
        .revoked_nodes
        .iter()
        .any(|r| !local_revoked_keys.contains(&r.public_key_hex.to_ascii_lowercase()));

    if pending || mirror.admission_seq > local_seq || mirror_has_unadopted_revocation {
        let rev_inputs = mirror_revocations_to_inputs(&mirror.revoked_nodes);
        let outcome = registry
            .adopt_gateway_mirror(mirror.admission_seq, &rev_inputs, unix_now_secs())
            .map_err(|err| {
                anyhow::anyhow!("adopt gateway admission mirror from {}: {err}", ep.url)
            })?;
        tracing::info!(
            gateway_id = %ep.gateway_id,
            previous_seq = outcome.previous_seq,
            adopted_seq = outcome.adopted_seq,
            added_revocations = outcome.added_revocations,
            was_pending_restore = pending,
            "adopted gateway admission/revocation mirror over outbound WSS tunnel"
        );
    }

    let mut gateway_generation = None;
    for attempt in 0..2 {
        let req = build_admission_mirror_sync_request(registry)?;
        match ep
            .client
            .sync_admission_mirror(&req)
            .await
            .map_err(|err| anyhow::anyhow!("sync admission mirror to gateway {}: {err}", ep.url))?
        {
            kata_gateway_contract::AdmissionMirrorSyncResponse::Accepted {
                gateway_generation: gw_gen,
                ..
            } => {
                gateway_generation = Some(gw_gen);
                break;
            }
            kata_gateway_contract::AdmissionMirrorSyncResponse::AdmissionRolledBack {
                mirror: newer,
            } => {
                if attempt == 1 {
                    bail!(
                        "gateway {} admission mirror stayed ahead of control plane after adoption (mirror_seq={})",
                        ep.url,
                        newer.admission_seq
                    );
                }
                let rev_inputs = mirror_revocations_to_inputs(&newer.revoked_nodes);
                let _ = registry
                    .adopt_gateway_mirror(newer.admission_seq, &rev_inputs, unix_now_secs())
                    .map_err(|err| anyhow::anyhow!("adopt rolled-back gateway mirror: {err}"))?;
            }
        }
    }
    let gw_gen = gateway_generation.unwrap_or(1);
    let lost = operational
        .reconcile_gateway_generation(&ep.gateway_id, gw_gen)
        .with_context(|| {
            format!(
                "reconcile persisted gateway slices for {} against gateway_generation",
                ep.gateway_id
            )
        })?;
    if lost > 0 {
        tracing::warn!(
            gateway_id = %ep.gateway_id,
            gateway_generation = gw_gen,
            lost_slices = lost,
            "tunneled gateway generation changed; marked stale slices lost and froze enclosing scopes"
        );
    }
    Ok(gw_gen)
}

fn parse_tunnel_pubkeys(
    raw: &[String],
    flag_name: &str,
) -> Result<std::collections::BTreeSet<String>> {
    let mut keys = std::collections::BTreeSet::new();
    for entry in raw {
        let trimmed = entry.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            continue;
        }
        let bytes: [u8; 32] = hex::decode(&trimmed)
            .with_context(|| format!("invalid hex in {flag_name}"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("{flag_name} key must be 32 bytes (64 hex chars)"))?;
        VerifyingKey::from_bytes(bytes).map_err(|err| {
            anyhow::anyhow!("invalid Ed25519 verifying key in {flag_name}: {err}")
        })?;
        keys.insert(trimmed);
    }
    Ok(keys)
}

fn parse_gateway_tunnel_pubkeys(
    raw: &[String],
    flag_name: &str,
) -> Result<std::collections::BTreeMap<String, String>> {
    let mut bindings = std::collections::BTreeMap::new();
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (gateway_id, pubkey_hex) = kata_gateway::parse_gateway_tunnel_key_binding(trimmed)
            .map_err(|msg| anyhow::anyhow!("{flag_name}: {msg}"))?;
        if let Some(existing) = bindings.insert(gateway_id.clone(), pubkey_hex.clone())
            && existing != pubkey_hex
        {
            bail!("{flag_name}: conflicting public keys configured for gateway_id {gateway_id:?}");
        }
    }
    Ok(bindings)
}

fn parse_gateway_tunnel_data_urls(
    raw: &[String],
) -> Result<std::collections::BTreeMap<String, String>> {
    let mut urls = std::collections::BTreeMap::new();
    for entry in raw {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_id, raw_url)) = trimmed.split_once('=') else {
            bail!(
                "--gateway-tunnel-data-url {trimmed:?} must be formatted as \
                 `<gateway_id>=<http(s)://...>`"
            );
        };
        let gateway_id = kata_gateway::validate_canonical_gateway_id(raw_id)
            .map_err(|msg| anyhow::anyhow!("--gateway-tunnel-data-url: {msg}"))?;
        let canonical = canonicalize_gateway_url(raw_url).with_context(|| {
            format!("--gateway-tunnel-data-url for gateway {gateway_id:?} has invalid URL")
        })?;
        if canonical.starts_with("tunnel://") {
            bail!(
                "--gateway-tunnel-data-url for gateway {gateway_id:?} must be a worker-reachable \
                 http:// or https:// URL, got {canonical:?}"
            );
        }
        if let Some(existing) = urls.insert(gateway_id.clone(), canonical.clone())
            && existing != canonical
        {
            bail!(
                "--gateway-tunnel-data-url: conflicting data-plane URLs for gateway_id \
                 {gateway_id:?}: {existing:?} vs {canonical:?}"
            );
        }
    }
    Ok(urls)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeekRoute {
    EffectsWs,
    GatewayWs,
    NodeSession,
    Close,
}

const PEEK_REQUEST_LINE_MAX_BYTES: usize = 4096;

async fn peek_http_request_path(stream: &tokio::net::TcpStream, timeout: Duration) -> PeekRoute {
    let mut buf = [0u8; PEEK_REQUEST_LINE_MAX_BYTES];
    let deadline = tokio::time::Instant::now() + timeout;
    let mut last_len = 0usize;
    let mut backoff = Duration::from_millis(5);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return PeekRoute::Close;
        }
        let n = match tokio::time::timeout(remaining, stream.peek(&mut buf)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => return PeekRoute::Close,
            Ok(Ok(n)) => n,
        };
        if let Some(line_end) = buf[..n].iter().position(|&b| b == b'\n') {
            let Ok(line) = std::str::from_utf8(&buf[..line_end]) else {
                return PeekRoute::Close;
            };
            let line = line.trim_end_matches('\r');
            let mut parts = line.split_whitespace();
            let Some(_method) = parts.next() else {
                return PeekRoute::Close;
            };
            let Some(target) = parts.next() else {
                return PeekRoute::Close;
            };
            let path = target.split('?').next().unwrap_or(target);
            return match path {
                kata_effects_rpc::EFFECTS_TUNNEL_PATH => PeekRoute::EffectsWs,
                kata_gateway::GATEWAY_TUNNEL_PATH => PeekRoute::GatewayWs,
                _ => PeekRoute::NodeSession,
            };
        }
        if n == buf.len() {
            // Request line exceeds 4 KiB without `\n`: refuse fail-closed.
            return PeekRoute::Close;
        }
        if n > last_len {
            last_len = n;
            backoff = Duration::from_millis(5);
        } else {
            // Partial TCP bytes already sit in the kernel receive buffer (so
            // `readable()` would return immediately); wait with bounded
            // exponential backoff up to `remaining` before re-peeking.
            let wait = backoff.min(remaining);
            tokio::time::sleep(wait).await;
            backoff = (backoff * 2).min(Duration::from_millis(250));
        }
    }
}

async fn write_http_not_found(mut stream: tokio::net::TcpStream) {
    use tokio::io::AsyncWriteExt as _;
    let _ = stream
        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await;
    let _ = stream.shutdown().await;
}

struct ShutdownSignals {
    #[cfg(unix)]
    sigterm: tokio::signal::unix::Signal,
    #[cfg(unix)]
    sigint: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    fn install() -> Result<Self> {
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

    fn serve_args(extra: &[&str]) -> std::result::Result<ServeArgs, clap::Error> {
        let argv = ["kata-control", "serve", "--config", "kata.toml"]
            .into_iter()
            .chain(extra.iter().copied());
        match Cli::try_parse_from(argv)?.command {
            Command::Serve(serve) => Ok(*serve),
            other => panic!("parsed {other:?}"),
        }
    }

    #[test]
    fn effects_io_timeout_defaults_to_the_client_default() {
        // Only meaningful when the operator has not exported the variable.
        if std::env::var_os("KATA_EFFECTS_IO_TIMEOUT_SECS").is_some() {
            return;
        }
        let args = serve_args(&[]).expect("parse");
        assert_eq!(
            args.effects_io_timeout_secs,
            kata_effects_rpc::DEFAULT_EFFECTS_IO_TIMEOUT_SECS
        );
        assert_eq!(
            effects_io_timeout(args.effects_io_timeout_secs).unwrap(),
            kata_effects_rpc::DEFAULT_EFFECTS_IO_TIMEOUT
        );
    }

    #[test]
    fn effects_io_timeout_flag_is_honoured() {
        let args = serve_args(&["--effects-io-timeout-secs", "45"]).expect("parse");
        assert_eq!(args.effects_io_timeout_secs, 45);
        assert_eq!(
            effects_io_timeout(args.effects_io_timeout_secs).unwrap(),
            Duration::from_secs(45)
        );
    }

    #[test]
    fn zero_effects_io_timeout_is_refused() {
        let args = serve_args(&["--effects-io-timeout-secs", "0"]).expect("parse");
        let err = effects_io_timeout(args.effects_io_timeout_secs).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("--effects-io-timeout-secs"), "{msg}");
        assert!(msg.contains("must be non-zero"), "{msg}");
    }

    #[test]
    fn non_numeric_effects_io_timeout_is_a_parse_error() {
        assert!(serve_args(&["--effects-io-timeout-secs", "soon"]).is_err());
    }

    #[test]
    fn lease_timing_validation_refuses_zero_and_invalid_renew_cadence() {
        assert!(validate_lease_timings(20_000, 5_000, 2_000, 3_000).is_ok());
        assert!(validate_lease_timings(0, 5_000, 2_000, 3_000).is_err());
        assert!(validate_lease_timings(5_000, 5_000, 2_000, 3_000).is_err());
        assert!(validate_lease_timings(5_000, 0, 2_000, 3_000).is_err());
        assert!(validate_lease_timings(5_000, 1_000, 0, 3_000).is_err());
        assert!(validate_lease_timings(5_000, 1_000, 2_000, 0).is_err());
    }

    #[test]
    fn backup_spool_and_r2_cli_flags_parse_cleanly() {
        let args = serve_args(&[
            "--backup-spool-dir",
            "/tmp/kata-spool",
            "--backup-spool-interval-secs",
            "60",
            "--backup-spool-retain",
            "6",
        ])
        .expect("parse serve with backup spool flags");
        assert_eq!(
            args.backup_spool_dir,
            Some(PathBuf::from("/tmp/kata-spool"))
        );
        assert_eq!(args.backup_spool_interval_secs, 60);
        assert_eq!(args.backup_spool_retain, 6);

        let ship = Cli::try_parse_from([
            "kata-control",
            "backup",
            "ship-r2",
            "--spool-dir",
            "/tmp/kata-spool",
            "--r2-endpoint",
            "https://example.r2.cloudflarestorage.com",
            "--r2-bucket",
            "kata-backups",
            "--r2-prefix",
            "prod",
            "--retain-remote",
            "12",
        ])
        .expect("parse backup ship-r2");
        assert!(matches!(
            ship.command,
            Command::Backup {
                action: Some(_),
                ..
            }
        ));

        let restore = Cli::try_parse_from([
            "kata-control",
            "restore",
            "--from-r2",
            "--snapshot-id",
            "latest",
            "--r2-endpoint",
            "https://example.r2.cloudflarestorage.com",
            "--r2-bucket",
            "kata-backups",
            "--r2-prefix",
            "prod",
            "--target",
            "/tmp/restored-data",
            "--no-gateway-mirror",
        ])
        .expect("parse restore --from-r2");
        assert!(matches!(restore.command, Command::Restore(_)));
    }

    #[test]
    fn webhook_cli_flags_parse_and_validate_fail_closed() {
        use std::os::unix::fs::PermissionsExt as _;

        let args = serve_args(&[
            "--webhook-secret-file",
            "/tmp/wh.secret",
            "--webhook-state-dir",
            "/tmp/wh-state",
            "--github-token-file",
            "/tmp/gh.token",
            "--github-api-base",
            "https://ghe.example/api/v3",
            "--webhook-sweep-interval-secs",
            "15",
        ])
        .expect("parse serve with webhook flags");
        assert_eq!(
            args.webhook_secret_file,
            Some(PathBuf::from("/tmp/wh.secret"))
        );
        assert_eq!(args.webhook_state_dir, Some(PathBuf::from("/tmp/wh-state")));
        assert_eq!(args.github_token_file, Some(PathBuf::from("/tmp/gh.token")));
        assert_eq!(args.github_api_base, "https://ghe.example/api/v3");
        assert_eq!(args.webhook_sweep_interval_secs, 15);

        // Unconfigured is cleanly disabled.
        assert!(
            prepare_webhook_boot(None, None, None, DEFAULT_GITHUB_API_BASE, 30)
                .unwrap()
                .is_none()
        );

        // Zero sweep interval refused.
        let zero_err = prepare_webhook_boot(None, None, None, DEFAULT_GITHUB_API_BASE, 0)
            .err()
            .expect("zero sweep interval refused");
        assert!(
            zero_err.to_string().contains("must be non-zero"),
            "{zero_err}"
        );

        let tmp = tempfile::tempdir().unwrap();
        let secret_file = tmp.path().join("webhook.secret");
        std::fs::write(&secret_file, "s3cret-value\n").unwrap();
        std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let token_file = tmp.path().join("github.token");
        std::fs::write(&token_file, "ghs_test_token\n").unwrap();
        std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Partial configs refused fail-closed.
        let tok_only =
            prepare_webhook_boot(None, None, Some(&token_file), DEFAULT_GITHUB_API_BASE, 30)
                .err()
                .expect("token without secret refused");
        assert!(
            tok_only.to_string().contains("--webhook-secret-file"),
            "{tok_only}"
        );

        let dir_only = prepare_webhook_boot(
            None,
            Some(tmp.path().join("webhooks")),
            None,
            DEFAULT_GITHUB_API_BASE,
            30,
        )
        .err()
        .expect("state dir without secret refused");
        assert!(
            dir_only.to_string().contains("--webhook-secret-file"),
            "{dir_only}"
        );

        let api_without_token = prepare_webhook_boot(
            Some(&secret_file),
            None,
            None,
            "https://ghe.example/api/v3",
            30,
        )
        .err()
        .expect("custom api base without token refused");
        assert!(
            api_without_token
                .to_string()
                .contains("--github-token-file"),
            "{api_without_token}"
        );

        // Loose file permissions (> 0600) refused.
        let loose_secret = tmp.path().join("loose.secret");
        std::fs::write(&loose_secret, "s3cret\n").unwrap();
        std::fs::set_permissions(&loose_secret, std::fs::Permissions::from_mode(0o644)).unwrap();
        let loose_err =
            prepare_webhook_boot(Some(&loose_secret), None, None, DEFAULT_GITHUB_API_BASE, 30)
                .err()
                .expect("0644 secret refused");
        assert!(loose_err.to_string().contains("0600"), "{loose_err}");

        // Empty secret file refused.
        let empty_secret = tmp.path().join("empty.secret");
        std::fs::write(&empty_secret, "   \n").unwrap();
        std::fs::set_permissions(&empty_secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        let empty_err =
            prepare_webhook_boot(Some(&empty_secret), None, None, DEFAULT_GITHUB_API_BASE, 30)
                .err()
                .expect("empty secret refused");
        assert!(
            empty_err.to_string().contains("must not be empty"),
            "{empty_err}"
        );

        // Symlink secret file refused.
        let link_secret = tmp.path().join("link.secret");
        std::os::unix::fs::symlink(&secret_file, &link_secret).unwrap();
        let link_err =
            prepare_webhook_boot(Some(&link_secret), None, None, DEFAULT_GITHUB_API_BASE, 30)
                .err()
                .expect("symlink secret refused");
        assert!(link_err.to_string().contains("non-symlink"), "{link_err}");

        // Valid secret + token + custom API base succeeds.
        let valid = prepare_webhook_boot(
            Some(&secret_file),
            Some(tmp.path().join("webhooks")),
            Some(&token_file),
            "http://127.0.0.1:9999",
            10,
        )
        .expect("valid webhook config succeeds")
        .expect("Some(PreparedWebhookBoot)");
        assert!(valid.reporter.is_some());
        assert_eq!(valid.sweep_interval, Duration::from_secs(10));

        // State dir == data_dir or identity_dir refused; dedicated subdir allowed.
        let data_dir = tmp.path().join("data");
        let identity_dir = tmp.path().join("identity");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&identity_dir).unwrap();
        let eq_data = resolve_webhook_state_dir(&data_dir, &identity_dir, Some(data_dir.clone()))
            .expect_err("state dir == data_dir refused");
        assert!(
            eq_data.to_string().contains("never equal [node].data_dir"),
            "{eq_data}"
        );
        let eq_ident =
            resolve_webhook_state_dir(&data_dir, &identity_dir, Some(identity_dir.clone()))
                .expect_err("state dir == identity_dir refused");
        assert!(
            eq_ident.to_string().contains("identity directory"),
            "{eq_ident}"
        );
        let default_dir =
            resolve_webhook_state_dir(&data_dir, &identity_dir, None).expect("default subdir");
        assert_eq!(default_dir, data_dir.join("webhooks"));

        // Non-existent intermediate path segments collapsing to data_dir / identity_dir.
        let ghost_data = resolve_webhook_state_dir(
            &data_dir,
            &identity_dir,
            Some(data_dir.join("nonexistent").join("..")),
        )
        .expect_err("nonexistent segment collapsing to data_dir refused");
        assert!(
            ghost_data
                .to_string()
                .contains("never equal [node].data_dir"),
            "{ghost_data}"
        );
        let ghost_ident = resolve_webhook_state_dir(
            &data_dir,
            &identity_dir,
            Some(identity_dir.join("nonexistent").join("..")),
        )
        .expect_err("nonexistent segment collapsing to identity_dir refused");
        assert!(
            ghost_ident.to_string().contains("identity directory"),
            "{ghost_ident}"
        );

        // Symlinked ancestor directory refused fail-closed.
        let symlink_ancestor = tmp.path().join("symlink-ancestor");
        std::os::unix::fs::symlink(&data_dir, &symlink_ancestor).unwrap();
        let sym_err = resolve_webhook_state_dir(
            &data_dir,
            &identity_dir,
            Some(symlink_ancestor.join("webhooks")),
        )
        .expect_err("symlinked ancestor refused");
        assert!(sym_err.to_string().contains("symlink"), "{sym_err}");

        // Non-existent ancestor with same canonical parent + identical tail matches in same_directory.
        assert!(same_directory(
            &tmp.path().join("future").join("ghost").join(".."),
            &tmp.path().join("future")
        ));
        assert!(same_directory(
            &symlink_ancestor.join("future-sub"),
            &data_dir.join("future-sub")
        ));
    }

    #[test]
    fn gateway_route_table_splits_by_login_mode_deduplicates_and_validates_oauth_secrets() {
        use std::os::unix::fs::PermissionsExt as _;

        // 1. Default fallback + api_key + oauth shorthand + specific provider override.
        let args = serve_args(&[
            "--gateway-url",
            "https://default.gw.example/",
            "--gateway-url-api-key",
            "https://cf.gw.example/",
            "--gateway-url-oauth",
            "http://100.64.0.10:8500/",
            "--gateway-url-google-oauth",
            "http://100.64.0.11:8500/",
            "--gateway-control-token",
            "cf-secret",
            "--gateway-control-token-oauth",
            "oauth-secret",
            "--gateway-oauth-no-cf-access",
        ])
        .expect("parse serve with multi-gateway flags");
        let routes = GatewayRouteTable::from_args(&args.gateway).expect("build route table");
        assert!(!routes.is_empty());
        assert_eq!(
            routes.resolve(LoginMode::ApiKey).unwrap().gateway_id,
            "https://cf.gw.example"
        );
        assert_eq!(
            routes.resolve(LoginMode::ClaudeOAuth).unwrap().gateway_id,
            "http://100.64.0.10:8500"
        );
        assert_eq!(
            routes.resolve(LoginMode::ChatGptOAuth).unwrap().gateway_id,
            "http://100.64.0.10:8500"
        );
        assert_eq!(
            routes.resolve(LoginMode::GoogleOAuth).unwrap().gateway_id,
            "http://100.64.0.11:8500"
        );
        // ClaudeOAuth and ChatGptOAuth share one endpoint; total unique = default + cf + oauth + google = 4.
        let unique_ids: Vec<&str> = routes
            .unique_endpoints()
            .into_iter()
            .map(|e| e.gateway_id.as_str())
            .collect();
        assert_eq!(
            unique_ids,
            vec![
                "https://default.gw.example",
                "https://cf.gw.example",
                "http://100.64.0.10:8500",
                "http://100.64.0.11:8500",
            ]
        );
        assert_eq!(
            routes.by_gateway_id("http://100.64.0.10:8500").unwrap().url,
            "http://100.64.0.10:8500"
        );
        assert_eq!(
            routes.by_gateway_id("").unwrap().url,
            "https://default.gw.example"
        );
        assert!(routes.by_gateway_id("http://unknown.example").is_none());

        // 2. Default-only fallback routes every LoginMode to the default endpoint.
        let default_only =
            serve_args(&["--gateway-url", "http://127.0.0.1:8500/"]).expect("parse default-only");
        let default_routes =
            GatewayRouteTable::from_args(&default_only.gateway).expect("build default routes");
        for mode in [
            LoginMode::ApiKey,
            LoginMode::ClaudeOAuth,
            LoginMode::ChatGptOAuth,
            LoginMode::GoogleOAuth,
        ] {
            assert_eq!(
                default_routes.resolve(mode).unwrap().gateway_id,
                "http://127.0.0.1:8500"
            );
        }
        assert_eq!(default_routes.unique_endpoints().len(), 1);

        // 3. Mutually exclusive OAuth token sources and loose file permissions fail closed.
        let tmp = tempfile::tempdir().unwrap();
        let oauth_tok = tmp.path().join("oauth.token");
        std::fs::write(&oauth_tok, "file-secret\n").unwrap();
        std::fs::set_permissions(&oauth_tok, std::fs::Permissions::from_mode(0o600)).unwrap();

        let both = serve_args(&[
            "--gateway-url-oauth",
            "http://127.0.0.1:8501",
            "--gateway-control-token-oauth",
            "inline-secret",
            "--gateway-control-token-oauth-file",
            oauth_tok.to_str().unwrap(),
        ])
        .expect("clap parses both before mutual-exclusion check");
        let err = GatewayRouteTable::from_args(&both.gateway)
            .err()
            .expect("mutually exclusive oauth token sources must fail");
        assert!(err.to_string().contains("mutually exclusive"), "{err}");

        std::fs::set_permissions(&oauth_tok, std::fs::Permissions::from_mode(0o644)).unwrap();
        let loose = serve_args(&[
            "--gateway-url-oauth",
            "http://127.0.0.1:8501",
            "--gateway-control-token-oauth-file",
            oauth_tok.to_str().unwrap(),
        ])
        .expect("parse loose file");
        let loose_err = GatewayRouteTable::from_args(&loose.gateway)
            .err()
            .expect("0644 oauth token file must fail closed");
        assert!(loose_err.to_string().contains("0600"), "{loose_err}");
    }

    #[test]
    fn gateway_route_table_canonicalizes_urls_rejects_malformed_and_refuses_credential_conflicts() {
        let serve_args = |extra: &[&str]| -> Result<ServeArgs> {
            let mut argv = vec!["kata-control", "serve", "--config", "/tmp/test.toml"];
            argv.extend_from_slice(extra);
            let cli = Cli::try_parse_from(argv)?;
            match cli.command {
                Command::Serve(serve) => Ok(*serve),
                _ => bail!("expected Serve"),
            }
        };

        // 1. URL canonicalization (scheme/host case, default ports, trailing slashes, IPv6).
        assert_eq!(
            canonicalize_gateway_url("HTTPS://GW.Example.COM:443///").unwrap(),
            "https://gw.example.com"
        );
        assert_eq!(
            canonicalize_gateway_url("HTTP://GW.Example.COM:80/").unwrap(),
            "http://gw.example.com"
        );
        assert_eq!(
            canonicalize_gateway_url("https://GW.Example.COM:8443/prefix/").unwrap(),
            "https://gw.example.com:8443/prefix"
        );
        assert_eq!(
            canonicalize_gateway_url("http://[::1]:8080/").unwrap(),
            "http://[::1]:8080"
        );
        assert_eq!(
            canonicalize_gateway_url("https://[::1]:443/").unwrap(),
            "https://[::1]"
        );
        assert_eq!(
            canonicalize_gateway_url("TUNNEL://Home-GW.01/").unwrap(),
            "tunnel://home-gw.01"
        );
        assert_eq!(
            canonicalize_gateway_url("tunnel://res_gw-1").unwrap(),
            "tunnel://res_gw-1"
        );

        // 2. Malformed or unsafe URLs are refused fail-closed.
        for bad in [
            "ftp://gw.example",
            "ws://gw.example:8500",
            "file:///etc/passwd",
            "gw.example:8500",
            "https://user:pass@gw.example",
            "https://user@gw.example",
            "https://gw.example?foo=bar",
            "https://gw.example#frag",
            "https://gw.example:",
            "https://",
            "tunnel://",
            "tunnel://gw:8080",
            "tunnel://user@gw",
            "tunnel://gw/extra",
            "tunnel://bad..id",
            "tunnel://-leading-dash",
        ] {
            assert!(
                canonicalize_gateway_url(bad).is_err(),
                "expected invalid gateway URL {bad:?} to be refused"
            );
        }

        // 2b. `tunnel://` route refuses without a tunnel registry OR without a
        //     `--gateway-tunnel-data-url <id>=<http(s)://...>` worker data-plane URL;
        //     with both it separates `gateway_id` (`tunnel://home-gw`) from `data_plane_url` (`http(s)://...`).
        let tunnel_only = serve_args(&[
            "--gateway-url",
            "tunnel://Home-GW",
            "--gateway-control-token",
            "tok-tun",
        ])
        .unwrap();
        assert!(
            GatewayRouteTable::from_args(&tunnel_only.gateway).is_err(),
            "tunnel:// without tunnel registry must refuse fail-closed"
        );
        let dummy_registry =
            GatewayControlTunnelRegistry::new(GatewayControlTunnelRegistryConfig {
                control_signing_key: SigningKey::from_seed([77u8; 32]),
                allowed_gateways: std::collections::BTreeMap::new(),
                max_auth_skew_ms: kata_gateway::GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS,
                max_frame_bytes: kata_gateway::GATEWAY_TUNNEL_MAX_FRAME_BYTES,
                max_inflight: kata_gateway::GATEWAY_TUNNEL_MAX_INFLIGHT,
                on_connected: None,
            });
        assert!(
            GatewayRouteTable::from_args_with_tunnels(&tunnel_only.gateway, Some(&dummy_registry))
                .is_err(),
            "tunnel:// without --gateway-tunnel-data-url must refuse fail-closed"
        );
        let bad_data_url = serve_args(&[
            "--gateway-url",
            "tunnel://Home-GW",
            "--gateway-tunnel-data-url",
            "home-gw=tunnel://other",
            "--gateway-control-token",
            "tok-tun",
        ])
        .unwrap();
        assert!(
            GatewayRouteTable::from_args_with_tunnels(&bad_data_url.gateway, Some(&dummy_registry))
                .is_err(),
            "--gateway-tunnel-data-url with tunnel:// scheme must refuse fail-closed"
        );
        let tunnel_with_data = serve_args(&[
            "--gateway-url",
            "tunnel://Home-GW",
            "--gateway-tunnel-data-url",
            "Home-GW=HTTP://100.95.154.4:18281/",
            "--gateway-control-token",
            "tok-tun",
        ])
        .unwrap();
        let tunnel_table = GatewayRouteTable::from_args_with_tunnels(
            &tunnel_with_data.gateway,
            Some(&dummy_registry),
        )
        .expect("tunnel:// route builds with registry and data-plane URL");
        let ep = tunnel_table.resolve(LoginMode::ApiKey).unwrap();
        assert!(ep.is_tunnel);
        assert_eq!(ep.gateway_id, "tunnel://home-gw");
        assert_eq!(ep.data_plane_url, "http://100.95.154.4:18281");
        assert_eq!(ep.tunnel_gateway_id.as_deref(), Some("home-gw"));
        assert!(tunnel_table.direct_unique_endpoints().is_empty());
        assert!(tunnel_table.by_tunnel_gateway_id("home-gw").is_some());

        // 3. Equivalent URLs with identical credentials collapse to one canonical gateway_id.
        let same_creds = serve_args(&[
            "--gateway-url",
            "HTTPS://GW.EXAMPLE:443/",
            "--gateway-url-api-key",
            "https://gw.example",
            "--gateway-control-token",
            "tok-shared",
        ])
        .unwrap();
        let table = GatewayRouteTable::from_args(&same_creds.gateway)
            .expect("equivalent URLs with identical credentials deduplicate");
        assert_eq!(table.unique_endpoints().len(), 1);
        assert_eq!(
            table.resolve(LoginMode::ApiKey).unwrap().gateway_id,
            "https://gw.example"
        );

        // 4. Conflicting control token on the same canonical URL refuses fail-closed.
        let conflict_tok = serve_args(&[
            "--gateway-url",
            "https://gw.example:443/",
            "--gateway-url-oauth",
            "HTTPS://GW.EXAMPLE",
            "--gateway-control-token",
            "tok-default-secret",
            "--gateway-control-token-oauth",
            "tok-oauth-secret",
        ])
        .unwrap();
        let err = GatewayRouteTable::from_args(&conflict_tok.gateway)
            .err()
            .expect("conflicting control tokens on same canonical URL must fail");
        let err_str = err.to_string();
        assert!(
            err_str.contains("conflicting gateway credentials"),
            "{err_str}"
        );
        assert!(
            !err_str.contains("tok-default-secret"),
            "must never leak token"
        );
        assert!(
            !err_str.contains("tok-oauth-secret"),
            "must never leak token"
        );

        // 5. Conflicting Cloudflare Access settings on the same canonical URL refuses fail-closed.
        let conflict_cf_oauth = serve_args(&[
            "--gateway-url",
            "https://gw.example",
            "--gateway-url-oauth",
            "https://gw.example:443/",
            "--gateway-control-token",
            "tok-shared",
            "--gateway-cf-access-client-id",
            "cf-id.access",
            "--gateway-cf-access-client-secret",
            "cf-super-secret",
            "--gateway-oauth-no-cf-access",
        ])
        .unwrap();
        let err = GatewayRouteTable::from_args(&conflict_cf_oauth.gateway)
            .err()
            .expect("conflicting CF Access settings on oauth route must fail");
        assert!(
            err.to_string().contains("conflicting gateway credentials"),
            "{err}"
        );
        assert!(
            !err.to_string().contains("cf-super-secret"),
            "must never leak CF secret"
        );

        let conflict_cf_api_key = serve_args(&[
            "--gateway-url",
            "https://gw.example",
            "--gateway-url-api-key",
            "https://gw.example/",
            "--gateway-control-token",
            "tok-shared",
            "--gateway-cf-access-client-id",
            "cf-id.access",
            "--gateway-cf-access-client-secret",
            "cf-super-secret",
            "--gateway-cf-access-only-default",
        ])
        .unwrap();
        let err = GatewayRouteTable::from_args(&conflict_cf_api_key.gateway)
            .err()
            .expect("conflicting CF Access settings on api_key route must fail");
        assert!(
            err.to_string().contains("conflicting gateway credentials"),
            "{err}"
        );
    }

    #[test]
    fn derive_gateway_budget_scopes_appends_principal_spend_cap_scope() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(OperationalDb::open(dir.path().join("operational.db")).unwrap());
        let exec_id = Ulid::new();
        let program = kata_program::execution_program::compile_starlark_execution_program(
            "s = stage(id = \"s\", agent = \"default\", prompt = \"hi\")\nworkflow(\"cap-wf\", root = [s])\n",
            "cap.star",
            &[],
        )
        .expect("compile program");
        let program_bytes = serde_json::to_vec(&program).unwrap();
        let program_record = kata_core::operational::ProgramRecord {
            program_hash: program.program_hash,
            schema_version: i64::from(program.schema_version),
            program_json: program_bytes,
        };
        let invocation = kata_core::operational::InvocationRecord {
            schema_version: 3,
            kind: kata_core::operational::InvocationKind::Workflow,
            admission_digest: kata_types::identity_algebra::AdmissionDigest(
                kata_types::primitives::ContentHash::new([0x55; 32]),
            ),
            invocation_json: br#"{"schema_version":3}"#.to_vec(),
        };
        let alice = kata_core::operational::ExecutionSubmissionPrincipal {
            submitted_by: "alice".to_owned(),
            spend_cap_micros: Some(250_000),
        };
        db.submit_execution_with_principal(exec_id, &program_record, &invocation, Some(&alice))
            .unwrap();
        db.mark_running(exec_id).unwrap();

        let scopes =
            derive_gateway_budget_scopes(&db, exec_id, Ulid::new()).expect("derive scopes");
        assert!(
            scopes.iter().any(|s| {
                s.scope_id == "principal:alice"
                    && s.token_limit.is_none()
                    && s.cost_limit_micros == Some(250_000)
            }),
            "expected principal:alice spend-cap scope in {scopes:?}"
        );

        // Subworkflow child execution must inherit parent's `principal:alice` spend cap.
        let child_id = Ulid::new();
        db.dynamic_child(
            exec_id,
            child_id,
            &program_record,
            &invocation,
            b"subworkflow-cap-bound",
        )
        .unwrap();
        let child_scopes =
            derive_gateway_budget_scopes(&db, child_id, Ulid::new()).expect("derive child scopes");
        assert!(
            child_scopes.iter().any(|s| {
                s.scope_id == "principal:alice"
                    && s.token_limit.is_none()
                    && s.cost_limit_micros == Some(250_000)
            }),
            "child execution must inherit principal:alice spend-cap scope: {child_scopes:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn control_slice_minter_and_settler_route_by_login_mode_isolate_generations_and_enforce_principal_spend_cap()
     {
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::Mutex;

        use axum::Router;
        use axum::extract::{Path as AxPath, State};
        use axum::http::HeaderMap;
        use axum::routing::post;
        use kata_gateway_contract::{
            HEADER_CF_ACCESS_CLIENT_ID, HEADER_CF_ACCESS_CLIENT_SECRET, MarkRecord, MarkTerminal,
            MarkUsage, SliceClosedResponse, SliceGrantRequest, SliceGrantResponse,
            SliceRevokeRequest,
        };
        use kata_types::execution_contract::{
            AgentTurnSpec, ArtifactId, CapsuleBudgets, CapsuleNetwork, CredentialSource,
            EnvironmentId, OccurrenceId, OccurrenceRef, OperationContractId, OperationPath,
            PlatformId, PreparedActionId, TurnCredentialRef,
        };
        use kata_workflow::dispatcher::GatewaySliceSettler as _;
        use rusqlite::{Connection, OpenFlags};

        struct MockGw {
            generation: u64,
            expected_token: String,
            expect_cf: bool,
            cost_per_slice: Option<u64>,
            next_mark_seq: u64,
            grants: Vec<SliceGrantRequest>,
            revoked: Vec<String>,
            violations: Vec<String>,
        }
        type SharedGw = Arc<Mutex<MockGw>>;

        fn check_hdrs(gw: &mut MockGw, headers: &HeaderMap, op: &str) {
            let expected_auth = format!("Bearer {}", gw.expected_token);
            let got_auth = headers.get("authorization").and_then(|v| v.to_str().ok());
            if got_auth != Some(expected_auth.as_str()) {
                gw.violations
                    .push(format!("{op}: bad auth {got_auth:?} != {expected_auth:?}"));
            }
            let cf_id = headers
                .get(HEADER_CF_ACCESS_CLIENT_ID)
                .and_then(|v| v.to_str().ok());
            let cf_sec = headers
                .get(HEADER_CF_ACCESS_CLIENT_SECRET)
                .and_then(|v| v.to_str().ok());
            if gw.expect_cf {
                if cf_id != Some("cf-id-unit") || cf_sec != Some("cf-sec-unit") {
                    gw.violations
                        .push(format!("{op}: missing/wrong CF headers id={cf_id:?}"));
                }
            } else if cf_id.is_some() || cf_sec.is_some() {
                gw.violations
                    .push(format!("{op}: unexpected CF headers id={cf_id:?}"));
            }
        }

        async fn handle_grant(
            State(gw): State<SharedGw>,
            headers: HeaderMap,
            axum::Json(req): axum::Json<SliceGrantRequest>,
        ) -> axum::Json<SliceGrantResponse> {
            let mut g = gw.lock().unwrap();
            check_hdrs(&mut g, &headers, "grant");
            let slice_id = req.slice_id.clone();
            let generation = g.generation;
            g.grants.push(req);
            axum::Json(SliceGrantResponse {
                gateway_generation: generation,
                slice_id,
                journaled_at_unix_ms: 1_700_000_000_000,
            })
        }

        async fn handle_revoke(
            State(gw): State<SharedGw>,
            headers: HeaderMap,
            AxPath(slice_id): AxPath<String>,
            axum::Json(_req): axum::Json<SliceRevokeRequest>,
        ) -> axum::Json<SliceClosedResponse> {
            let mut g = gw.lock().unwrap();
            check_hdrs(&mut g, &headers, "revoke");
            g.revoked.push(slice_id.clone());
            g.next_mark_seq += 1;
            let seq = g.next_mark_seq;
            let generation = g.generation;
            let cost = g.cost_per_slice;
            let grant = g
                .grants
                .iter()
                .find(|r| r.slice_id == slice_id)
                .cloned()
                .expect("slice granted on this gateway");
            let mark = MarkRecord {
                gateway_generation: generation,
                mark_seq: seq,
                slice_id: slice_id.clone(),
                attempt_id: grant.attempt_id,
                model: "claude-sonnet-5-5".to_owned(),
                protocol: grant.protocol,
                opened_at_unix_ms: 1_700_000_000_000,
                closed_at_unix_ms: Some(1_700_000_000_050),
                terminal: MarkTerminal::Completed {
                    usage: MarkUsage {
                        input_tokens: 100,
                        output_tokens: 50,
                        cache_read_tokens: 0,
                        cache_creation_tokens: 0,
                        cost_micros: cost,
                    },
                    delivered: true,
                },
            };
            let spent_cost = cost.unwrap_or(0);
            let unspent_cost = grant
                .grant_cost_micros
                .map_or(0, |c| c.saturating_sub(spent_cost));
            axum::Json(SliceClosedResponse {
                gateway_generation: generation,
                slice_id,
                marks: vec![mark],
                total_tokens_used: 150,
                total_cost_micros_used: spent_cost,
                unspent_tokens_returned: 0,
                unspent_cost_micros_returned: unspent_cost,
                has_unknown_usage: false,
            })
        }

        async fn spawn_gw(
            generation: u64,
            token: &str,
            expect_cf: bool,
            cost_per_slice: Option<u64>,
        ) -> (SharedGw, String, tokio::task::JoinHandle<()>) {
            let st = Arc::new(Mutex::new(MockGw {
                generation,
                expected_token: token.to_owned(),
                expect_cf,
                cost_per_slice,
                next_mark_seq: 0,
                grants: Vec::new(),
                revoked: Vec::new(),
                violations: Vec::new(),
            }));
            let app = Router::new()
                .route("/control/v1/slices", post(handle_grant))
                .route("/control/v1/slices/{slice_id}/revoke", post(handle_revoke))
                .with_state(Arc::clone(&st));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (st, url, task)
        }

        // Two concurrent gateways at DIFFERENT generations: api_key (gen 5, $0.005/slice) and oauth (gen 1).
        let (gw_api_st, gw_api_url, gw_api_task) = spawn_gw(5, "cf-tok", true, Some(5_000)).await;
        let (gw_oauth_st, gw_oauth_url, gw_oauth_task) =
            spawn_gw(1, "oauth-tok", false, None).await;

        let dir = tempfile::tempdir().unwrap();
        let oauth_tok_file = dir.path().join("oauth.tok");
        std::fs::write(&oauth_tok_file, "oauth-tok\n").unwrap();
        std::fs::set_permissions(&oauth_tok_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let args = serve_args(&[
            "--gateway-url-api-key",
            &gw_api_url,
            "--gateway-url-oauth",
            &gw_oauth_url,
            "--gateway-control-token",
            "cf-tok",
            "--gateway-control-token-oauth-file",
            oauth_tok_file.to_str().unwrap(),
            "--gateway-cf-access-client-id",
            "cf-id-unit",
            "--gateway-cf-access-client-secret",
            "cf-sec-unit",
            "--gateway-oauth-no-cf-access",
        ])
        .expect("parse multi-gateway serve args");
        let routes = Arc::new(GatewayRouteTable::from_args(&args.gateway).expect("route table"));

        let db_path = dir.path().join("operational.db");
        let db = Arc::new(OperationalDb::open(&db_path).unwrap());
        let cas = Arc::new(
            kata_core::store::CasStore::open(dir.path().join("cas.db"), dir.path().join("cas"))
                .unwrap(),
        );
        let notify = Arc::new(tokio::sync::Notify::new());
        let settler = Arc::new(ControlGatewaySliceSettler {
            routes: Arc::clone(&routes),
            operational: Arc::clone(&db),
            grace: Duration::from_secs(5),
            escrow_returned_notify: Arc::clone(&notify),
        });
        let minter = ControlGatewaySliceMinter {
            routes: Arc::clone(&routes),
            operational: Arc::clone(&db),
            cas: Arc::clone(&cas),
            settler: Arc::clone(&settler),
            chunk_tokens: 50_000,
            chunk_cost_micros: 10_000,
        };

        let node = AdmittedNode {
            node_id: "node-hybrid-1".to_owned(),
            node_name: "hybrid-1".to_owned(),
            public_key_hex: "11".repeat(32),
            slots: 4,
            state: kata_node_session::NodeState::Admitted,
            generation: 1,
            current_incarnation: 1,
            admitted_at_unix: 1_700_000_000,
            revoked_at_unix: None,
            gateway_mirrored_at_unix: None,
        };

        let seed_dispatch = |tag: u8,
                             principal: Option<(&str, Option<u64>)>,
                             cred_mode: CredentialMode|
         -> (Ulid, Ulid, DispatchFrame) {
            let exec_id = Ulid::new();
            let prog = kata_program::execution_program::compile_starlark_execution_program(
                "s = stage(id = \"s\", agent = \"default\", prompt = \"hi\")\nworkflow(\"w\", root = [s])\n",
                "w.star",
                &[],
            )
            .unwrap();
            let prog_rec = kata_core::operational::ProgramRecord {
                program_hash: prog.program_hash,
                schema_version: i64::from(prog.schema_version),
                program_json: serde_json::to_vec(&prog).unwrap(),
            };
            let inv = kata_core::operational::InvocationRecord {
                schema_version: 3,
                kind: kata_core::operational::InvocationKind::Workflow,
                admission_digest: kata_types::identity_algebra::AdmissionDigest(
                    kata_types::primitives::ContentHash::new([tag; 32]),
                ),
                invocation_json: br#"{"schema_version":3}"#.to_vec(),
            };
            let principal_rec =
                principal.map(
                    |(who, cap)| kata_core::operational::ExecutionSubmissionPrincipal {
                        submitted_by: who.to_owned(),
                        spend_cap_micros: cap,
                    },
                );
            db.submit_execution_with_principal(exec_id, &prog_rec, &inv, principal_rec.as_ref())
                .unwrap();
            db.mark_running(exec_id).unwrap();
            let attempt_id = Ulid::new();
            let spec = kata_core::operational::AttemptClaimSpec {
                stage_id: "s".to_owned(),
                run_ordinal: 0,
                worker_id: Some("node-hybrid-1".to_owned()),
                initial_state: kata_core::operational::AttemptLifecycle::Pending
                    .as_str()
                    .to_owned(),
                assignment_json: br#"{"capsule":{"stage":"s"}}"#.to_vec(),
                occurrence: kata_core::operational::OccurrenceBinding::new(
                    OccurrenceRef::new(
                        kata_types::workflow::ExecutionId(exec_id),
                        prog.program_hash,
                        OperationContractId(kata_types::primitives::ContentHash::new([tag; 32])),
                        OperationPath(vec![u32::from(tag)]),
                    ),
                    None,
                    None,
                ),
            };
            db.dispatch_attempt(
                exec_id,
                attempt_id,
                Ulid::new(),
                &spec,
                &kata_core::operational::CommandSpec {
                    command_json: br#"{"dispatch":"capsule"}"#.to_vec(),
                },
            )
            .unwrap();

            let credential = match cred_mode {
                CredentialMode::ApiKey => TurnCredentialRef {
                    mode: CredentialMode::ApiKey,
                    source: CredentialSource::EnvVar {
                        var: SmolStr::new("ANTHROPIC_API_KEY"),
                    },
                },
                CredentialMode::Subscription => TurnCredentialRef {
                    mode: CredentialMode::Subscription,
                    source: CredentialSource::KataLogin,
                },
            };
            let capsule = Capsule::new(
                OccurrenceId(kata_types::primitives::ContentHash::new([tag; 32])),
                PreparedActionId(kata_types::primitives::ContentHash::new([tag + 1; 32])),
                EnvironmentId(kata_types::primitives::ContentHash::new([tag + 2; 32])),
                PlatformId(kata_types::primitives::ContentHash::new([tag + 3; 32])),
                Vec::new(),
                CapsuleProcess::Agent(AgentTurnSpec {
                    adapter: AdapterKind::NanocodeAnthropic,
                    provider: None,
                    model: Some(SmolStr::new("claude-sonnet-5-5")),
                    reasoning_effort: None,
                    output_schema: None,
                    prompt: ArtifactId(kata_types::primitives::ContentHash::new([tag + 4; 32])),
                    credential: Some(credential),
                    env: std::collections::BTreeMap::new(),
                }),
                CapsuleNetwork::Offline,
                None,
                CapsuleBudgets {
                    wall_time_ms: 60_000,
                    output_bytes: 64 * 1024,
                    result_bytes: 64 * 1024,
                    result_entries: 64,
                    work_delta_bytes: 64 * 1024,
                    work_delta_entries: 64,
                    memory_bytes: 512 * 1024 * 1024,
                    process_count: 64,
                },
                None,
            )
            .expect("construct agent capsule");
            let cap_bytes = serde_json::to_vec(&capsule).unwrap();
            let obj = cas.put_durable(&cap_bytes).unwrap();
            let frame =
                DispatchFrame::Capsule(Box::new(kata_transport::types::CapsuleAssignment {
                    attempt_id,
                    execution_id: exec_id,
                    occurrence_id: OccurrenceId(kata_types::primitives::ContentHash::new(
                        [tag; 32],
                    )),
                    capsule: kata_transport::types::CapsuleRef {
                        id: capsule.id(),
                        object: obj.object_id(),
                        size_bytes: u64::try_from(cap_bytes.len()).unwrap(),
                    },
                    lease_epoch: 1,
                    placed_on: SmolStr::new("node-hybrid-1"),
                    command_id: Some(Ulid::new()),
                    effect_domain: Some(kata_types::identity::WorkerEffectDomain {
                        source_main: "ctrl".to_owned(),
                        membrane: kata_types::identity::WorkerMembraneId(Ulid::new()),
                        enrollment: Ulid::new(),
                    }),
                    start_deadline_ms: Some(60_000),
                    progress_visibility: kata_types::workflow::ProgressVisibility::Off,
                    trace: kata_transport::types::TraceContext::default(),
                    isolation: Some(kata_types::sandbox::IsolationClass::Oci),
                    worker_incarnation: 1,
                    control_generation: 1,
                    control_incarnation: 1,
                }));
            (exec_id, attempt_id, frame)
        };

        // 1. ApiKey execution #1 by `alice` ($0.01 cap) -> routes to mock-gw-api (gen 5), settles $0.005.
        let (_e1, att1, f1) =
            seed_dispatch(10, Some(("alice", Some(10_000))), CredentialMode::ApiKey);
        let g1 = minter
            .mint_for_dispatch(&node, &f1)
            .await
            .expect("mint api #1")
            .expect("agent gets slice");
        assert_eq!(g1.gateway_url, gw_api_url);
        assert_eq!(g1.login_mode, "api_key");
        assert!(settler.may_have_slice(att1));
        let s1 = settler.close_before_settlement(att1, true, "done").await;
        assert!(matches!(
            s1,
            kata_workflow::dispatcher::GatewaySliceCloseOutcome::Closed {
                has_unknown_usage: false,
                ..
            }
        ));

        // 2. ClaudeOAuth execution by `carol` (no USD cap) -> routes to mock-gw-oauth (gen 1),
        //    settles mark_seq=1 WITHOUT colliding with gen 5 or freezing `principal:alice`!
        let (_e2, att2, f2) =
            seed_dispatch(20, Some(("carol", None)), CredentialMode::Subscription);
        let g2 = minter
            .mint_for_dispatch(&node, &f2)
            .await
            .expect("mint oauth")
            .expect("agent gets slice");
        assert_eq!(g2.gateway_url, gw_oauth_url);
        assert_eq!(g2.login_mode, "claude_oauth");
        assert!(settler.may_have_slice(att2));
        let s2 = settler.close_before_settlement(att2, true, "done").await;
        assert!(matches!(
            s2,
            kata_workflow::dispatcher::GatewaySliceCloseOutcome::Closed {
                has_unknown_usage: false,
                ..
            }
        ));

        // 3. ApiKey execution #2 by `alice` -> routes to mock-gw-api (gen 5), settles second $0.005
        //    (cumulative $0.010 == $0.010 cap).
        let (_e3, att3, f3) =
            seed_dispatch(30, Some(("alice", Some(10_000))), CredentialMode::ApiKey);
        let g3 = minter
            .mint_for_dispatch(&node, &f3)
            .await
            .expect("mint api #2")
            .expect("agent gets slice");
        assert_eq!(g3.gateway_url, gw_api_url);
        assert!(settler.may_have_slice(att3));
        let s3 = settler.close_before_settlement(att3, true, "done").await;
        assert!(matches!(
            s3,
            kata_workflow::dispatcher::GatewaySliceCloseOutcome::Closed {
                has_unknown_usage: false,
                ..
            }
        ));

        // 4. ApiKey execution #3 by `alice` -> REFUSED fail-closed because `principal:alice` $0.010 cap is exhausted!
        let (_e4, _att4, f4) =
            seed_dispatch(40, Some(("alice", Some(10_000))), CredentialMode::ApiKey);
        let exhausted = minter
            .mint_for_dispatch(&node, &f4)
            .await
            .expect_err("principal:alice spend cap must refuse 3rd execution");
        assert!(
            exhausted.contains("principal:alice") && exhausted.contains("budget exhausted"),
            "expected principal:alice budget exhausted refusal, got: {exhausted}"
        );

        // Verify both mock gateways saw zero header violations and exact routing split.
        {
            let api_g = gw_api_st.lock().unwrap();
            assert!(api_g.violations.is_empty(), "{:?}", api_g.violations);
            assert_eq!(api_g.grants.len(), 2);
            assert_eq!(api_g.revoked.len(), 2);
            assert!(
                api_g
                    .grants
                    .iter()
                    .all(|r| r.login_mode == LoginMode::ApiKey)
            );
            assert!(api_g.grants.iter().all(|r| {
                r.scopes
                    .iter()
                    .any(|s| s.scope_id == "principal:alice" && s.max_cost_micros == Some(10_000))
            }));

            let oauth_g = gw_oauth_st.lock().unwrap();
            assert!(oauth_g.violations.is_empty(), "{:?}", oauth_g.violations);
            assert_eq!(oauth_g.grants.len(), 1);
            assert_eq!(oauth_g.revoked.len(), 1);
            assert_eq!(oauth_g.grants[0].login_mode, LoginMode::ClaudeOAuth);
        }

        // Independent read-only SQLite verification of gateway_slices, adopted_gateway_marks, and gateway_budget_scopes!
        let ro = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let mut mark_stmt = ro
            .prepare(
                "SELECT gateway_id, gateway_generation, mark_seq FROM adopted_gateway_marks \
                 ORDER BY gateway_id, mark_seq",
            )
            .unwrap();
        let marks: Vec<(String, i64, i64)> = mark_stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(marks.contains(&(gw_api_url.clone(), 5, 1)), "{marks:?}");
        assert!(marks.contains(&(gw_api_url.clone(), 5, 2)), "{marks:?}");
        assert!(marks.contains(&(gw_oauth_url.clone(), 1, 1)), "{marks:?}");

        let (cap, spent, escrowed, frozen): (Option<i64>, i64, i64, Option<String>) = ro
            .query_row(
                "SELECT cost_limit_micros, cost_spent_micros, cost_escrowed_micros, frozen_reason \
                 FROM gateway_budget_scopes WHERE scope_id = 'principal:alice'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(cap, Some(10_000));
        assert_eq!(spent, 10_000);
        assert_eq!(escrowed, 0);
        assert_eq!(frozen, None);

        gw_api_task.abort();
        gw_oauth_task.abort();
    }

    #[tokio::test]
    async fn control_gateway_slice_minter_and_settler_drive_tunneled_gateway_over_wss() {
        use kata_gateway::control_tunnel::{
            GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS, GATEWAY_TUNNEL_MAX_FRAME_BYTES,
            GATEWAY_TUNNEL_MAX_INFLIGHT, GATEWAY_TUNNEL_PATH, GatewayControlTunnelClient,
            GatewayControlTunnelClientConfig, GatewayControlTunnelRegistry,
            GatewayControlTunnelRegistryConfig,
        };
        use kata_gateway::server::UpstreamProvider;
        use kata_gateway::{
            GatewayJournal, GatewayNodeClient, GatewayServerConfig, GatewayServerState,
            gateway_control_router, gateway_data_router,
        };
        use kata_types::execution_contract::{
            AgentTurnSpec, ArtifactId, Capsule, CapsuleBudgets, CapsuleNetwork, CapsuleProcess,
            CredentialSource, EnvironmentId, OccurrenceId, OccurrenceRef, OperationContractId,
            OperationPath, PlatformId, PreparedActionId, TurnCredentialRef,
        };
        use kata_workflow::dispatcher::GatewaySliceSettler as _;
        use rusqlite::{Connection, OpenFlags};

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("operational.db");
        let db = Arc::new(OperationalDb::open(&db_path).unwrap());
        let cas = Arc::new(
            kata_core::store::CasStore::open(dir.path().join("cas.db"), dir.path().join("cas"))
                .unwrap(),
        );

        // 1. Mock Anthropic upstream for proving the minted `GatewaySliceGrant.gateway_url`
        //    actually routes a real worker `GatewayNodeClient` model call through the
        //    tunneled gateway's TCP data plane!
        let mock_upstream = axum::Router::new().route(
            "/v1/messages",
            axum::routing::post(|| async {
                axum::Json(serde_json::json!({
                    "id": "msg_tunnel_e2e",
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "text", "text": "ok"}],
                    "usage": {"input_tokens": 12, "output_tokens": 8}
                }))
            }),
        );
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let _ = axum::serve(upstream_listener, mock_upstream).await;
        });

        let mut upstreams = std::collections::HashMap::new();
        upstreams.insert(
            ModelProtocol::AnthropicMessages,
            UpstreamProvider {
                base_url: format!("http://{upstream_addr}"),
                credential: "sk-ant-test-injected-on-gateway".to_owned(),
                auth_header_name: "x-api-key".to_owned(),
                auth_header_prefix: String::new(),
            },
        );

        let gw_db = dir.path().join("gw/data/gateway.db");
        let journal =
            Arc::new(GatewayJournal::open(&gw_db, 1_700_000_000_000).expect("open GatewayJournal"));
        let gw_state = Arc::new(
            GatewayServerState::new(
                journal,
                GatewayServerConfig {
                    control_bearer_token: "tunnel-ctrl-secret".to_owned(),
                    upstreams,
                    max_auth_skew_ms: 300_000,
                },
            )
            .expect("GatewayServerState"),
        );
        // Split control vs data plane exactly like `--no-control-listen --control-url`:
        let control_router = gateway_control_router(Arc::clone(&gw_state));
        let data_router = gateway_data_router(gw_state);
        let data_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let data_addr = data_listener.local_addr().unwrap();
        let data_plane_url = format!("http://{data_addr}");
        let data_task = tokio::spawn(async move {
            let _ = axum::serve(data_listener, data_router).await;
        });

        let control_sk = kata_crypto::SigningKey::from_seed([0x71; 32]);
        let control_pub_hex = hex::encode(control_sk.verifying_key().to_bytes());
        let gw_sk = kata_crypto::SigningKey::from_seed([0x72; 32]);
        let gw_pub_hex = hex::encode(gw_sk.verifying_key().to_bytes());

        let mut allowed_gw = std::collections::BTreeMap::new();
        allowed_gw.insert("home-gw".to_owned(), gw_pub_hex);
        let registry = GatewayControlTunnelRegistry::new(GatewayControlTunnelRegistryConfig {
            control_signing_key: control_sk,
            allowed_gateways: allowed_gw,
            max_auth_skew_ms: GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS,
            max_frame_bytes: GATEWAY_TUNNEL_MAX_FRAME_BYTES,
            max_inflight: GATEWAY_TUNNEL_MAX_INFLIGHT,
            on_connected: None,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_router = Arc::clone(&registry).router();
        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, srv_router).await;
        });

        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let tunnel_client = GatewayControlTunnelClient::new(
            control_router,
            GatewayControlTunnelClientConfig {
                control_url: format!("ws://{addr}{GATEWAY_TUNNEL_PATH}"),
                control_public_key_hex: control_pub_hex,
                gateway_id: "home-gw".to_owned(),
                peer_id: "home-gw".to_owned(),
                gateway_signing_key: gw_sk,
                cf_access: None,
                max_auth_skew_ms: GATEWAY_TUNNEL_MAX_AUTH_SKEW_MS,
                max_frame_bytes: GATEWAY_TUNNEL_MAX_FRAME_BYTES,
                max_inflight: GATEWAY_TUNNEL_MAX_INFLIGHT,
                on_connected: None,
            },
        )
        .expect("GatewayControlTunnelClient");
        let client_task = tokio::spawn(async move { tunnel_client.run(stop_rx).await });
        registry
            .wait_connected("home-gw", Duration::from_secs(10))
            .await
            .expect("home-gw tunnel connected");

        let route_args = GatewayRouteArgs {
            gateway_url: Some("tunnel://home-gw".to_owned()),
            gateway_url_api_key: None,
            gateway_url_oauth: None,
            gateway_url_claude_oauth: None,
            gateway_url_chatgpt_oauth: None,
            gateway_url_google_oauth: None,
            gateway_control_token: "tunnel-ctrl-secret".to_owned(),
            gateway_control_token_oauth: None,
            gateway_control_token_oauth_file: None,
            gateway_cf_access_client_id: None,
            gateway_cf_access_client_secret: None,
            gateway_cf_access_client_secret_file: None,
            gateway_oauth_no_cf_access: false,
            gateway_cf_access_only_default: false,
            gateway_tunnel_data_urls: vec![format!("home-gw={data_plane_url}")],
        };
        let routes = Arc::new(
            GatewayRouteTable::from_args_with_tunnels(&route_args, Some(&registry)).unwrap(),
        );
        let notify = Arc::new(tokio::sync::Notify::new());
        let settler = Arc::new(ControlGatewaySliceSettler {
            routes: Arc::clone(&routes),
            operational: Arc::clone(&db),
            grace: Duration::from_secs(5),
            escrow_returned_notify: Arc::clone(&notify),
        });
        let minter = ControlGatewaySliceMinter {
            routes: Arc::clone(&routes),
            operational: Arc::clone(&db),
            cas: Arc::clone(&cas),
            settler: Arc::clone(&settler),
            chunk_tokens: 50_000,
            chunk_cost_micros: 10_000,
        };

        let node_sk = kata_crypto::SigningKey::from_seed([0x73; 32]);
        let node_pub_hex = hex::encode(node_sk.verifying_key().to_bytes());
        let node = AdmittedNode {
            node_id: "node-tun-1".to_owned(),
            node_name: "tun-1".to_owned(),
            public_key_hex: node_pub_hex.clone(),
            slots: 2,
            state: kata_node_session::NodeState::Admitted,
            generation: 1,
            current_incarnation: 1,
            admitted_at_unix: 1_700_000_000,
            revoked_at_unix: None,
            gateway_mirrored_at_unix: None,
        };

        // Sync the admitted node into the gateway's mirror over `/internal/gateway-ws`
        // so the worker's Ed25519 data-plane request is admitted by `kata-gateway`!
        routes
            .resolve(LoginMode::ApiKey)
            .unwrap()
            .client
            .sync_admission_mirror(&kata_gateway_contract::AdmissionMirrorSyncRequest {
                admission_seq: 1,
                admitted_nodes: vec![kata_gateway_contract::MirroredAdmittedNode {
                    node_id: node.node_id.clone(),
                    node_name: node.node_name.clone(),
                    public_key_hex: node_pub_hex,
                    slots: node.slots,
                    admitted_at_unix_ms: node.admitted_at_unix * 1000,
                }],
                revoked_nodes: Vec::new(),
            })
            .await
            .expect("sync admission mirror over tunnel");

        let exec_id = Ulid::new();
        let prog = kata_program::execution_program::compile_starlark_execution_program(
            "s = stage(id = \"s\", agent = \"default\", prompt = \"hi\")\nworkflow(\"w\", root = [s])\n",
            "w.star",
            &[],
        )
        .unwrap();
        db.submit_execution(
            exec_id,
            &kata_core::operational::ProgramRecord {
                program_hash: prog.program_hash,
                schema_version: i64::from(prog.schema_version),
                program_json: serde_json::to_vec(&prog).unwrap(),
            },
            &kata_core::operational::InvocationRecord {
                schema_version: 3,
                kind: kata_core::operational::InvocationKind::Workflow,
                admission_digest: kata_types::identity_algebra::AdmissionDigest(
                    kata_types::primitives::ContentHash::new([0x51; 32]),
                ),
                invocation_json: br#"{"schema_version":3}"#.to_vec(),
            },
        )
        .unwrap();
        db.mark_running(exec_id).unwrap();
        let attempt_id = Ulid::new();
        db.dispatch_attempt(
            exec_id,
            attempt_id,
            Ulid::new(),
            &kata_core::operational::AttemptClaimSpec {
                stage_id: "s".to_owned(),
                run_ordinal: 0,
                worker_id: Some("node-tun-1".to_owned()),
                initial_state: kata_core::operational::AttemptLifecycle::Pending
                    .as_str()
                    .to_owned(),
                assignment_json: br#"{"capsule":{"stage":"s"}}"#.to_vec(),
                occurrence: kata_core::operational::OccurrenceBinding::new(
                    OccurrenceRef::new(
                        kata_types::workflow::ExecutionId(exec_id),
                        prog.program_hash,
                        OperationContractId(kata_types::primitives::ContentHash::new([0x52; 32])),
                        OperationPath(vec![1]),
                    ),
                    None,
                    None,
                ),
            },
            &kata_core::operational::CommandSpec {
                command_json: br#"{"dispatch":"capsule"}"#.to_vec(),
            },
        )
        .unwrap();

        let capsule = Capsule::new(
            OccurrenceId(kata_types::primitives::ContentHash::new([0x53; 32])),
            PreparedActionId(kata_types::primitives::ContentHash::new([0x54; 32])),
            EnvironmentId(kata_types::primitives::ContentHash::new([0x55; 32])),
            PlatformId(kata_types::primitives::ContentHash::new([0x56; 32])),
            Vec::new(),
            CapsuleProcess::Agent(AgentTurnSpec {
                adapter: AdapterKind::NanocodeAnthropic,
                provider: None,
                model: Some(SmolStr::new("claude-sonnet-4")),
                reasoning_effort: None,
                output_schema: None,
                prompt: ArtifactId(kata_types::primitives::ContentHash::new([0x57; 32])),
                credential: Some(TurnCredentialRef {
                    mode: CredentialMode::ApiKey,
                    source: CredentialSource::EnvVar {
                        var: SmolStr::new("ANTHROPIC_API_KEY"),
                    },
                }),
                env: std::collections::BTreeMap::new(),
            }),
            CapsuleNetwork::Offline,
            None,
            CapsuleBudgets {
                wall_time_ms: 60_000,
                output_bytes: 64 * 1024,
                result_bytes: 64 * 1024,
                result_entries: 64,
                work_delta_bytes: 64 * 1024,
                work_delta_entries: 64,
                memory_bytes: 512 * 1024 * 1024,
                process_count: 64,
            },
            None,
        )
        .unwrap();
        let cap_bytes = serde_json::to_vec(&capsule).unwrap();
        let obj = cas.put_durable(&cap_bytes).unwrap();
        let frame = DispatchFrame::Capsule(Box::new(kata_transport::types::CapsuleAssignment {
            attempt_id,
            execution_id: exec_id,
            occurrence_id: OccurrenceId(kata_types::primitives::ContentHash::new([0x53; 32])),
            capsule: kata_transport::types::CapsuleRef {
                id: capsule.id(),
                object: obj.object_id(),
                size_bytes: u64::try_from(cap_bytes.len()).unwrap(),
            },
            lease_epoch: 1,
            placed_on: SmolStr::new("node-tun-1"),
            command_id: Some(Ulid::new()),
            effect_domain: Some(kata_types::identity::WorkerEffectDomain {
                source_main: "ctrl".to_owned(),
                membrane: kata_types::identity::WorkerMembraneId(Ulid::new()),
                enrollment: Ulid::new(),
            }),
            start_deadline_ms: Some(60_000),
            progress_visibility: kata_types::workflow::ProgressVisibility::Off,
            trace: kata_transport::types::TraceContext::default(),
            isolation: Some(kata_types::sandbox::IsolationClass::Oci),
            worker_incarnation: 1,
            control_generation: 1,
            control_incarnation: 1,
        }));

        // Mint over `/internal/gateway-ws` — `grant.gateway_url` MUST be the worker
        // HTTP(S) data-plane URL (NOT `tunnel://home-gw`)!
        let grant = minter
            .mint_for_dispatch(&node, &frame)
            .await
            .expect("mint via tunnel://home-gw")
            .expect("agent capsule gets slice");
        assert_eq!(grant.gateway_url, data_plane_url);
        assert!(
            grant.gateway_url.starts_with("http://") || grant.gateway_url.starts_with("https://"),
            "GatewaySliceGrant.gateway_url must be a valid HTTP(S) worker URL, got {}",
            grant.gateway_url
        );
        assert!(settler.may_have_slice(attempt_id));

        // Prove a real worker `GatewayNodeClient` using the minted `GatewaySliceGrant`
        // executes an authenticated Agent model request against the gateway TCP data plane!
        let node_client =
            GatewayNodeClient::new(&grant.gateway_url, node_sk).expect("GatewayNodeClient");
        let proxy_resp = node_client
            .post_model_request(
                ModelProtocol::AnthropicMessages,
                &grant.slice_id,
                &grant.attempt_id,
                node.current_incarnation,
                Some(LoginMode::ApiKey),
                &[],
                serde_json::to_vec(&serde_json::json!({
                    "model": "claude-sonnet-4",
                    "max_tokens": 16,
                    "messages": [{"role": "user", "content": "hi"}]
                }))
                .unwrap(),
            )
            .await
            .expect("worker data-plane POST via minted GatewaySliceGrant");
        assert_eq!(proxy_resp.status_code, 200);

        let gw_ro = Connection::open_with_flags(&gw_db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let closed_before: i64 = gw_ro
            .query_row(
                "SELECT closed FROM slices WHERE slice_id = ?1",
                [&grant.slice_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(closed_before, 0, "freshly minted slice must be open");

        // Settle/close over `/internal/gateway-ws` and verify via BOTH read-only DB handles!
        let settled = settler
            .close_before_settlement(attempt_id, true, "done")
            .await;
        assert!(matches!(
            settled,
            kata_workflow::dispatcher::GatewaySliceCloseOutcome::Closed {
                has_unknown_usage: false,
                ..
            }
        ));
        let closed_after: i64 = gw_ro
            .query_row(
                "SELECT closed FROM slices WHERE slice_id = ?1",
                [&grant.slice_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            closed_after, 1,
            "settled slice must be closed in gateway.db"
        );

        let op_ro =
            Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let (gw_id_in_op, status_in_op): (String, String) = op_ro
            .query_row(
                "SELECT gateway_id, status FROM gateway_slices WHERE slice_id = ?1",
                [&grant.slice_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(gw_id_in_op, "tunnel://home-gw");
        assert_eq!(status_in_op, "closed");
        let adopted_marks: i64 = op_ro
            .query_row(
                "SELECT COUNT(*) FROM adopted_gateway_marks WHERE gateway_id = 'tunnel://home-gw'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            adopted_marks, 1,
            "model call mark must be adopted under control-plane gateway_id tunnel://home-gw"
        );

        let _ = stop_tx.send(true);
        registry.disconnect_all();
        let _ = client_task.await;
        srv_task.abort();
        data_task.abort();
        upstream_task.abort();
    }

    #[tokio::test]
    async fn peek_http_request_path_routes_long_lines_and_closes_stalled_or_oversized_peers() {
        use tokio::io::AsyncWriteExt as _;

        let probe = |bytes: Vec<u8>, timeout: Duration| async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let writer = tokio::spawn(async move {
                let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
                if !bytes.is_empty() {
                    let _ = client.write_all(&bytes).await;
                }
                // Keep socket open longer than `timeout` to test slowloris stalls.
                tokio::time::sleep(timeout + Duration::from_millis(200)).await;
            });
            let (server, _) = listener.accept().await.unwrap();
            let route = peek_http_request_path(&server, timeout).await;
            writer.abort();
            route
        };

        assert_eq!(
            probe(
                b"GET /internal/effects-ws HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
                Duration::from_secs(2)
            )
            .await,
            PeekRoute::EffectsWs
        );
        assert_eq!(
            probe(
                b"GET /internal/gateway-ws?v=1 HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
                Duration::from_secs(2)
            )
            .await,
            PeekRoute::GatewayWs
        );
        assert_eq!(
            probe(
                b"GET / HTTP/1.1\r\nHost: x\r\n\r\n".to_vec(),
                Duration::from_secs(2)
            )
            .await,
            PeekRoute::NodeSession
        );
        // Request line > 512 bytes (1 KiB) still routes cleanly (no silent misroute).
        let long_query = "a".repeat(1024);
        assert_eq!(
            probe(
                format!("GET /internal/effects-ws?q={long_query} HTTP/1.1\r\n\r\n").into_bytes(),
                Duration::from_secs(2)
            )
            .await,
            PeekRoute::EffectsWs
        );
        // Request line > 4096 bytes without `\n` closes fail-closed.
        assert_eq!(
            probe(
                vec![b'A'; PEEK_REQUEST_LINE_MAX_BYTES + 64],
                Duration::from_secs(2)
            )
            .await,
            PeekRoute::Close
        );
        // 1-byte stalled slowloris peer closes fail-closed on timeout (never falls through to node_server).
        assert_eq!(
            probe(b"G".to_vec(), Duration::from_millis(120)).await,
            PeekRoute::Close
        );
    }
}
