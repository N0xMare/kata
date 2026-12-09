//! Dedicated kata worker daemon entry point.
//!
//! This subordinate-capacity process connects to the installed main and runs
//! the recv/execute/send loop. It owns no workflow authority.
//!
//! Subcommands:
//! - `kata-worker run --config <path>` — start the daemon.
//! - `kata-worker provision --main unix://<socket> --secret-file <path>` — write a
//!   `WorkerNodeConfig` + credential file.
//! - `kata-worker version` — print the binary version.

// The workspace `deny(unsafe_code)` applies, and NOT a crate-level
// `#![forbid(unsafe_code)]`: `forbid` cannot be relaxed below it (E0453), and
// putting back a launch value `.env` replaced writes the process environment,
// which is `unsafe`. `restore_launch_values` is the one item carrying
// `#[allow(unsafe_code)]`, with its SAFETY argument.

mod login;
mod syscall_probe;

use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::str::FromStr as _;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use kata_types::identity::WorkerResource;
use kata_types::operator_dotenv_enabled;
use kata_types::youki_pin::YoukiPin;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

// `pidfile` lives in the `kata_worker_bin` library crate
// (`src/lib.rs`) so integration tests under `tests/` can reach it;
// binaries themselves are not testable from `tests/`. Importing
// via the library keeps the binary entry point and the test
// surface in sync — there is no second copy of the module here.
use kata_worker_bin::pidfile::PidFile;

#[derive(Debug, Parser)]
#[command(name = "kata-worker", version, about = "Dedicated kata worker daemon")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the worker daemon and connect to the configured main.
    Run {
        /// Path to the `WorkerNodeConfig` TOML file.
        #[arg(long)]
        config: PathBuf,
    },
    /// Provision local-worker files for `kata-worker run`.
    Provision {
        /// Installed-main local socket (`unix:///path/to/socket`).
        #[arg(long)]
        main: String,
        /// Owner-only file containing the installed main's local enrollment
        /// secret. Raw secrets are never accepted through argv.
        #[arg(long)]
        secret_file: PathBuf,
        /// Output config path. Defaults to `~/.kata/worker.toml`.
        #[arg(long)]
        out: Option<PathBuf>,
        /// The installed main's data directory — its `operational.db`,
        /// `cas.db` and `cas/` planes. Required: the provisioned worker admits
        /// the `oci` capsule arm, whose route resolves a capsule's environment
        /// and input trees through the main's planes read-only
        /// (`worker_main_data_dir_undeclared` refuses a worker started
        /// without it).
        #[arg(long)]
        main_data_dir: PathBuf,
        /// Capability the provisioned worker should advertise. Repeat
        /// once per capability. The worker advertises exactly these, plus
        /// `agent:shell`, which every capsule worker serves. The main's
        /// worker inventory shows them; nothing is routed or gated on an
        /// `agent_backend=<label>`: capsule placement demands no agent
        /// label, and the agent a capsule runs is the main's
        /// `[agents.<label>]` declaration.
        ///
        /// Accepted forms (parsed by
        /// [`WorkerResource::from_str`]):
        ///
        /// - `shell`
        /// - `network`
        /// - `agent_backend=<label>`  (harness)
        /// - `disk=<u32>`
        /// - `gpu=<u32>`
        /// - `custom=<string>`
        #[arg(
            long = "capability",
            value_parser = WorkerResource::from_str,
            action = clap::ArgAction::Append,
        )]
        capability: Vec<WorkerResource>,
    },
    /// Generate an owner-only Ed25519 node identity keypair (`node.ed25519.key`
    /// and `node.ed25519.pub`) in `out_dir` and print the lowercase hex verifying key.
    Keygen {
        /// Directory in which to create `node.ed25519.key` (0600) and `node.ed25519.pub`.
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Enroll this remote execution node with `kata-control` in a single command
    /// using a signed join token from `kata-control node join-token`.
    Join(Box<kata_worker_bin::join::JoinArgs>),
    /// Connect outbound over WebSocket to `kata-control --node-session-listen`
    /// (zero inbound ports on this host; certifies rootless OCI before dialing).
    Connect(Box<ConnectArgs>),
    /// Provision and manage this node's by-hash external OCI provider store.
    Sandbox {
        #[command(subcommand)]
        cmd: SandboxCmd,
    },
    /// Host-level rootless OCI setup commands for this worker node.
    Host {
        #[command(subcommand)]
        cmd: HostCmd,
    },
    /// Run containment certification on this host (`--isolation oci` for pinned `youki`,
    /// or `--isolation microvm` for `/dev/kvm` + pinned Firecracker/kernel/init) and exit
    /// non-zero on refusal.
    Certify {
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Isolation backend to certify (`oci` or `microvm`).
        #[arg(long, value_enum, default_value_t = IsolationClassArg::Oci)]
        isolation: IsolationClassArg,
        /// Optional path to static musl `kata-vm-init` (for `--isolation microvm`).
        #[arg(long, env = "KATA_FIRECRACKER_INIT_BIN")]
        firecracker_init_bin: Option<PathBuf>,
    },
    /// Inspect or certify this build's and host's execution providers (`list`, `inspect`, `certify`).
    ExecutionProvider {
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text, global = true)]
        format: OutputFormat,
        #[command(subcommand)]
        cmd: ExecutionProviderCmd,
    },
    /// Manage Firecracker Nix-closure EROFS toolchain images (`inspect`, `publish` to R2 or local CAS).
    Env {
        #[command(subcommand)]
        cmd: EnvCmd,
    },
    /// Manage kata's own embedded-harness logins in `~/.config/kata/logins/`.
    Login {
        #[command(subcommand)]
        cmd: login::LoginCmd,
    },
    /// Remove kata's stored login for a provider from `~/.config/kata/logins/`.
    Logout {
        #[arg(value_enum)]
        provider: login::LoginProviderArg,
    },
    /// Print the binary version and exit.
    Version,
    /// Hidden seccomp/userns floor self-probe used by `sandbox_seccomp_tests`.
    #[command(name = "__syscall-probe", hide = true)]
    SyscallProbe {
        #[arg(long)]
        unshare_userns: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum IsolationClassArg {
    Oci,
    Microvm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum AvailabilityArg {
    AlwaysOn,
    Intermittent,
}

fn resolve_availability_config(
    availability: AvailabilityArg,
    suspend_window_secs: Option<u64>,
) -> Result<(kata_node_session::NodeAvailability, std::time::Duration)> {
    const MAX_SUSPEND_WINDOW_SECS: u64 = kata_node_session::MAX_SUSPEND_WINDOW_MS / 1_000;
    match availability {
        AvailabilityArg::AlwaysOn => {
            let secs = suspend_window_secs.unwrap_or(0);
            if secs > 0 {
                bail!(
                    "invalid_availability: --availability always-on refuses \
                     --suspend-window-secs > 0 (got {secs}); set --availability intermittent or \
                     omit --suspend-window-secs"
                );
            }
            Ok((
                kata_node_session::NodeAvailability::AlwaysOn,
                std::time::Duration::ZERO,
            ))
        }
        AvailabilityArg::Intermittent => {
            let secs = suspend_window_secs
                .unwrap_or(kata_node_session::DEFAULT_INTERMITTENT_SUSPEND_WINDOW_SECS);
            if secs == 0 || secs > MAX_SUSPEND_WINDOW_SECS {
                bail!(
                    "invalid_availability: --availability intermittent requires \
                     --suspend-window-secs in 1..={MAX_SUSPEND_WINDOW_SECS} (got {secs})"
                );
            }
            Ok((
                kata_node_session::NodeAvailability::Intermittent,
                std::time::Duration::from_secs(secs),
            ))
        }
    }
}

impl From<IsolationClassArg> for kata_types::sandbox::IsolationClass {
    fn from(value: IsolationClassArg) -> Self {
        match value {
            IsolationClassArg::Oci => Self::Oci,
            IsolationClassArg::Microvm => Self::MicroVm,
        }
    }
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
struct ConnectArgs {
    /// Outbound WebSocket URL of `kata-control` (`ws://...` or `wss://...`).
    #[arg(long, env = "KATA_CONTROL_URL")]
    control_url: String,
    /// Pinned Ed25519 verifying key of `kata-control` (64 hex chars or `.pub` path).
    #[arg(long, env = "KATA_CONTROL_PUBKEY")]
    control_pubkey: String,
    /// Owner-only state directory holding `intake_journal.db`, `generation.txt`, and `incarnation.txt`.
    #[arg(long, env = "KATA_STATE_DIR")]
    state_dir: PathBuf,
    /// Separate owner-only (`0700`) identity directory holding `IDENTITY_FORMAT`
    /// and `node.ed25519.{key,pub}` (ADR 0003 §2). Defaults to the sibling
    /// identity directory next to `--state-dir`.
    #[arg(long, env = "KATA_NODE_IDENTITY_DIR")]
    identity_dir: Option<PathBuf>,
    /// Optional path to the node's Ed25519 key file (defaults to `<identity_dir>/node.ed25519.key`).
    #[arg(long, env = "KATA_NODE_KEY_FILE")]
    node_key_file: Option<PathBuf>,
    /// Main/shared data directory whose `cas.db`/`operational.db` planes the capsule route uses.
    /// Optional when `--content-plane-url` is provided (zero shared filesystem).
    #[arg(long, env = "KATA_MAIN_DATA_DIR")]
    main_data_dir: Option<PathBuf>,
    /// Remote Content Plane base URL (`kata-control --content-plane-listen`), enabling
    /// zero-shared-filesystem execution across hosts.
    #[arg(long, env = "KATA_CONTENT_PLANE_URL")]
    content_plane_url: Option<String>,
    /// Bearer token authenticating requests to `--content-plane-url`.
    #[arg(long, env = "KATA_CONTENT_PLANE_TOKEN", default_value = "")]
    content_plane_token: String,
    /// Concurrent stage execution slots advertised to `kata-control`.
    #[arg(long, env = "KATA_NODE_SLOTS", default_value_t = 2)]
    slots: u32,
    /// Heartbeat period in milliseconds sent over the WebSocket session.
    #[arg(long, default_value_t = 1000)]
    heartbeat_ms: u64,
    /// Isolation backend this worker node certifies, executes, and advertises (`oci` or `microvm`, ADR 0006).
    #[arg(
        long,
        env = "KATA_ISOLATION_CLASS",
        value_enum,
        default_value_t = IsolationClassArg::Oci
    )]
    isolation: IsolationClassArg,
    /// Availability class advertised to `kata-control` (`always-on` or `intermittent`, ADR 0008).
    #[arg(
        long,
        env = "KATA_NODE_AVAILABILITY",
        value_enum,
        default_value_t = AvailabilityArg::AlwaysOn
    )]
    availability: AvailabilityArg,
    /// Bounded `CLOCK_BOOTTIME` suspend window in seconds for `--availability intermittent`
    /// (default `1800` when `intermittent`, `0` when `always-on`; max `86400`, ADR 0008).
    #[arg(long, env = "KATA_NODE_SUSPEND_WINDOW_SECS")]
    suspend_window_secs: Option<u64>,
    /// Optional path to `kata-provider-firecracker` (for `--isolation microvm`).
    #[arg(long, env = "KATA_FIRECRACKER_PROVIDER_BIN")]
    firecracker_provider_bin: Option<PathBuf>,
    /// Optional path to static musl `kata-vm-init` (for `--isolation microvm`).
    #[arg(long, env = "KATA_FIRECRACKER_INIT_BIN")]
    firecracker_init_bin: Option<PathBuf>,
    /// Optional path to static musl `kata-toolhost` (for `--isolation microvm` agent turns).
    #[arg(long, env = "KATA_FIRECRACKER_TOOLHOST_BIN")]
    firecracker_toolhost_bin: Option<PathBuf>,
    /// Optional path to static musl `kata-harness` (for `--isolation microvm` agent turns, ADR 0003 S4).
    #[arg(long, env = "KATA_FIRECRACKER_HARNESS_BIN")]
    firecracker_harness_bin: Option<PathBuf>,
    /// Optional path to a `nix/mk-erofs-env.nix` `manifest.json` (or build output dir)
    /// providing a prebuilt or R2-cached read-only `/nix/store` EROFS image (`/dev/vdb`).
    #[arg(long, env = "KATA_FIRECRACKER_ENV_MANIFEST")]
    firecracker_env_manifest: Option<PathBuf>,
    /// Optional explicit local `env.erofs` image path paired with `--firecracker-env-manifest`.
    #[arg(long, env = "KATA_FIRECRACKER_ENV_EROFS")]
    firecracker_env_erofs: Option<PathBuf>,
    /// Optional NVMe directory override caching Firecracker runtime & environment EROFS images.
    #[arg(long, env = "KATA_FIRECRACKER_CACHE_DIR")]
    firecracker_cache_dir: Option<PathBuf>,
    /// Optional absolute path to the Firecracker `jailer` binary (`--mode system` KVM nodes only).
    #[arg(long, env = "KATA_FIRECRACKER_JAILER_BIN")]
    firecracker_jailer_bin: Option<PathBuf>,
    /// Unprivileged UID `jailer` drops to before execing `firecracker` (non-zero; required with `--firecracker-jailer-bin`).
    #[arg(long, env = "KATA_FIRECRACKER_JAILER_UID")]
    firecracker_jailer_uid: Option<u32>,
    /// Unprivileged GID `jailer` drops to before execing `firecracker` (non-zero; required with `--firecracker-jailer-bin`).
    #[arg(long, env = "KATA_FIRECRACKER_JAILER_GID")]
    firecracker_jailer_gid: Option<u32>,
    /// Absolute chroot base directory hosting per-VM Firecracker jails (required with `--firecracker-jailer-bin`).
    #[arg(long, env = "KATA_FIRECRACKER_JAILER_CHROOT_BASE")]
    firecracker_jailer_chroot_base: Option<PathBuf>,
    /// Optional absolute network namespace path passed to `jailer --netns`.
    #[arg(long, env = "KATA_FIRECRACKER_JAILER_NETNS")]
    firecracker_jailer_netns: Option<PathBuf>,
    /// Whether to pass `--new-pid-ns` to Firecracker `jailer` (default `true`).
    #[arg(long, env = "KATA_FIRECRACKER_JAILER_NEW_PID_NS", default_value_t = true, action = clap::ArgAction::Set)]
    firecracker_jailer_new_pid_ns: bool,
    /// Optional cgroup version passed to `jailer --cgroup-version` (`1` or `2`).
    #[arg(long, env = "KATA_FIRECRACKER_JAILER_CGROUP_VERSION")]
    firecracker_jailer_cgroup_version: Option<String>,
    /// Optional Cloudflare R2 S3 endpoint (`https://<account_id>.r2.cloudflarestorage.com`)
    /// for fetching Firecracker `env.erofs` images by SHA-256 into the local NVMe cache.
    #[arg(long, env = "R2_ENDPOINT")]
    r2_endpoint: Option<String>,
    /// Optional Cloudflare R2 bucket name paired with `--r2-endpoint`.
    #[arg(long, env = "R2_BUCKET")]
    r2_bucket: Option<String>,
    /// Cloudflare R2 SigV4 region (default: `auto`).
    #[arg(long, env = "R2_REGION", default_value = "auto")]
    r2_region: String,
    /// Maximum local NVMe EROFS cache size in bytes (default: 8 GiB).
    #[arg(long, env = "KATA_NODE_CACHE_BYTES", default_value_t = 8 * 1024 * 1024 * 1024)]
    node_cache_bytes: u64,
    /// Optional Cloudflare Access Service Token client ID (`CF-Access-Client-Id`)
    /// attached when dialing `ControlDO` behind Cloudflare Access Service Auth.
    #[arg(long, env = "KATA_CONTROL_CF_ACCESS_CLIENT_ID")]
    control_cf_access_client_id: Option<String>,
    /// Optional owner-only (`0600`) file holding `CF-Access-Client-Id` for dialing
    /// `ControlDO` behind Cloudflare Access Service Auth.
    #[arg(long, env = "KATA_CONTROL_CF_ACCESS_CLIENT_ID_FILE")]
    control_cf_access_client_id_file: Option<PathBuf>,
    /// Optional owner-only (`0600`) file holding `CF-Access-Client-Secret` for dialing
    /// `ControlDO` behind Cloudflare Access Service Auth.
    #[arg(long, env = "KATA_CONTROL_CF_ACCESS_CLIENT_SECRET_FILE")]
    control_cf_access_client_secret_file: Option<PathBuf>,
    /// Optional Cloudflare Access Service Token client ID (`CF-Access-Client-Id`)
    /// attached when calling a Model Gateway behind Cloudflare Access Service Auth.
    #[arg(long, env = "KATA_GATEWAY_CF_ACCESS_CLIENT_ID")]
    gateway_cf_access_client_id: Option<String>,
    /// Optional owner-only (`0600`) file holding the Cloudflare Access Service Token
    /// client secret (`CF-Access-Client-Secret`). Execution nodes never take inline secrets.
    #[arg(long, env = "KATA_GATEWAY_CF_ACCESS_CLIENT_SECRET_FILE")]
    gateway_cf_access_client_secret_file: Option<PathBuf>,
    /// Optional Model Gateway base URL(s) (`http://...`, `https://...`, `ws://...`, or `wss://...`).
    /// Repeatable or comma-separated for hybrid multi-gateway topologies (e.g. Cloudflare
    /// `GatewayDO` + residential Linux `kata-gateway`). Enforces strict zero-credential Model
    /// Gateway posture on this node: refuses to read any local provider API key or login file
    /// from disk or env, and refuses slices targeting any unlisted gateway URL.
    #[arg(long, env = "KATA_GATEWAY_URL", value_delimiter = ',')]
    gateway_url: Vec<String>,
    /// Enable digest-pinned Firecracker microVM warm snapshots for sub-15 ms KVM clone restores
    /// (`--isolation microvm` direct unprivileged mode only; ADR 0006 §7).
    #[arg(
        long,
        env = "KATA_FIRECRACKER_WARM_SNAPSHOTS",
        default_value_t = false,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    firecracker_warm_snapshots: bool,
    /// Optional directory override storing Firecracker warm snapshots
    /// (defaults to `<state_dir>/fc-snapshots`; requires `--firecracker-warm-snapshots`).
    #[arg(long, env = "KATA_FIRECRACKER_SNAPSHOT_DIR")]
    firecracker_snapshot_dir: Option<PathBuf>,
    /// Optional maximum warm snapshot entries retained in the bounded LRU store
    /// (default 8; requires `--firecracker-warm-snapshots`, must be >= 1).
    #[arg(long, env = "KATA_FIRECRACKER_SNAPSHOT_MAX_ENTRIES")]
    firecracker_snapshot_max_entries: Option<usize>,
    /// Synchronize portable Firecracker warm snapshots (`fc-snapshots/v1/`) and
    /// EROFS environment closures (`fc-envs/v1/`) with Cloudflare R2 using
    /// `--r2-endpoint`/`--r2-bucket` and `R2_ACCESS_KEY_ID`/`R2_SECRET_ACCESS_KEY`
    /// (`--isolation microvm` only; ADR 0006 §7).
    #[arg(
        long,
        env = "KATA_FIRECRACKER_R2_SYNC",
        default_value_t = false,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    firecracker_r2_sync: bool,
    /// Optional local NVMe directory backing the scoped hermetic capsule build-cache proxy
    /// (`--isolation oci` or `--isolation microvm`; mutually exclusive with `--build-cache-r2`; ADR 0007).
    #[arg(long, env = "KATA_BUILD_CACHE_DIR")]
    build_cache_dir: Option<PathBuf>,
    /// Back the scoped hermetic capsule build-cache proxy with Cloudflare R2 using
    /// `--r2-endpoint`/`--r2-bucket` and `R2_ACCESS_KEY_ID`/`R2_SECRET_ACCESS_KEY`
    /// (`--isolation oci` or `--isolation microvm`; mutually exclusive with `--build-cache-dir`; ADR 0007).
    #[arg(
        long,
        env = "KATA_BUILD_CACHE_R2",
        default_value_t = false,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    build_cache_r2: bool,
}

#[derive(Debug, Subcommand)]
enum EnvCmd {
    /// Inspect a `nix/mk-erofs-env.nix` output directory or `manifest.json` file.
    Inspect {
        /// Path to the Nix output directory or `manifest.json`.
        manifest_or_dir: PathBuf,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Verify a Nix-built `env.erofs` against its `manifest.json` and publish it
    /// idempotently to Cloudflare R2 (`--r2-endpoint` + `--r2-bucket`, credentials
    /// read strictly from `R2_ACCESS_KEY_ID` / `R2_SECRET_ACCESS_KEY`) or a local CAS.
    Publish {
        /// Path to the Nix output directory or `manifest.json`.
        manifest_or_dir: PathBuf,
        /// Optional explicit path to `env.erofs` (defaults to sibling `env.erofs`).
        #[arg(long)]
        erofs: Option<PathBuf>,
        /// Cloudflare R2 S3 endpoint (`https://<account_id>.r2.cloudflarestorage.com`).
        #[arg(long, env = "R2_ENDPOINT")]
        r2_endpoint: Option<String>,
        /// Cloudflare R2 bucket name.
        #[arg(long, env = "R2_BUCKET")]
        r2_bucket: Option<String>,
        /// Cloudflare R2 SigV4 signing region (default: `auto`).
        #[arg(long, env = "R2_REGION", default_value = "auto")]
        r2_region: String,
        /// Local kata data directory (`cas.db` + `cas/`) for Topology A local CAS publishing.
        #[arg(long)]
        cas_dir: Option<PathBuf>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Pre-warm a node's local NVMe cache by fetching and SHA-256-verifying the
    /// `env.erofs` declared in `manifest.json` from Cloudflare R2.
    Pull {
        /// Path to `manifest.json` (or Nix build output directory).
        manifest_or_dir: PathBuf,
        /// Local NVMe cache directory (defaults to `./.kata/firecracker-erofs-cache`).
        #[arg(long, env = "KATA_FIRECRACKER_CACHE_DIR")]
        cache_dir: Option<PathBuf>,
        /// Cloudflare R2 S3 endpoint (`https://<account_id>.r2.cloudflarestorage.com`).
        #[arg(long, env = "R2_ENDPOINT")]
        r2_endpoint: String,
        /// Cloudflare R2 bucket name.
        #[arg(long, env = "R2_BUCKET")]
        r2_bucket: String,
        /// Cloudflare R2 SigV4 signing region (default: `auto`).
        #[arg(long, env = "R2_REGION", default_value = "auto")]
        r2_region: String,
        /// Maximum local NVMe cache size in bytes (default: 8 GiB).
        #[arg(long, env = "KATA_NODE_CACHE_BYTES", default_value_t = 8 * 1024 * 1024 * 1024)]
        node_cache_bytes: u64,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
}

#[derive(Debug, Subcommand)]
enum SandboxCmd {
    /// Provision an external OCI provider directory into this node's by-hash provider store.
    InstallExternalProvider {
        /// Provider name (e.g. `youki`).
        #[arg(long)]
        name: String,
        /// Provider store root directory (falls back to `KATA_EXTERNAL_PROVIDER_STORE`).
        #[arg(long)]
        store: Option<PathBuf>,
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Source directory containing `kata-provider-<name>` (and `kata-oci-hook`, `toolhost/{kata-toolhost,kata-harness}`).
        source: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum HostCmd {
    /// Install and reload the exact-path AppArmor profile for the pinned `youki` runtime (requires root).
    ApparmorInstall {
        /// Output format (`text` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
}

#[derive(Debug, Subcommand)]
enum ExecutionProviderCmd {
    /// List every execution provider compiled into this build.
    List,
    /// Inspect a provider's build-axis posture and this host's measured containment posture.
    Inspect {
        /// Execution provider spelling (e.g. `oci`, `host`).
        provider: String,
    },
    /// Certify whether this host can deliver the named provider's containment (non-zero on refusal).
    Certify {
        /// Execution provider spelling (e.g. `oci`, `host`).
        provider: String,
    },
}

fn main() -> Result<()> {
    // Re-exec hook for confined one-shot Starlark `CompileBundle` offload
    // (ADR 0009): must run before dotenv/clap parsing.
    kata_worker::run_if_eval_child();
    // Load operator-local `.env` if present (in cwd or ancestors). No-op
    // when absent. Populates std::env before clap parses
    // `#[arg(env = ...)]` defaults and before any config file resolves
    // env-var interpolations. See `.env.example` for the surface.
    load_operator_dotenv();
    let cli = Cli::parse();
    match cli.command {
        Command::Run { config } => run_with_pidfile(config),
        Command::Provision {
            main,
            secret_file,
            out,
            main_data_dir,
            capability,
        } => {
            let secret = kata_worker::daemon::load_local_enrollment_secret(&secret_file)?;
            kata_worker::daemon::provision_worker(main, secret, out, capability, main_data_dir)
        }
        Command::Keygen { out_dir } => {
            kata_types::identity_dir::ensure_or_verify_identity_dir(&out_dir)
                .with_context(|| format!("verify node identity directory {}", out_dir.display()))?;
            let key_path = out_dir.join("node.ed25519.key");
            let sk = kata_worker::remote_node::load_or_create_node_key(&key_path)?;
            println!("{}", hex::encode(sk.verifying_key().to_bytes()));
            Ok(())
        }
        Command::Join(args) => kata_worker_bin::join::run_join_cmd(*args),
        Command::Connect(args) => {
            let ConnectArgs {
                control_url,
                control_pubkey,
                state_dir,
                identity_dir,
                node_key_file,
                main_data_dir,
                content_plane_url,
                content_plane_token,
                slots,
                heartbeat_ms,
                isolation,
                availability,
                suspend_window_secs,
                firecracker_provider_bin,
                firecracker_init_bin,
                firecracker_toolhost_bin,
                firecracker_harness_bin,
                firecracker_env_manifest,
                firecracker_env_erofs,
                firecracker_cache_dir,
                firecracker_jailer_bin,
                firecracker_jailer_uid,
                firecracker_jailer_gid,
                firecracker_jailer_chroot_base,
                firecracker_jailer_netns,
                firecracker_jailer_new_pid_ns,
                firecracker_jailer_cgroup_version,
                r2_endpoint,
                r2_bucket,
                r2_region,
                node_cache_bytes,
                control_cf_access_client_id,
                control_cf_access_client_id_file,
                control_cf_access_client_secret_file,
                gateway_cf_access_client_id,
                gateway_cf_access_client_secret_file,
                gateway_url,
                firecracker_warm_snapshots,
                firecracker_snapshot_dir,
                firecracker_snapshot_max_entries,
                firecracker_r2_sync,
                build_cache_dir,
                build_cache_r2,
            } = *args;
            let (availability, suspend_window) =
                resolve_availability_config(availability, suspend_window_secs)?;
            let gateway_url = if gateway_url.is_empty() {
                None
            } else {
                let validated = gateway_url
                    .iter()
                    .map(|raw| kata_worker::remote_node::validate_gateway_url(raw))
                    .collect::<Result<Vec<_>>>()?;
                Some(validated.join(","))
            };
            let resolved_control_cf_id = match (
                control_cf_access_client_id,
                control_cf_access_client_id_file,
            ) {
                (Some(_), Some(_)) => {
                    anyhow::bail!(
                        "specify either --control-cf-access-client-id or --control-cf-access-client-id-file, not both"
                    );
                }
                (Some(id), None) => Some(id),
                (None, Some(path)) => Some(
                    std::fs::read_to_string(&path)
                        .with_context(|| {
                            format!("read control CF Access client id file `{}`", path.display())
                        })?
                        .trim()
                        .to_owned(),
                ),
                (None, None) => None,
            };
            let control_cf_access = kata_worker::remote_node::CfAccessAuth::resolve_optional(
                resolved_control_cf_id.as_deref(),
                control_cf_access_client_secret_file.as_deref(),
                None,
            )
            .context("resolve Cloudflare Access credentials for control plane")?;
            let gateway_cf_access = kata_worker::remote_node::CfAccessAuth::resolve_optional(
                gateway_cf_access_client_id.as_deref(),
                gateway_cf_access_client_secret_file.as_deref(),
                None,
            )
            .context("resolve Cloudflare Access credentials for Model Gateway")?;
            let identity_dir = identity_dir.unwrap_or_else(|| {
                kata_types::identity_dir::default_sibling_identity_dir(&state_dir)
            });
            kata_types::identity_dir::ensure_or_verify_identity_dir(&identity_dir).with_context(
                || format!("verify node identity directory {}", identity_dir.display()),
            )?;
            let control_public_key =
                kata_worker::remote_node::parse_verifying_key_or_file(&control_pubkey)?;
            let key_path = node_key_file.unwrap_or_else(|| identity_dir.join("node.ed25519.key"));
            let main_data_dir_check = main_data_dir.clone();
            let planes = match (content_plane_url, main_data_dir) {
                (Some(url), _) if !url.trim().is_empty() => {
                    kata_worker::remote_node::RemoteNodePlanesMode::RemoteHttp {
                        url,
                        bearer_token: content_plane_token,
                    }
                }
                (_, Some(dir)) => kata_worker::remote_node::RemoteNodePlanesMode::LocalDataDir(dir),
                _ => anyhow::bail!(
                    "specify either --content-plane-url (zero shared filesystem) or --main-data-dir"
                ),
            };
            let isolation_class: kata_types::sandbox::IsolationClass = isolation.into();
            let firecracker_jailer = resolve_firecracker_jailer_config(
                isolation_class,
                firecracker_jailer_bin,
                firecracker_jailer_uid,
                firecracker_jailer_gid,
                firecracker_jailer_chroot_base,
                firecracker_jailer_netns,
                firecracker_jailer_new_pid_ns,
                firecracker_jailer_cgroup_version,
            )?;
            let firecracker_snapshot_dir_check = firecracker_snapshot_dir.clone();
            let reserved_dirs = WorkerReservedDirs {
                state: &state_dir,
                identity: &identity_dir,
                firecracker_cache: firecracker_cache_dir.as_deref(),
                main_data: main_data_dir_check.as_deref(),
                firecracker_snapshot: None,
            };
            let firecracker_warm_snapshots = resolve_firecracker_warm_snapshots_config(
                isolation_class,
                firecracker_jailer.is_some(),
                &reserved_dirs,
                firecracker_warm_snapshots,
                firecracker_snapshot_dir,
                firecracker_snapshot_max_entries,
            )?;
            let build_cache_reserved = WorkerReservedDirs {
                firecracker_snapshot: firecracker_warm_snapshots
                    .as_ref()
                    .and_then(|opts| opts.snapshot_dir.as_deref())
                    .or(firecracker_snapshot_dir_check.as_deref()),
                ..reserved_dirs
            };
            let build_cache_store = resolve_build_cache_store(
                isolation_class,
                &build_cache_reserved,
                build_cache_dir,
                build_cache_r2,
                r2_endpoint.as_deref(),
                r2_bucket.as_deref(),
                &r2_region,
            )?;
            let (firecracker_r2_snapshot_sync, firecracker_r2_erofs_index) =
                resolve_firecracker_r2_sync(
                    isolation_class,
                    firecracker_r2_sync,
                    r2_endpoint.as_deref(),
                    r2_bucket.as_deref(),
                    &r2_region,
                )?;
            let (firecracker_binaries, firecracker_env_erofs) = match isolation_class {
                kata_types::sandbox::IsolationClass::Oci => (None, None),
                kata_types::sandbox::IsolationClass::MicroVm => {
                    let bins = kata_worker::firecracker_driver::FirecrackerBinaries::resolve(
                        firecracker_provider_bin,
                        firecracker_init_bin,
                        firecracker_toolhost_bin,
                        firecracker_harness_bin,
                    )?;
                    let env_erofs = match firecracker_env_manifest {
                        Some(manifest_or_dir) => Some(resolve_connect_env_erofs(
                            &manifest_or_dir,
                            firecracker_env_erofs.as_deref(),
                            firecracker_cache_dir
                                .as_deref()
                                .unwrap_or(&state_dir.join("firecracker-erofs-cache")),
                            node_cache_bytes,
                            r2_endpoint.as_deref(),
                            r2_bucket.as_deref(),
                            &r2_region,
                        )?),
                        None => None,
                    };
                    (Some(bins), env_erofs)
                }
            };
            let cfg = kata_worker::remote_node::RemoteNodeConnectConfig {
                control_url,
                control_public_key,
                node_key_file: key_path,
                state_dir,
                release: kata_release_digest::RELEASE_ID.to_owned(),
                planes,
                slots,
                heartbeat_period: std::time::Duration::from_millis(heartbeat_ms.max(100)),
                logins_dir: kata_worker::owner_home::KataLoginsDir::resolve(),
                isolation_class,
                firecracker_binaries,
                firecracker_env_erofs,
                firecracker_cache_dir,
                firecracker_jailer,
                firecracker_warm_snapshots,
                firecracker_r2_snapshot_sync,
                firecracker_r2_erofs_index,
                build_cache_store,
                control_cf_access,
                gateway_url,
                gateway_cf_access,
                availability,
                suspend_window,
            };
            kata_worker::remote_node::run_remote_node_daemon(cfg)
        }
        Command::Sandbox { cmd } => match cmd {
            SandboxCmd::InstallExternalProvider {
                name,
                store,
                format,
                source,
            } => {
                let report = kata_worker::provider_install::run_install_external_provider(
                    &name,
                    &source,
                    store.as_deref(),
                )?;
                match format {
                    OutputFormat::Text => {
                        print!(
                            "{}",
                            kata_worker::provider_install::render_provider_install(&report)
                        );
                    }
                    OutputFormat::Json => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report)
                                .context("serialize ProviderInstallReport")?
                        );
                    }
                }
                Ok(())
            }
        },
        Command::Host { cmd } => match cmd {
            HostCmd::ApparmorInstall { format } => run_host_apparmor_install(format),
        },
        Command::Certify {
            format,
            isolation,
            firecracker_init_bin,
        } => match isolation {
            IsolationClassArg::Oci => run_certify(format),
            IsolationClassArg::Microvm => run_certify_firecracker(format, firecracker_init_bin),
        },
        Command::ExecutionProvider { format, cmd } => {
            let (report, refusal) = match cmd {
                ExecutionProviderCmd::List => {
                    (kata_worker::execution_provider_report::list_report(), None)
                }
                ExecutionProviderCmd::Inspect { provider } => (
                    kata_worker::execution_provider_report::inspect_report(&provider)?,
                    None,
                ),
                ExecutionProviderCmd::Certify { provider } => {
                    kata_worker::execution_provider_report::certify_report(&provider)?
                }
            };
            match format {
                OutputFormat::Text => {
                    print!(
                        "{}",
                        kata_worker::execution_provider_report::render_report(&report)
                    );
                }
                OutputFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .context("serialize ProviderReport")?
                    );
                }
            }
            if let Some(refusal) = refusal {
                bail!("{refusal}");
            }
            Ok(())
        }
        Command::Env { cmd } => run_env_cmd(cmd),
        Command::Login { cmd } => login::run_login_cmd(cmd),
        Command::Logout { provider } => login::run_logout_cmd(provider),
        Command::Version => {
            println!("kata-worker {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::SyscallProbe { unshare_userns } => {
            syscall_probe::run_syscall_probe(unshare_userns)
        }
    }
}

#[derive(Debug, Serialize)]
struct ApparmorInstallReport {
    summary_kind: &'static str,
    profile_path: String,
    profile_name: String,
    store_path: String,
    profile_sha256: String,
    reload: String,
    loaded_check: String,
}

fn run_host_apparmor_install(format: OutputFormat) -> Result<()> {
    let pin = YoukiPin::embedded();
    let euid = nix::unistd::geteuid().as_raw();
    let dir = Path::new(kata_worker::oci_runtime::APPARMOR_PROFILE_DIRECTORY);
    let target = dir.join(pin.profile_name());
    if euid != 0 {
        bail!(
            "writing `{}` and running `apparmor_parser -r` require root (euid 0; this process is \
             euid {euid}). Re-run it as `sudo kata-worker host apparmor-install` — this command \
             never escalates.",
            target.display()
        );
    }
    kata_worker::oci_runtime::pinned_binary_sha256(pin).map_err(|e| anyhow::anyhow!("{e}"))?;
    let rendered = kata_worker::oci_runtime::render_apparmor_profile(pin);
    std::fs::write(&target, &rendered)
        .with_context(|| format!("write AppArmor profile {}", target.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))
            .with_context(|| format!("chmod 0644 {}", target.display()))?;
    }
    let output = ProcessCommand::new("apparmor_parser")
        .args(["-r", &target.display().to_string()])
        .output()
        .context("spawn `apparmor_parser -r`")?;
    if !output.status.success() {
        bail!(
            "`apparmor_parser -r {}` failed ({}): {}",
            target.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let loaded = kata_worker::oci_runtime::fold_loaded_profile(
        pin,
        std::fs::read_to_string(kata_worker::oci_runtime::APPARMOR_LOADED_PROFILES)
            .as_deref()
            .map_err(std::string::ToString::to_string),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    let loaded_check = match loaded {
        kata_worker::oci_runtime::ApparmorProfile::Loaded
        | kata_worker::oci_runtime::ApparmorProfile::NotEnabled => {
            format!(
                "verified — `{}` is in the kernel's loaded list",
                pin.profile_name()
            )
        }
        kata_worker::oci_runtime::ApparmorProfile::Unknown => format!(
            "unverifiable — {} could not be read",
            kata_worker::oci_runtime::APPARMOR_LOADED_PROFILES
        ),
    };
    let report = ApparmorInstallReport {
        summary_kind: "kata-worker host apparmor-install",
        profile_path: target.display().to_string(),
        profile_name: pin.profile_name().to_string(),
        store_path: pin.store_path().to_string(),
        profile_sha256: hex::encode(Sha256::digest(rendered.as_bytes())),
        reload: format!("apparmor_parser -r {}", target.display()),
        loaded_check,
    };
    match format {
        OutputFormat::Text => {
            println!("--- kata-worker host apparmor-install ---");
            println!("profile    {}", report.profile_path); // kata-spacing: intentional
            println!("name       {}", report.profile_name); // kata-spacing: intentional
            println!("attaches   {}", report.store_path); // kata-spacing: intentional
            println!("sha256     {}", report.profile_sha256); // kata-spacing: intentional
            println!("reload     {}", report.reload); // kata-spacing: intentional
            println!("loaded     {}", report.loaded_check); // kata-spacing: intentional
            println!("---");
        }
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).context("serialize ApparmorInstallReport")?
            );
        }
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct CertifyReport {
    certified: bool,
    store_path: Option<String>,
    sha256: Option<String>,
    apparmor_profile: Option<String>,
    refusal: Option<String>,
}

fn run_certify(format: OutputFormat) -> Result<()> {
    match kata_worker::oci_runtime::certified_oci_route() {
        Ok(cert) => {
            let report = CertifyReport {
                certified: true,
                store_path: Some(cert.store_path.display().to_string()),
                sha256: Some(cert.sha256.clone()),
                apparmor_profile: Some(cert.profile.label().to_string()),
                refusal: None,
            };
            match format {
                OutputFormat::Text => {
                    println!(
                        "certified: youki={} sha256={} apparmor={}",
                        cert.store_path.display(),
                        cert.sha256,
                        cert.profile.label()
                    );
                }
                OutputFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).context("serialize CertifyReport")?
                    );
                }
            }
            Ok(())
        }
        Err(refusal) => {
            let report = CertifyReport {
                certified: false,
                store_path: None,
                sha256: None,
                apparmor_profile: None,
                refusal: Some(refusal.to_string()),
            };
            if matches!(format, OutputFormat::Json) {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).context("serialize CertifyReport")?
                );
            }
            Err(anyhow::anyhow!("{refusal}"))
        }
    }
}

#[derive(Debug, Serialize)]
struct FirecrackerCertifyReport {
    certified: bool,
    isolation_class: &'static str,
    firecracker_store_path: Option<String>,
    kernel_store_path: Option<String>,
    kvm_api_version: Option<u32>,
    executor_term_hex: Option<String>,
    refusal: Option<String>,
}

fn run_certify_firecracker(format: OutputFormat, init_override: Option<PathBuf>) -> Result<()> {
    let resolved_init = kata_worker::firecracker_driver::FirecrackerBinaries::resolve(
        None,
        init_override.clone(),
        None,
        None,
    )
    .map(|b| b.guest_init_bin)
    .or_else(|err| match init_override {
        Some(p) if p.is_file() => Ok(p),
        _ => Err(err),
    });

    let cert_res = resolved_init.and_then(|init_bin| {
        let basis = kata_worker::firecracker_runtime::certify_firecracker(&init_bin, None)?;
        let term = kata_worker::firecracker_runtime::firecracker_executor_term(&basis)?;
        Ok((basis, hex::encode(term.digest().as_bytes())))
    });

    match cert_res {
        Ok((basis, term_hex)) => {
            let report = FirecrackerCertifyReport {
                certified: true,
                isolation_class: "microvm",
                firecracker_store_path: Some(basis.firecracker.store_path.clone()),
                kernel_store_path: Some(basis.kernel.store_path.clone()),
                kvm_api_version: Some(basis.kvm_api_version),
                executor_term_hex: Some(term_hex.clone()),
                refusal: None,
            };
            match format {
                OutputFormat::Text => {
                    println!(
                        "certified: isolation=microvm firecracker={} kernel={} kvm_api={} executor_term={}",
                        basis.firecracker.store_path,
                        basis.kernel.store_path,
                        basis.kvm_api_version,
                        term_hex
                    );
                }
                OutputFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .context("serialize FirecrackerCertifyReport")?
                    );
                }
            }
            Ok(())
        }
        Err(refusal) => {
            let report = FirecrackerCertifyReport {
                certified: false,
                isolation_class: "microvm",
                firecracker_store_path: None,
                kernel_store_path: None,
                kvm_api_version: None,
                executor_term_hex: None,
                refusal: Some(refusal.to_string()),
            };
            if matches!(format, OutputFormat::Json) {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .context("serialize FirecrackerCertifyReport")?
                );
            }
            Err(anyhow::anyhow!("{refusal}"))
        }
    }
}

/// `.env` never overrides a launch value. dotenvy judges a variable present
/// with `std::env::var`, which errs on a value that is not UTF-8 as on an
/// unset one, so such a launch value is put back after the load: the daemon's
/// credential source refuses that key by name instead of lifting the file's.
fn load_operator_dotenv() {
    if operator_dotenv_enabled() {
        let undecodable: Vec<_> = std::env::vars_os()
            .filter(|(_, value)| value.to_str().is_none())
            .collect();
        let _ = dotenvy::dotenv();
        restore_launch_values(undecodable);
    }
}

/// Put back each launch value `.env` replaced — only a value that is not UTF-8
/// can be, since dotenvy leaves every variable `std::env::var` reads.
#[allow(unsafe_code)]
fn restore_launch_values(launch: Vec<(std::ffi::OsString, std::ffi::OsString)>) {
    for (name, value) in launch {
        if std::env::var_os(&name).as_ref() != Some(&value) {
            // SAFETY: `load_operator_dotenv` runs first in `main`, before any
            // thread exists, so nothing reads or writes the environment
            // concurrently — the same boundary dotenvy's own `set_var` relies on.
            unsafe { std::env::set_var(&name, &value) };
        }
    }
}

/// Wrap `run_worker_daemon` with a pidfile guard: a second `kata-worker`
/// against the same pid directory is refused while the first is live, and
/// the file is removed when the worker exits.
///
/// Pidfile path is `<pid_dir>/kata-worker.pid`, where `pid_dir` is:
///   1. `$KATA_DATA_DIR` if set, else
///   2. `$HOME/.kata/data`, else
///   3. the current working directory.
///
/// It is resolved from the environment rather than the worker config so the
/// guard is taken before the config is read.
fn run_with_pidfile(config: PathBuf) -> Result<()> {
    let pid_dir = resolve_pid_dir();
    let _pidfile = PidFile::write(&pid_dir, "kata-worker").with_context(|| {
        format!(
            "failed to write kata-worker pidfile in {}",
            pid_dir.display()
        )
    })?;
    // Drop order: the pidfile guard is dropped after `run_worker_daemon`
    // returns, whether that's a clean exit, a panic, or a signal-
    // triggered shutdown (the daemon installs SIGTERM + SIGINT handlers
    // internally — see `kata_worker::daemon::worker_run_loop`).
    kata_worker::daemon::run_worker_daemon(
        config,
        kata_worker::owner_home::KataLoginsDir::resolve(),
    )
}

fn resolve_pid_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("KATA_DATA_DIR") {
        return PathBuf::from(dir);
    }
    if let Some(home) = std::env::var_os("HOME") {
        return Path::new(&home).join(".kata").join("data");
    }
    PathBuf::from(".")
}

/// Least-privilege `ContentPlane` wrapper authorizing reads ONLY for the
/// single operator-declared `env.erofs` SHA-256 digest on a Firecracker node.
struct DeclaredEnvR2Plane {
    inner: kata_content_plane::r2::R2ContentPlane,
    policies: std::sync::Arc<kata_content_contract::AttemptPolicyRegistry>,
    declared_addr: kata_types::cache::CasAddress,
}

#[async_trait::async_trait]
impl kata_content_contract::ContentPlane for DeclaredEnvR2Plane {
    fn backend_name(&self) -> &'static str {
        self.inner.backend_name()
    }

    async fn authorize_put(
        &self,
        _attempt_id: &str,
        _address: kata_types::cache::CasAddress,
        _size_bytes: u64,
    ) -> std::result::Result<
        kata_content_contract::PresignedTransfer,
        kata_content_contract::ContentError,
    > {
        Err(kata_content_contract::ContentError::NotAuthorized {
            attempt_id: "read-only-env-erofs".into(),
            address: self.declared_addr,
        })
    }

    async fn authorize_get(
        &self,
        attempt_id: &str,
        address: kata_types::cache::CasAddress,
    ) -> std::result::Result<
        kata_content_contract::PresignedTransfer,
        kata_content_contract::ContentError,
    > {
        if address != self.declared_addr {
            return Err(kata_content_contract::ContentError::NotAuthorized {
                attempt_id: attempt_id.to_owned(),
                address,
            });
        }
        let mut reads = kata_content_contract::AttemptReadSet::default();
        reads.insert(address);
        self.policies.register_attempt(
            attempt_id,
            kata_content_contract::AttemptContentBudget {
                max_bytes: 0,
                max_objects: 0,
            },
            reads,
        );
        let res = self.inner.authorize_get(attempt_id, address).await;
        self.policies.revoke_attempt(attempt_id);
        res
    }

    async fn put_bytes(
        &self,
        attempt_id: &str,
        address: kata_types::cache::CasAddress,
        _bytes: Vec<u8>,
    ) -> std::result::Result<
        kata_content_contract::ContentReceipt,
        kata_content_contract::ContentError,
    > {
        Err(kata_content_contract::ContentError::NotAuthorized {
            attempt_id: attempt_id.to_owned(),
            address,
        })
    }

    async fn get_bytes(
        &self,
        attempt_id: &str,
        address: kata_types::cache::CasAddress,
    ) -> std::result::Result<Vec<u8>, kata_content_contract::ContentError> {
        if address != self.declared_addr {
            return Err(kata_content_contract::ContentError::NotAuthorized {
                attempt_id: attempt_id.to_owned(),
                address,
            });
        }
        let mut reads = kata_content_contract::AttemptReadSet::default();
        reads.insert(address);
        self.policies.register_attempt(
            attempt_id,
            kata_content_contract::AttemptContentBudget {
                max_bytes: 0,
                max_objects: 0,
            },
            reads,
        );
        let res = self.inner.get_bytes(attempt_id, address).await;
        self.policies.revoke_attempt(attempt_id);
        res
    }

    async fn head(
        &self,
        address: kata_types::cache::CasAddress,
    ) -> std::result::Result<
        Option<kata_content_contract::ContentObjectMeta>,
        kata_content_contract::ContentError,
    > {
        self.inner.head(address).await
    }

    async fn verify_and_receipt(
        &self,
        address: kata_types::cache::CasAddress,
        _expected_size_bytes: u64,
    ) -> std::result::Result<
        kata_content_contract::ContentReceipt,
        kata_content_contract::ContentError,
    > {
        Err(kata_content_contract::ContentError::NotAuthorized {
            attempt_id: "read-only-env-erofs".into(),
            address,
        })
    }
}

fn load_r2_config_from_env(
    endpoint: &str,
    bucket: &str,
    region: &str,
) -> Result<kata_content_plane::r2::R2Config> {
    let access_key_id = std::env::var("R2_ACCESS_KEY_ID").context(
        "R2_ACCESS_KEY_ID must be set in environment (or .env) when using Cloudflare R2",
    )?;
    let secret_access_key = std::env::var("R2_SECRET_ACCESS_KEY").context(
        "R2_SECRET_ACCESS_KEY must be set in environment (or .env) when using Cloudflare R2",
    )?;
    if access_key_id.trim().is_empty() || secret_access_key.trim().is_empty() {
        bail!("R2_ACCESS_KEY_ID and R2_SECRET_ACCESS_KEY must be non-empty");
    }
    Ok(kata_content_plane::r2::R2Config {
        endpoint: endpoint.trim().to_owned(),
        bucket: bucket.trim().to_owned(),
        region: region.trim().to_owned(),
        access_key_id: access_key_id.trim().to_owned(),
        secret_access_key: secret_access_key.trim().to_owned(),
        presign_ttl_secs: kata_content_plane::r2::DEFAULT_R2_PRESIGN_TTL_SECS,
    })
}

fn resolve_connect_env_erofs(
    manifest_or_dir: &Path,
    erofs_override: Option<&Path>,
    cache_dir: &Path,
    cache_max_bytes: u64,
    r2_endpoint: Option<&str>,
    r2_bucket: Option<&str>,
    r2_region: &str,
) -> Result<kata_worker::firecracker_driver::FirecrackerEnvErofs> {
    let (manifest_path, sibling_erofs) =
        kata_worker::firecracker_driver::resolve_erofs_manifest_paths(
            manifest_or_dir,
            erofs_override,
        )?;
    let manifest = kata_firecracker_protocol::ErofsEnvManifest::from_file(&manifest_path)
        .map_err(|e| anyhow::anyhow!("load EROFS manifest `{}`: {e}", manifest_path.display()))?;

    // Explicit local `--firecracker-env-erofs` always wins.
    if let Some(explicit) = erofs_override {
        if !explicit.is_file() {
            bail!(
                "--firecracker-env-erofs `{}` does not exist",
                explicit.display()
            );
        }
        return Ok(
            kata_worker::firecracker_driver::FirecrackerEnvErofs::LocalManifest {
                erofs_path: explicit.to_path_buf(),
                manifest,
            },
        );
    }

    // If R2 is configured, wire R2ContentPlane + bounded local NVMe NodeContentCache.
    if let (Some(endpoint), Some(bucket)) = (r2_endpoint, r2_bucket)
        && !endpoint.trim().is_empty()
        && !bucket.trim().is_empty()
    {
        let r2_cfg = load_r2_config_from_env(endpoint, bucket, r2_region)?;
        let policies = std::sync::Arc::new(kata_content_contract::AttemptPolicyRegistry::new());
        let inner =
            kata_content_plane::r2::R2ContentPlane::new(r2_cfg, std::sync::Arc::clone(&policies))
                .map_err(|e| anyhow::anyhow!("init R2ContentPlane: {e}"))?;
        let declared_addr =
            kata_types::cache::CasAddress::from_str(&format!("{}.sha256", manifest.sha256))
                .map_err(|e| anyhow::anyhow!("manifest sha256 `{}`: {e}", manifest.sha256))?;
        let plane: std::sync::Arc<dyn kata_content_contract::ContentPlane> =
            std::sync::Arc::new(DeclaredEnvR2Plane {
                inner,
                policies,
                declared_addr,
            });
        let nvme_dir = cache_dir.join("nvme-cas");
        let cache = std::sync::Arc::new(
            kata_content_plane::node_cache::NodeContentCache::open(
                &nvme_dir,
                cache_max_bytes.max(256 * 1024 * 1024),
            )
            .map_err(|e| anyhow::anyhow!("open NVMe EROFS cache {}: {e}", nvme_dir.display()))?,
        );
        return Ok(
            kata_worker::firecracker_driver::FirecrackerEnvErofs::ContentPlane {
                plane,
                cache,
                manifest,
            },
        );
    }

    // Otherwise fall back to sibling `env.erofs` beside `manifest.json`.
    if sibling_erofs.is_file() {
        return Ok(
            kata_worker::firecracker_driver::FirecrackerEnvErofs::LocalManifest {
                erofs_path: sibling_erofs,
                manifest,
            },
        );
    }

    bail!(
        "no local `{}` found and no R2_ENDPOINT/R2_BUCKET configured for manifest `{}`",
        sibling_erofs.display(),
        manifest_path.display()
    )
}

fn run_env_cmd(cmd: EnvCmd) -> Result<()> {
    match cmd {
        EnvCmd::Inspect {
            manifest_or_dir,
            format,
        } => {
            let (manifest_path, erofs_path) =
                kata_worker::firecracker_driver::resolve_erofs_manifest_paths(
                    &manifest_or_dir,
                    None,
                )?;
            let manifest = kata_firecracker_protocol::ErofsEnvManifest::from_file(&manifest_path)
                .map_err(|e| anyhow::anyhow!("parse EROFS manifest: {e}"))?;
            let cas_address = format!("{}.sha256", manifest.sha256);
            let addr = kata_types::cache::CasAddress::from_str(&cas_address)
                .map_err(|e| anyhow::anyhow!("invalid sha256: {e}"))?;
            let cas_key = kata_content_contract::cas_object_key(&addr);
            match format {
                OutputFormat::Json => {
                    let out = serde_json::json!({
                        "manifest": manifest,
                        "erofs_present": erofs_path.is_file(),
                        "erofs_path": erofs_path,
                        "cas_address": cas_address,
                        "cas_key": cas_key,
                    });
                    println!("{}", serde_json::to_string_pretty(&out)?);
                }
                OutputFormat::Text => {
                    println!("{:<14} {}", "label:", manifest.label);
                    println!("{:<14} {}", "system:", manifest.system);
                    println!("{:<14} {}", "sha256:", manifest.sha256);
                    println!("{:<14} {cas_address}", "cas_address:");
                    println!("{:<14} {cas_key}", "cas_key:");
                    println!("{:<14} {}", "size_bytes:", manifest.size_bytes);
                    println!("{:<14} {}", "closure_paths:", manifest.closure_count);
                    println!(
                        "{:<14} {} ({})",
                        "erofs_file:",
                        erofs_path.display(),
                        if erofs_path.is_file() {
                            "present"
                        } else {
                            "absent"
                        }
                    );
                }
            }
            Ok(())
        }
        EnvCmd::Publish {
            manifest_or_dir,
            erofs,
            r2_endpoint,
            r2_bucket,
            r2_region,
            cas_dir,
            format,
        } => {
            let rt = tokio::runtime::Runtime::new().context("build tokio runtime")?;
            let report = rt.block_on(async {
                let policies =
                    std::sync::Arc::new(kata_content_contract::AttemptPolicyRegistry::new());
                let attempt_id = format!("env-publish-{}", std::process::id());
                let budget = kata_content_contract::AttemptContentBudget {
                    max_bytes: 16 * 1024 * 1024 * 1024,
                    max_objects: 16,
                };
                policies.register_attempt(
                    &attempt_id,
                    budget,
                    kata_content_contract::AttemptReadSet::default(),
                );

                if let Some(local_dir) = cas_dir {
                    let cas = std::sync::Arc::new(
                        kata_core::store::cas::CasStore::open(
                            local_dir.join("cas.db"),
                            local_dir.join("cas"),
                        )
                        .map_err(|e| {
                            anyhow::anyhow!("open local CAS {}: {e}", local_dir.display())
                        })?,
                    );
                    let plane = kata_content_plane::local::LocalCasContentPlane::new(
                        cas,
                        std::sync::Arc::clone(&policies),
                    );
                    let res = kata_worker::firecracker_driver::publish_erofs_env(
                        &manifest_or_dir,
                        erofs.as_deref(),
                        &plane,
                        "local-cas",
                        &attempt_id,
                    )
                    .await?;
                    Ok::<_, anyhow::Error>(res)
                } else if let (Some(endpoint), Some(bucket)) = (r2_endpoint, r2_bucket)
                    && !endpoint.trim().is_empty()
                    && !bucket.trim().is_empty()
                {
                    let r2_cfg = load_r2_config_from_env(&endpoint, &bucket, &r2_region)?;
                    let plane = kata_content_plane::r2::R2ContentPlane::new(
                        r2_cfg,
                        std::sync::Arc::clone(&policies),
                    )
                    .map_err(|e| anyhow::anyhow!("init R2ContentPlane: {e}"))?;
                    let res = kata_worker::firecracker_driver::publish_erofs_env(
                        &manifest_or_dir,
                        erofs.as_deref(),
                        &plane,
                        kata_content_plane::r2::CLOUDFLARE_R2_BACKEND,
                        &attempt_id,
                    )
                    .await?;
                    Ok(res)
                } else {
                    bail!(
                        "specify either --r2-endpoint + --r2-bucket (or R2_ENDPOINT/R2_BUCKET) \
                         or --cas-dir <path>"
                    );
                }
            })?;

            match format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                OutputFormat::Text => {
                    let status = if report.already_present {
                        "already present (verified HEAD, upload skipped)"
                    } else {
                        "uploaded and verified"
                    };
                    println!(
                        "published EROFS environment `{}` ({} bytes, {} closure paths) -> {} [{}]",
                        report.label,
                        report.size_bytes,
                        report.closure_count,
                        report.backend,
                        status
                    );
                    println!("  {:<12} {}", "cas_address:", report.cas_address);
                    println!("  {:<12} {}", "cas_key:", report.cas_key);
                }
            }
            Ok(())
        }
        EnvCmd::Pull {
            manifest_or_dir,
            cache_dir,
            r2_endpoint,
            r2_bucket,
            r2_region,
            node_cache_bytes,
            format,
        } => {
            let cache_root =
                cache_dir.unwrap_or_else(|| PathBuf::from(".kata/firecracker-erofs-cache"));
            let env_src = resolve_connect_env_erofs(
                &manifest_or_dir,
                None,
                &cache_root,
                node_cache_bytes,
                Some(&r2_endpoint),
                Some(&r2_bucket),
                &r2_region,
            )?;
            let rt = tokio::runtime::Runtime::new().context("build tokio runtime")?;
            let resolved = rt.block_on(async {
                env_src
                    .resolve(&format!("env-pull-{}", std::process::id()))
                    .await
            })?;
            match format {
                OutputFormat::Json => {
                    let out = serde_json::json!({
                        "erofs_path": resolved.erofs_path,
                        "sha256": resolved.sha256,
                        "path_prepend": resolved.path_prepend,
                        "sh_path": resolved.sh_path,
                        "env_path": resolved.env_path,
                        "ssl_cert_file": resolved.ssl_cert_file,
                    });
                    println!("{}", serde_json::to_string_pretty(&out)?);
                }
                OutputFormat::Text => {
                    println!(
                        "cached & verified EROFS image at {} (sha256={})",
                        resolved.erofs_path.display(),
                        resolved.sha256
                    );
                }
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_firecracker_jailer_config(
    isolation_class: kata_types::sandbox::IsolationClass,
    jailer_bin: Option<PathBuf>,
    uid: Option<u32>,
    gid: Option<u32>,
    chroot_base_dir: Option<PathBuf>,
    netns: Option<PathBuf>,
    new_pid_ns: bool,
    cgroup_version: Option<String>,
) -> Result<Option<kata_types::config::FirecrackerJailerConfig>> {
    let any_set = jailer_bin.is_some()
        || uid.is_some()
        || gid.is_some()
        || chroot_base_dir.is_some()
        || netns.is_some()
        || cgroup_version.is_some();
    if !any_set {
        return Ok(None);
    }
    if isolation_class != kata_types::sandbox::IsolationClass::MicroVm {
        anyhow::bail!(
            "firecracker_jailer_requires_microvm: --firecracker-jailer-* flags require --isolation microvm"
        );
    }
    let jailer_bin = jailer_bin.ok_or_else(|| {
        anyhow::anyhow!(
            "firecracker_jailer_incomplete: --firecracker-jailer-bin is required when enabling Firecracker jailer"
        )
    })?;
    let uid = uid.ok_or_else(|| {
        anyhow::anyhow!(
            "firecracker_jailer_incomplete: --firecracker-jailer-uid is required when enabling Firecracker jailer"
        )
    })?;
    let gid = gid.ok_or_else(|| {
        anyhow::anyhow!(
            "firecracker_jailer_incomplete: --firecracker-jailer-gid is required when enabling Firecracker jailer"
        )
    })?;
    let chroot_base_dir = chroot_base_dir.ok_or_else(|| {
        anyhow::anyhow!(
            "firecracker_jailer_incomplete: --firecracker-jailer-chroot-base is required when enabling Firecracker jailer"
        )
    })?;
    let cfg = kata_types::config::FirecrackerJailerConfig {
        jailer_bin,
        uid,
        gid,
        chroot_base_dir,
        netns,
        new_pid_ns,
        cgroup_version,
    };
    cfg.validate().map_err(|err| anyhow::anyhow!("{err}"))?;
    Ok(Some(cfg))
}

struct WorkerReservedDirs<'a> {
    state: &'a Path,
    identity: &'a Path,
    firecracker_cache: Option<&'a Path>,
    main_data: Option<&'a Path>,
    firecracker_snapshot: Option<&'a Path>,
}

fn lexical_normalize_abs(path: &Path) -> PathBuf {
    use std::path::Component;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    None | Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve `path` by canonicalizing its longest existing ancestor prefix and
/// appending the remaining lexically normalized components, so alias paths
/// (e.g. `/var/run` vs `/run` or `sub/..`) compare identically even before the
/// leaf directory exists on disk.
fn resolve_with_existing_ancestor(path: &Path) -> PathBuf {
    let norm = lexical_normalize_abs(path);
    let mut cur = norm.as_path();
    let mut suffix: Vec<&std::ffi::OsStr> = Vec::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(cur) {
            let mut resolved = canon;
            for part in suffix.into_iter().rev() {
                resolved.push(part);
            }
            return resolved;
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                suffix.push(name);
                cur = parent;
            }
            _ => return norm,
        }
    }
}

fn paths_refer_to_same_dir(a: &Path, b: &Path) -> bool {
    if lexical_normalize_abs(a) == lexical_normalize_abs(b) {
        return true;
    }
    if resolve_with_existing_ancestor(a) == resolve_with_existing_ancestor(b) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b))
            && ma.dev() == mb.dev()
            && ma.ino() == mb.ino()
        {
            return true;
        }
    }
    false
}

/// Validate that `candidate` is a dedicated, non-empty, owner-only (`0700`)
/// directory distinct from every reserved worker directory and free of leaf or
/// ancestor symlinks / non-directories. When `create_if_absent` is `true`, an
/// absent directory with clean ancestors is created `0700` (existing loose
/// directories are still refused untouched).
fn validate_dedicated_worker_dir(
    candidate: &Path,
    flag_name: &str,
    collision_code: &str,
    invalid_code: &str,
    dirs: &WorkerReservedDirs<'_>,
    extra_forbidden: &[(&str, &Path)],
    create_if_absent: bool,
) -> Result<()> {
    if candidate.as_os_str().is_empty() {
        bail!("{invalid_code}: {flag_name} must not be empty");
    }
    let oci_worker_state = dirs.state.join("oci-worker-state");
    let default_fc_cache = dirs.state.join("firecracker-erofs-cache");
    let mut forbidden: Vec<(&str, &Path)> = vec![
        ("--state-dir", dirs.state),
        ("--identity-dir", dirs.identity),
        ("<state_dir>/oci-worker-state", oci_worker_state.as_path()),
        (
            "<state_dir>/firecracker-erofs-cache",
            default_fc_cache.as_path(),
        ),
    ];
    if let Some(fc_cache) = dirs.firecracker_cache {
        forbidden.push(("--firecracker-cache-dir", fc_cache));
    }
    if let Some(main_data) = dirs.main_data {
        forbidden.push(("--main-data-dir", main_data));
    }
    if let Some(fc_snap) = dirs.firecracker_snapshot {
        forbidden.push(("--firecracker-snapshot-dir", fc_snap));
    }
    forbidden.extend_from_slice(extra_forbidden);
    for (label, reserved) in forbidden {
        if paths_refer_to_same_dir(candidate, reserved) {
            bail!(
                "{collision_code}: {flag_name} ({}) must be a dedicated directory distinct from \
                 {label} ({})",
                candidate.display(),
                reserved.display()
            );
        }
    }
    let check = if create_if_absent {
        kata_worker::firecracker_snapshot::ensure_owner_only_dir(flag_name, candidate)
    } else {
        kata_worker::firecracker_snapshot::verify_owner_only_dir_if_exists(flag_name, candidate)
    };
    check.map_err(|err| anyhow::anyhow!("{invalid_code}: {err}"))
}

fn resolve_firecracker_warm_snapshots_config(
    isolation_class: kata_types::sandbox::IsolationClass,
    jailer_enabled: bool,
    dirs: &WorkerReservedDirs<'_>,
    enabled: bool,
    snapshot_dir: Option<PathBuf>,
    max_entries: Option<usize>,
) -> Result<Option<kata_worker::capsule_route::FirecrackerWarmSnapshotsOptions>> {
    if !enabled {
        if snapshot_dir.is_some() {
            bail!(
                "firecracker_warm_snapshots_incomplete: --firecracker-snapshot-dir requires \
                 --firecracker-warm-snapshots"
            );
        }
        if max_entries.is_some() {
            bail!(
                "firecracker_warm_snapshots_incomplete: --firecracker-snapshot-max-entries \
                 requires --firecracker-warm-snapshots"
            );
        }
        return Ok(None);
    }
    if isolation_class != kata_types::sandbox::IsolationClass::MicroVm {
        bail!(
            "firecracker_warm_snapshots_requires_microvm: --firecracker-warm-snapshots requires \
             --isolation microvm"
        );
    }
    if jailer_enabled {
        bail!(
            "firecracker_warm_snapshots_incompatible_with_jailer: --firecracker-warm-snapshots \
             is not supported with --firecracker-jailer-* (ADR 0006 §7)"
        );
    }
    let resolved_max =
        max_entries.unwrap_or(kata_worker::firecracker_snapshot::DEFAULT_WARM_SNAPSHOT_MAX_ENTRIES);
    if resolved_max == 0 {
        bail!(
            "firecracker_warm_snapshots_invalid: --firecracker-snapshot-max-entries must be >= 1"
        );
    }
    let resolved_dir = snapshot_dir.unwrap_or_else(|| dirs.state.join("fc-snapshots"));
    validate_dedicated_worker_dir(
        &resolved_dir,
        "--firecracker-snapshot-dir",
        "firecracker_warm_snapshots_dir_collision",
        "firecracker_warm_snapshots_invalid",
        dirs,
        &[],
        false,
    )?;

    Ok(Some(
        kata_worker::capsule_route::FirecrackerWarmSnapshotsOptions {
            snapshot_dir: Some(resolved_dir),
            config: kata_worker::firecracker_snapshot::WarmSnapshotConfig {
                max_entries: resolved_max,
                max_total_bytes:
                    kata_worker::firecracker_snapshot::DEFAULT_WARM_SNAPSHOT_MAX_TOTAL_BYTES,
                capture_on_miss: true,
            },
        },
    ))
}

fn resolve_build_cache_store(
    _isolation_class: kata_types::sandbox::IsolationClass,
    dirs: &WorkerReservedDirs<'_>,
    build_cache_dir: Option<PathBuf>,
    build_cache_r2: bool,
    r2_endpoint: Option<&str>,
    r2_bucket: Option<&str>,
    r2_region: &str,
) -> Result<Option<std::sync::Arc<dyn kata_content_plane::build_cache::BuildCacheStore>>> {
    if build_cache_dir.is_some() && build_cache_r2 {
        bail!(
            "build_cache_config_ambiguous: specify either --build-cache-dir or --build-cache-r2, \
             not both"
        );
    }
    if build_cache_dir.is_none() && !build_cache_r2 {
        return Ok(None);
    }
    if let Some(dir) = build_cache_dir {
        let default_fc_snaps = dirs.state.join("fc-snapshots");
        validate_dedicated_worker_dir(
            &dir,
            "--build-cache-dir",
            "build_cache_dir_collision",
            "build_cache_invalid",
            dirs,
            &[("<state_dir>/fc-snapshots", default_fc_snaps.as_path())],
            true,
        )?;
        let store =
            kata_content_plane::build_cache::LocalBuildCacheStore::new(lexical_normalize_abs(&dir))
                .map_err(|err| {
                    anyhow::anyhow!("init local build-cache store {}: {err}", dir.display())
                })?;
        return Ok(Some(std::sync::Arc::new(store)));
    }
    let endpoint = r2_endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "build_cache_r2_incomplete: --build-cache-r2 requires --r2-endpoint (R2_ENDPOINT)"
            )
        })?;
    let bucket = r2_bucket
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "build_cache_r2_incomplete: --build-cache-r2 requires --r2-bucket (R2_BUCKET)"
            )
        })?;
    let region = r2_region.trim();
    if region.is_empty() {
        bail!(
            "build_cache_r2_incomplete: --build-cache-r2 requires non-empty --r2-region \
             (R2_REGION)"
        );
    }
    let r2_cfg = load_r2_config_from_env(endpoint, bucket, region)?;
    let store = kata_content_plane::build_cache::R2BuildCacheStore::new(r2_cfg)
        .map_err(|err| anyhow::anyhow!("init R2 build-cache store: {err}"))?;
    Ok(Some(std::sync::Arc::new(store)))
}

type FirecrackerR2SyncPair = (
    Option<std::sync::Arc<kata_content_plane::firecracker_r2::R2WarmSnapshotSync>>,
    Option<std::sync::Arc<kata_content_plane::firecracker_r2::R2ErofsEnvIndex>>,
);

fn resolve_firecracker_r2_sync(
    isolation_class: kata_types::sandbox::IsolationClass,
    enabled: bool,
    r2_endpoint: Option<&str>,
    r2_bucket: Option<&str>,
    r2_region: &str,
) -> Result<FirecrackerR2SyncPair> {
    if !enabled {
        return Ok((None, None));
    }
    if isolation_class != kata_types::sandbox::IsolationClass::MicroVm {
        bail!(
            "firecracker_r2_sync_requires_microvm: --firecracker-r2-sync requires --isolation \
             microvm (ADR 0006 §7)"
        );
    }
    let endpoint = r2_endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "firecracker_r2_sync_incomplete: --firecracker-r2-sync requires --r2-endpoint \
                 (R2_ENDPOINT)"
            )
        })?;
    let bucket = r2_bucket
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "firecracker_r2_sync_incomplete: --firecracker-r2-sync requires --r2-bucket \
                 (R2_BUCKET)"
            )
        })?;
    let region = r2_region.trim();
    if region.is_empty() {
        bail!(
            "firecracker_r2_sync_incomplete: --firecracker-r2-sync requires non-empty --r2-region \
             (R2_REGION)"
        );
    }
    let r2_cfg = load_r2_config_from_env(endpoint, bucket, region)?;
    let snap_sync = kata_content_plane::firecracker_r2::R2WarmSnapshotSync::new(r2_cfg.clone())
        .map_err(|err| anyhow::anyhow!("init R2 warm snapshot sync: {err}"))?;
    let erofs_idx = kata_content_plane::firecracker_r2::R2ErofsEnvIndex::new(r2_cfg)
        .map_err(|err| anyhow::anyhow!("init R2 EROFS env index: {err}"))?;
    Ok((
        Some(std::sync::Arc::new(snap_sync)),
        Some(std::sync::Arc::new(erofs_idx)),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_dotenv_presence_suppresses_ancestor_injection() {
        const CHILD: &str = "KATA_WORKER_DOTENV_TEST_CHILD";
        const EXPECT_LOAD: &str = "KATA_WORKER_DOTENV_TEST_EXPECT_LOAD";
        const AMBIENT: &str = "KATA_WORKER_DOTENV_REGRESSION";

        if std::env::var_os(CHILD).is_some() {
            load_operator_dotenv();
            let expected = std::env::var_os(EXPECT_LOAD).as_deref() == Some("yes".as_ref());
            assert_eq!(
                std::env::var_os(AMBIENT).is_some(),
                expected,
                "kata-worker dotenv load decision diverged"
            );
            return;
        }

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join(".env"), format!("{AMBIENT}=drifted\n")).unwrap();
        let descendant = root.path().join("nested/descendant");
        std::fs::create_dir_all(&descendant).unwrap();
        for disabled in [false, true] {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .arg("--exact")
                .arg("tests::no_dotenv_presence_suppresses_ancestor_injection")
                .arg("--nocapture")
                .current_dir(&descendant)
                .env_clear()
                .env(CHILD, "1")
                .env(EXPECT_LOAD, if disabled { "no" } else { "yes" });
            if disabled {
                command.env(kata_types::KATA_NO_DOTENV, "");
            }
            let output = command.output().expect("run kata-worker dotenv child");
            assert!(
                output.status.success(),
                "kata-worker dotenv child failed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    /// **`.env` never overrides a launch value that is not UTF-8.** dotenvy
    /// judges presence with `std::env::var`, which errs on such a value as on
    /// an unset one; the daemon's credential source would then lift the file's
    /// key instead of refusing the launch one. After the load the launch bytes
    /// are still the variable's, and a second `.env` variable loaded.
    ///
    /// **Would red if:** the load left presence to dotenvy's check alone.
    #[test]
    fn dotenv_never_overrides_a_launch_value_that_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt as _;
        const CHILD: &str = "KATA_WORKER_LAUNCH_UTF8_TEST_CHILD";
        const KEY: &str = "KATA_WORKER_LAUNCH_UTF8_TEST_KEY";
        const LOADED: &str = "KATA_WORKER_LAUNCH_UTF8_TEST_LOADED";
        const LAUNCH_VALUE: &[u8] = b"sk-launch\xff";

        if std::env::var_os(CHILD).is_some() {
            load_operator_dotenv();
            assert_eq!(
                std::env::var_os(KEY)
                    .as_deref()
                    .map(std::ffi::OsStr::as_bytes),
                Some(LAUNCH_VALUE),
                "the launch value, not `.env`'s"
            );
            assert_eq!(std::env::var(LOADED).as_deref(), Ok("file"));
            return;
        }

        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(".env"),
            format!("{KEY}=file\n{LOADED}=file\n"),
        )
        .unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("tests::dotenv_never_overrides_a_launch_value_that_is_not_utf8")
            .arg("--nocapture")
            .current_dir(root.path())
            .env_clear()
            .env(CHILD, "1")
            .env(KEY, std::ffi::OsStr::from_bytes(LAUNCH_VALUE))
            .output()
            .expect("run kata-worker launch-utf8 child");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "kata-worker launch-utf8 child failed: stdout={stdout} stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn provision_cli_exposes_main_local_socket_not_home_endpoint() {
        Cli::try_parse_from([
            "kata-worker",
            "provision",
            "--main",
            "unix:///tmp/kata-worker.sock",
            "--secret-file",
            "/tmp/local-worker.secret",
            "--main-data-dir",
            "/tmp/kata-main-data",
        ])
        .expect("--main local-socket form must parse");

        let error = Cli::try_parse_from([
            "kata-worker",
            "provision",
            "--home",
            "ws://127.0.0.1:8410",
            "--secret-file",
            "/tmp/local-worker.secret",
            "--main-data-dir",
            "/tmp/kata-main-data",
        ])
        .expect_err("the removed --home network surface must not parse");
        let rendered = error.to_string();
        assert!(rendered.contains("--main"), "diagnostic={rendered}");
        assert!(!rendered.contains("ws://host"), "diagnostic={rendered}");
    }

    #[test]
    fn provision_cli_rejects_raw_secret_argv() {
        let error = Cli::try_parse_from([
            "kata-worker",
            "provision",
            "--main",
            "unix:///tmp/kata-worker.sock",
            "--secret",
            "must-not-appear-in-argv",
            "--main-data-dir",
            "/tmp/kata-main-data",
        ])
        .expect_err("raw argv secret surface must stay removed");
        assert!(error.to_string().contains("--secret-file"));
    }

    #[test]
    fn provision_cli_requires_main_data_dir() {
        // The provisioned worker admits the `oci` capsule arm, whose route
        // resolves the main's planes through the main's data directory — an
        // omitted `--main-data-dir` would emit a config the daemon refuses at
        // start (`worker_main_data_dir_undeclared`), so clap refuses it at
        // provision instead.
        let error = Cli::try_parse_from([
            "kata-worker",
            "provision",
            "--main",
            "unix:///tmp/kata-worker.sock",
            "--secret-file",
            "/tmp/local-worker.secret",
        ])
        .expect_err("a worker provisioned without --main-data-dir must not parse");
        assert!(
            error.to_string().contains("--main-data-dir"),
            "diagnostic={error}"
        );
    }

    #[test]
    fn connect_cli_accepts_firecracker_erofs_and_cache_flags() {
        let parsed = Cli::try_parse_from([
            "kata-worker",
            "connect",
            "--control-url",
            "wss://127.0.0.1:8440",
            "--control-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--state-dir",
            "/tmp/kata-node-state",
            "--content-plane-url",
            "http://127.0.0.1:8450",
            "--isolation",
            "microvm",
            "--firecracker-env-manifest",
            "/tmp/env/manifest.json",
            "--firecracker-cache-dir",
            "/mnt/nvme/kata-cache",
            "--r2-endpoint",
            "https://acct.r2.cloudflarestorage.com",
            "--r2-bucket",
            "kata-cas",
        ])
        .expect("connect with firecracker EROFS flags must parse");
        assert!(matches!(parsed.command, Command::Connect(_)));
    }

    #[test]
    fn connect_cli_parses_and_validates_firecracker_jailer_flags() {
        let parsed = Cli::try_parse_from([
            "kata-worker",
            "connect",
            "--control-url",
            "wss://127.0.0.1:8440",
            "--control-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--state-dir",
            "/tmp/kata-node-state",
            "--content-plane-url",
            "http://127.0.0.1:8450",
            "--isolation",
            "microvm",
            "--firecracker-jailer-bin",
            "/usr/bin/jailer",
            "--firecracker-jailer-uid",
            "10001",
            "--firecracker-jailer-gid",
            "10001",
            "--firecracker-jailer-chroot-base",
            "/srv/jailer",
            "--firecracker-jailer-new-pid-ns",
            "true",
            "--firecracker-jailer-cgroup-version",
            "2",
        ])
        .expect("connect with firecracker jailer flags must parse");
        let Command::Connect(args) = parsed.command else {
            panic!("expected Connect");
        };
        let cfg = resolve_firecracker_jailer_config(
            kata_types::sandbox::IsolationClass::MicroVm,
            args.firecracker_jailer_bin,
            args.firecracker_jailer_uid,
            args.firecracker_jailer_gid,
            args.firecracker_jailer_chroot_base,
            args.firecracker_jailer_netns,
            args.firecracker_jailer_new_pid_ns,
            args.firecracker_jailer_cgroup_version,
        )
        .expect("valid jailer config")
        .expect("jailer enabled");
        assert_eq!(cfg.uid, 10001);
        assert_eq!(cfg.gid, 10001);
        assert!(cfg.new_pid_ns);
        assert_eq!(cfg.cgroup_version.as_deref(), Some("2"));

        // Refuses jailer under OCI isolation class.
        let err = resolve_firecracker_jailer_config(
            kata_types::sandbox::IsolationClass::Oci,
            Some(PathBuf::from("/usr/bin/jailer")),
            Some(10001),
            Some(10001),
            Some(PathBuf::from("/srv/jailer")),
            None,
            true,
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("firecracker_jailer_requires_microvm"), "{err}");

        // Refuses incomplete jailer flags.
        let err = resolve_firecracker_jailer_config(
            kata_types::sandbox::IsolationClass::MicroVm,
            Some(PathBuf::from("/usr/bin/jailer")),
            Some(10001),
            None,
            Some(PathBuf::from("/srv/jailer")),
            None,
            true,
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("firecracker_jailer_incomplete"), "{err}");
    }

    #[test]
    fn env_publish_to_local_cas_is_verified_and_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let env_dir = dir.path().join("env-out");
        let cas_dir = dir.path().join("cas-data");
        std::fs::create_dir_all(&env_dir).unwrap();

        let payload = b"deterministic-erofs-test-payload";
        let sha = hex::encode(Sha256::digest(payload));
        std::fs::write(env_dir.join("env.erofs"), payload).unwrap();
        let manifest = serde_json::json!({
            "schema": 1,
            "label": "kata-test",
            "system": "x86_64-linux",
            "sha256": sha,
            "size_bytes": payload.len(),
            "roots": ["/nix/store/aaa-busybox"],
            "path_prepend": ["/nix/store/aaa-busybox/bin"],
            "closure_count": 1,
            "closure_store_paths": ["/nix/store/aaa-busybox"]
        });
        std::fs::write(
            env_dir.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();

        // First publish uploads & verifies.
        run_env_cmd(EnvCmd::Publish {
            manifest_or_dir: env_dir.clone(),
            erofs: None,
            r2_endpoint: None,
            r2_bucket: None,
            r2_region: "auto".into(),
            cas_dir: Some(cas_dir.clone()),
            format: OutputFormat::Json,
        })
        .expect("first publish succeeds");

        // Second publish is idempotent via HEAD.
        let rt = tokio::runtime::Runtime::new().unwrap();
        let report2 = rt.block_on(async {
            let policies = std::sync::Arc::new(kata_content_contract::AttemptPolicyRegistry::new());
            let cas = std::sync::Arc::new(
                kata_core::store::cas::CasStore::open(cas_dir.join("cas.db"), cas_dir.join("cas"))
                    .unwrap(),
            );
            let plane = kata_content_plane::local::LocalCasContentPlane::new(cas, policies);
            kata_worker::firecracker_driver::publish_erofs_env(
                &env_dir,
                None,
                &plane,
                "local-cas",
                "idempotent-check",
            )
            .await
            .unwrap()
        });
        assert!(report2.already_present);
        assert_eq!(report2.sha256, sha);

        // Tampered image must be refused fail-closed before touching CAS.
        std::fs::write(env_dir.join("env.erofs"), b"tampered-bytes").unwrap();
        let err = run_env_cmd(EnvCmd::Publish {
            manifest_or_dir: env_dir,
            erofs: None,
            r2_endpoint: None,
            r2_bucket: None,
            r2_region: "auto".into(),
            cas_dir: Some(cas_dir),
            format: OutputFormat::Text,
        })
        .expect_err("tampered env.erofs must be refused");
        assert!(err.to_string().contains("erofs_digest_mismatch"), "{err}");
    }

    #[test]
    fn connect_cli_parses_and_validates_gateway_warm_snapshots_and_build_cache_flags() {
        let base_connect = [
            "kata-worker",
            "connect",
            "--control-url",
            "wss://127.0.0.1:8440",
            "--control-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--state-dir",
            "/tmp/kata-node-state",
            "--content-plane-url",
            "http://127.0.0.1:8450",
        ];

        // 1. Firecracker warm snapshots + gateway-url parse cleanly.
        let parsed = Cli::try_parse_from(base_connect.into_iter().chain([
            "--isolation",
            "microvm",
            "--gateway-url",
            "https://gw.example.test",
            "--firecracker-warm-snapshots",
            "--firecracker-snapshot-dir",
            "/mnt/nvme/fc-snaps",
            "--firecracker-snapshot-max-entries",
            "4",
        ]))
        .expect("parse microvm connect with warm snapshots and gateway-url");
        let Command::Connect(args) = parsed.command else {
            panic!("expected Connect");
        };
        assert_eq!(args.gateway_url, vec!["https://gw.example.test"]);
        assert!(args.firecracker_warm_snapshots);
        assert_eq!(
            args.firecracker_snapshot_dir,
            Some(PathBuf::from("/mnt/nvme/fc-snaps"))
        );
        assert_eq!(args.firecracker_snapshot_max_entries, Some(4));

        let test_dirs = WorkerReservedDirs {
            state: Path::new("/tmp/state"),
            identity: Path::new("/tmp/state-identity"),
            firecracker_cache: None,
            main_data: None,
            firecracker_snapshot: None,
        };
        let ws_cfg = resolve_firecracker_warm_snapshots_config(
            kata_types::sandbox::IsolationClass::MicroVm,
            false,
            &test_dirs,
            true,
            None,
            None,
        )
        .expect("default warm snapshots valid")
        .expect("Some(options)");
        assert_eq!(
            ws_cfg.snapshot_dir,
            Some(PathBuf::from("/tmp/state/fc-snapshots"))
        );
        assert_eq!(
            ws_cfg.config.max_entries,
            kata_worker::firecracker_snapshot::DEFAULT_WARM_SNAPSHOT_MAX_ENTRIES
        );
        assert!(ws_cfg.config.capture_on_miss);

        // Fail-closed warm snapshot refusals.
        assert!(
            resolve_firecracker_warm_snapshots_config(
                kata_types::sandbox::IsolationClass::Oci,
                false,
                &test_dirs,
                true,
                None,
                None,
            )
            .unwrap_err()
            .to_string()
            .contains("firecracker_warm_snapshots_requires_microvm")
        );
        assert!(
            resolve_firecracker_warm_snapshots_config(
                kata_types::sandbox::IsolationClass::MicroVm,
                true,
                &test_dirs,
                true,
                None,
                None,
            )
            .unwrap_err()
            .to_string()
            .contains("firecracker_warm_snapshots_incompatible_with_jailer")
        );
        assert!(
            resolve_firecracker_warm_snapshots_config(
                kata_types::sandbox::IsolationClass::MicroVm,
                false,
                &test_dirs,
                false,
                Some(PathBuf::from("/tmp/snaps")),
                None,
            )
            .unwrap_err()
            .to_string()
            .contains("firecracker_warm_snapshots_incomplete")
        );
        assert!(
            resolve_firecracker_warm_snapshots_config(
                kata_types::sandbox::IsolationClass::MicroVm,
                false,
                &test_dirs,
                true,
                None,
                Some(0),
            )
            .unwrap_err()
            .to_string()
            .contains("firecracker_warm_snapshots_invalid")
        );
        assert!(
            resolve_firecracker_warm_snapshots_config(
                kata_types::sandbox::IsolationClass::MicroVm,
                false,
                &test_dirs,
                true,
                Some(PathBuf::from("/tmp/state")),
                None,
            )
            .unwrap_err()
            .to_string()
            .contains("firecracker_warm_snapshots_dir_collision")
        );

        // 2. Build-cache proxy local & R2 flags parse and validate fail-closed.
        let tmp = tempfile::tempdir().unwrap();
        let bc_dir = tmp.path().join("bc");
        let custom_snap_dir = tmp.path().join("custom-snaps");
        let bc_reserved = WorkerReservedDirs {
            state: Path::new("/tmp/state"),
            identity: Path::new("/tmp/state-identity"),
            firecracker_cache: None,
            main_data: None,
            firecracker_snapshot: Some(custom_snap_dir.as_path()),
        };
        let parsed_oci = Cli::try_parse_from(base_connect.into_iter().chain([
            "--isolation",
            "oci",
            "--build-cache-dir",
            bc_dir.to_str().unwrap(),
        ]))
        .expect("parse oci connect with --build-cache-dir");
        let Command::Connect(oci_args) = parsed_oci.command else {
            panic!("expected Connect");
        };
        let store = resolve_build_cache_store(
            kata_types::sandbox::IsolationClass::Oci,
            &bc_reserved,
            oci_args.build_cache_dir,
            oci_args.build_cache_r2,
            None,
            None,
            "auto",
        )
        .expect("valid local build cache")
        .expect("Some(store)");
        assert_eq!(
            store.backend_name(),
            kata_content_plane::build_cache::LOCAL_BUILD_CACHE_BACKEND
        );
        // Freshly created --build-cache-dir must be 0700 so restart re-opens cleanly.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::symlink_metadata(&bc_dir)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        resolve_build_cache_store(
            kata_types::sandbox::IsolationClass::Oci,
            &bc_reserved,
            Some(bc_dir.clone()),
            false,
            None,
            None,
            "auto",
        )
        .expect("idempotent re-open of 0700 build cache");

        // Collision with explicit --firecracker-snapshot-dir refused fail-closed.
        assert!(
            resolve_build_cache_store(
                kata_types::sandbox::IsolationClass::Oci,
                &bc_reserved,
                Some(custom_snap_dir.clone()),
                false,
                None,
                None,
                "auto",
            )
            .map(|_| ())
            .expect_err("build cache colliding with --firecracker-snapshot-dir must refuse")
            .to_string()
            .contains("build_cache_dir_collision")
        );

        // Ambiguous local + R2 refused.
        assert!(
            resolve_build_cache_store(
                kata_types::sandbox::IsolationClass::Oci,
                &bc_reserved,
                Some(bc_dir.clone()),
                true,
                Some("https://acct.r2.cloudflarestorage.com"),
                Some("bucket"),
                "auto",
            )
            .map(|_| ())
            .expect_err("ambiguous build cache must refuse")
            .to_string()
            .contains("build_cache_config_ambiguous")
        );
        // Build cache under microvm is now supported cleanly (ADR 0006 + ADR 0007).
        let microvm_bc_store = resolve_build_cache_store(
            kata_types::sandbox::IsolationClass::MicroVm,
            &bc_reserved,
            Some(bc_dir),
            false,
            None,
            None,
            "auto",
        )
        .expect("build cache under microvm must be accepted")
        .expect("Some(store)");
        assert_eq!(
            microvm_bc_store.backend_name(),
            kata_content_plane::build_cache::LOCAL_BUILD_CACHE_BACKEND
        );

        // Firecracker R2 sync flag parses and validates fail-closed.
        let parsed_r2_sync = Cli::try_parse_from(base_connect.into_iter().chain([
            "--isolation",
            "microvm",
            "--firecracker-r2-sync",
            "--r2-endpoint",
            "https://acct.r2.cloudflarestorage.com",
            "--r2-bucket",
            "kata-cas",
        ]))
        .expect("parse microvm connect with --firecracker-r2-sync");
        let Command::Connect(r2_sync_args) = parsed_r2_sync.command else {
            panic!("expected Connect");
        };
        assert!(r2_sync_args.firecracker_r2_sync);
        assert!(
            resolve_firecracker_r2_sync(
                kata_types::sandbox::IsolationClass::Oci,
                true,
                Some("https://acct.r2.cloudflarestorage.com"),
                Some("bucket"),
                "auto",
            )
            .unwrap_err()
            .to_string()
            .contains("firecracker_r2_sync_requires_microvm")
        );
        assert!(
            resolve_firecracker_r2_sync(
                kata_types::sandbox::IsolationClass::MicroVm,
                true,
                None,
                Some("bucket"),
                "auto",
            )
            .unwrap_err()
            .to_string()
            .contains("firecracker_r2_sync_incomplete")
        );
        assert!(
            resolve_firecracker_r2_sync(
                kata_types::sandbox::IsolationClass::MicroVm,
                true,
                Some("https://acct.r2.cloudflarestorage.com"),
                Some("bucket"),
                "  ",
            )
            .unwrap_err()
            .to_string()
            .contains("firecracker_r2_sync_incomplete")
        );
        // R2 build cache without endpoint/bucket refused.
        assert!(
            resolve_build_cache_store(
                kata_types::sandbox::IsolationClass::Oci,
                &bc_reserved,
                None,
                true,
                None,
                Some("bucket"),
                "auto",
            )
            .map(|_| ())
            .expect_err("incomplete r2 build cache must refuse")
            .to_string()
            .contains("build_cache_r2_incomplete")
        );
        // Invalid gateway URL refused.
        assert!(kata_worker::remote_node::validate_gateway_url("ftp://bad.example").is_err());
        assert!(
            kata_worker::remote_node::validate_gateway_url("https://user:pw@gw.example").is_err()
        );
        assert_eq!(
            kata_worker::remote_node::validate_gateway_url("https://gw.example/").unwrap(),
            "https://gw.example"
        );
        // Hybrid multi-gateway allowlist: comma-separated & repeatable CLI forms, failing closed
        // on empty or malformed entries.
        assert_eq!(
            kata_worker::remote_node::validate_gateway_urls(
                "https://edge.example.test/, http://100.95.154.4:47166/"
            )
            .unwrap(),
            "https://edge.example.test,http://100.95.154.4:47166"
        );
        assert!(
            kata_worker::remote_node::validate_gateway_urls("https://edge.example.test,").is_err()
        );
        assert!(
            kata_worker::remote_node::validate_gateway_urls(
                "https://edge.example.test,ftp://bad.example"
            )
            .is_err()
        );
        let multi = Cli::try_parse_from([
            "kata-worker",
            "connect",
            "--control-url",
            "wss://ctrl.example.test/internal/node-ws",
            "--control-pubkey",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--state-dir",
            "/tmp/state",
            "--gateway-url",
            "https://edge.example.test,http://100.95.154.4:47166",
            "--gateway-url",
            "https://second.example.test",
        ])
        .expect("parse multi-gateway connect args");
        let Command::Connect(multi_args) = multi.command else {
            panic!("expected Connect");
        };
        assert_eq!(
            multi_args.gateway_url,
            vec![
                "https://edge.example.test",
                "http://100.95.154.4:47166",
                "https://second.example.test",
            ]
        );
    }
}
