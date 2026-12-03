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

impl From<IsolationClassArg> for kata_types::sandbox::IsolationClass {
    fn from(value: IsolationClassArg) -> Self {
        match value {
            IsolationClassArg::Oci => Self::Oci,
            IsolationClassArg::Microvm => Self::MicroVm,
        }
    }
}

#[derive(Debug, Args)]
struct ConnectArgs {
    /// Outbound WebSocket URL of `kata-control` (`ws://...` or `wss://...`).
    #[arg(long, env = "KATA_CONTROL_URL")]
    control_url: String,
    /// Pinned Ed25519 verifying key of `kata-control` (64 hex chars or `.pub` path).
    #[arg(long, env = "KATA_CONTROL_PUBKEY")]
    control_pubkey: String,
    /// Owner-only state directory holding `node.ed25519.key`, `intake_journal.db`, and `incarnation.txt`.
    #[arg(long, env = "KATA_STATE_DIR")]
    state_dir: PathBuf,
    /// Optional path to the node's Ed25519 key file (defaults to `<state_dir>/node.ed25519.key`).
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
    /// Optional path to `kata-provider-firecracker` (for `--isolation microvm`).
    #[arg(long, env = "KATA_FIRECRACKER_PROVIDER_BIN")]
    firecracker_provider_bin: Option<PathBuf>,
    /// Optional path to static musl `kata-vm-init` (for `--isolation microvm`).
    #[arg(long, env = "KATA_FIRECRACKER_INIT_BIN")]
    firecracker_init_bin: Option<PathBuf>,
    /// Optional path to static musl `kata-toolhost` (for `--isolation microvm` agent turns).
    #[arg(long, env = "KATA_FIRECRACKER_TOOLHOST_BIN")]
    firecracker_toolhost_bin: Option<PathBuf>,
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
        /// Source directory containing `kata-provider-<name>` (and `kata-oci-hook`, `toolhost/kata-toolhost`).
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
    // Before anything reads the environment or opens a file: this daemon's Code
    // Mode interpreter process is this executable, re-executed.
    kata_code_mode_host::run_if_interpreter();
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
            let key_path = out_dir.join("node.ed25519.key");
            let sk = kata_worker::remote_node::load_or_create_node_key(&key_path)?;
            println!("{}", hex::encode(sk.verifying_key().to_bytes()));
            Ok(())
        }
        Command::Connect(args) => {
            let ConnectArgs {
                control_url,
                control_pubkey,
                state_dir,
                node_key_file,
                main_data_dir,
                content_plane_url,
                content_plane_token,
                slots,
                heartbeat_ms,
                isolation,
                firecracker_provider_bin,
                firecracker_init_bin,
                firecracker_toolhost_bin,
            } = *args;
            let control_public_key =
                kata_worker::remote_node::parse_verifying_key_or_file(&control_pubkey)?;
            let key_path = node_key_file.unwrap_or_else(|| state_dir.join("node.ed25519.key"));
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
            let firecracker_binaries = match isolation_class {
                kata_types::sandbox::IsolationClass::Oci => None,
                kata_types::sandbox::IsolationClass::MicroVm => Some(
                    kata_worker::firecracker_driver::FirecrackerBinaries::resolve(
                        firecracker_provider_bin,
                        firecracker_init_bin,
                        firecracker_toolhost_bin,
                    )?,
                ),
            };
            let cfg = kata_worker::remote_node::RemoteNodeConnectConfig {
                control_url,
                control_public_key,
                node_key_file: key_path,
                state_dir,
                planes,
                slots,
                heartbeat_period: std::time::Duration::from_millis(heartbeat_ms.max(100)),
                logins_dir: kata_worker::owner_home::KataLoginsDir::resolve(),
                isolation_class,
                firecracker_binaries,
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
}
