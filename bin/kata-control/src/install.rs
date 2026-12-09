//! Self-installing Linux deployment engine (`kata-control install`, ADR 0003 §10 Stage R).
//!
//! Atomically stages kata binaries and guest/toolhost assets, creates or verifies
//! owner-only (`0700`) state/config/data/identity directories and (`0600`)
//! environment/secret files without following symlinks or weakening permissions,
//! renders hardened systemd unit files, and optionally activates them via `systemctl`.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Component, Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use clap::{Args, ValueEnum};
use kata_crypto::SigningKey;
use serde::Serialize;

const DEFAULT_API_BIND: &str = "127.0.0.1:8400";
const DEFAULT_NODE_SESSION_BIND: &str = "127.0.0.1:8440";
const DEFAULT_CONTENT_PLANE_BIND: &str = "127.0.0.1:8450";
const DEFAULT_GATEWAY_BIND: &str = "127.0.0.1:8460";
const DEFAULT_WORKER_SLOTS: u32 = 2;

const REQUIRED_HOST_BINS: &[&str] = &["kata", "kata-control", "kata-effects", "kata-worker"];
const REQUIRED_GUEST_BINS: &[&str] = &["kata-toolhost", "kata-harness", "kata-vm-init"];
const OPTIONAL_PROVIDER_BINS: &[&str] = &["kata-provider-youki", "kata-oci-hook"];
const OPTIONAL_HOST_BINS: &[&str] = &["kata-provider-firecracker"];

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum InstallMode {
    User,
    System,
}

impl InstallMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::System => "system",
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Args)]
pub(crate) struct InstallArgs {
    /// Target systemd mode (`user` for `systemd --user`, `system` for host-wide units).
    #[arg(long, value_enum, default_value_t = InstallMode::User)]
    pub mode: InstallMode,

    /// Directory containing built kata binaries and `provider-src` (defaults to the
    /// directory containing the running `kata-control` binary).
    #[arg(long)]
    pub source_dir: Option<PathBuf>,

    /// Destination directory for staged executables (`~/.local/bin` or `/usr/local/bin`).
    #[arg(long)]
    pub bin_dir: Option<PathBuf>,

    /// Destination config directory (`~/.config/kata` or `/etc/kata`).
    #[arg(long)]
    pub config_dir: Option<PathBuf>,

    /// Destination state/data root (`~/.local/share/kata` or `/var/lib`).
    #[arg(long)]
    pub data_dir: Option<PathBuf>,

    /// Destination systemd unit directory (`~/.config/systemd/user` or `/etc/systemd/system`).
    #[arg(long)]
    pub systemd_dir: Option<PathBuf>,

    /// Optional Model Gateway base URL (`http://...` or `https://...`).
    #[arg(long)]
    pub gateway_url: Option<String>,

    /// Also stage `kata-gateway`, its state/env files, and `kata-gateway.service`.
    #[arg(long)]
    pub with_gateway: bool,

    /// Concurrent capsule slots for `kata-worker` (default 2; preserved from existing
    /// `worker.env` on re-install when omitted).
    #[arg(long)]
    pub worker_slots: Option<u32>,

    /// Validate inputs and print the complete installation plan without modifying disk
    /// or invoking `systemctl`.
    #[arg(long)]
    pub dry_run: bool,

    /// Emit the installation plan / result as JSON.
    #[arg(long)]
    pub json: bool,

    /// Skip `systemctl daemon-reload`, `enable`, and `restart` (for containers and tests).
    #[arg(long)]
    pub no_systemctl: bool,
}

#[derive(Clone, Debug, Serialize)]
struct PlannedDir {
    path: PathBuf,
    mode: String,
    owner_only: bool,
    action: &'static str,
}

#[derive(Clone, Debug, Serialize)]
struct PlannedBinary {
    name: String,
    source: PathBuf,
    destination: PathBuf,
    mode: &'static str,
}

#[derive(Clone, Debug, Serialize)]
struct PlannedFile {
    path: PathBuf,
    mode: String,
    action: &'static str,
}

#[derive(Clone, Debug, Serialize)]
struct PlannedUnit {
    name: String,
    path: PathBuf,
    mode: &'static str,
    #[serde(skip)]
    content: String,
}

#[derive(Debug, Serialize)]
struct InstallPlan {
    mode: InstallMode,
    dry_run: bool,
    source_dir: PathBuf,
    bin_dir: PathBuf,
    config_dir: PathBuf,
    data_dir: PathBuf,
    systemd_dir: PathBuf,
    runtime_dir: PathBuf,
    gateway_url: Option<String>,
    with_gateway: bool,
    worker_slots: u32,
    directories: Vec<PlannedDir>,
    binaries: Vec<PlannedBinary>,
    identity_dir: PlannedFile,
    config_files: Vec<PlannedFile>,
    units: Vec<PlannedUnit>,
    systemctl_commands: Vec<Vec<String>>,
}

struct Layout {
    mode: InstallMode,
    source_dir: PathBuf,
    bin_dir: PathBuf,
    config_dir: PathBuf,
    data_dir: PathBuf,
    systemd_dir: PathBuf,
    runtime_dir: PathBuf,
    control_state: PathBuf,
    control_data: PathBuf,
    control_identity: PathBuf,
    worker_state: PathBuf,
    worker_data: PathBuf,
    worker_identity: PathBuf,
    worker_providers: PathBuf,
    effects_state: PathBuf,
    gateway_state: PathBuf,
    gateway_data: PathBuf,
    gateway_identity: PathBuf,
    provider_src_dir: PathBuf,
    toolhost_dir: PathBuf,
    effects_socket: PathBuf,
    gateway_url: Option<String>,
    gateway_url_explicit: bool,
    with_gateway: bool,
    worker_slots: u32,
    worker_slots_explicit: bool,
}

pub(crate) fn run_install(args: InstallArgs) -> Result<()> {
    let layout = resolve_layout(&args)?;
    let binaries = resolve_binaries(&layout)?;
    validate_target_invariants(&layout, &binaries)?;

    if layout.mode == InstallMode::System && !args.no_systemctl && !args.dry_run {
        verify_system_users(layout.with_gateway)?;
    }

    let units = render_all_units(&layout);
    let directories = build_directory_plan(&layout);
    let config_files = build_config_file_plan(&layout);
    let identity_action = if layout.control_identity.join("control.ed25519.key").exists() {
        "preserve"
    } else {
        "create"
    };
    let systemctl_commands = build_systemctl_commands(&layout, &units, args.no_systemctl);

    let plan = InstallPlan {
        mode: layout.mode,
        dry_run: args.dry_run,
        source_dir: layout.source_dir.clone(),
        bin_dir: layout.bin_dir.clone(),
        config_dir: layout.config_dir.clone(),
        data_dir: layout.data_dir.clone(),
        systemd_dir: layout.systemd_dir.clone(),
        runtime_dir: layout.runtime_dir.clone(),
        gateway_url: layout.gateway_url.clone(),
        with_gateway: layout.with_gateway,
        worker_slots: layout.worker_slots,
        directories,
        binaries,
        identity_dir: PlannedFile {
            path: layout.control_identity.clone(),
            mode: "0700".to_owned(),
            action: identity_action,
        },
        config_files,
        units,
        systemctl_commands,
    };

    if args.dry_run {
        emit_plan(&plan, args.json)?;
        return Ok(());
    }

    apply_install(&layout, &plan, args.no_systemctl)?;
    emit_plan(&plan, args.json)?;
    Ok(())
}

fn resolve_layout(args: &InstallArgs) -> Result<Layout> {
    if let Some(slots) = args.worker_slots
        && slots == 0
    {
        bail!("--worker-slots must be at least 1 (got 0)");
    }

    let validated_gateway_url = match args.gateway_url.as_deref() {
        Some(raw) => Some(validate_gateway_url(raw)?),
        None => None,
    };
    let gateway_url_explicit = validated_gateway_url.is_some();
    let default_gateway_url = validated_gateway_url.or_else(|| {
        args.with_gateway
            .then(|| format!("http://{DEFAULT_GATEWAY_BIND}"))
    });

    let source_dir = if let Some(dir) = &args.source_dir {
        dir.clone()
    } else {
        let exe = std::env::current_exe()
            .context("resolve current executable path for default --source-dir")?;
        exe.parent()
            .ok_or_else(|| {
                anyhow::anyhow!("current executable {} has no parent dir", exe.display())
            })?
            .to_path_buf()
    };
    if !source_dir.is_dir() {
        bail!(
            "--source-dir {} does not exist or is not a directory",
            source_dir.display()
        );
    }

    let (bin_dir, config_dir, data_dir, systemd_dir, runtime_dir) = match args.mode {
        InstallMode::User => {
            let home = env_path("HOME");
            let xdg_config =
                env_path("XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|h| h.join(".config")));
            let xdg_data =
                env_path("XDG_DATA_HOME").or_else(|| home.as_ref().map(|h| h.join(".local/share")));
            let bin_dir = match &args.bin_dir {
                Some(p) => p.clone(),
                None => home
                    .as_ref()
                    .map(|h| h.join(".local/bin"))
                    .ok_or_else(|| anyhow::anyhow!("HOME is unset; pass --bin-dir explicitly"))?,
            };
            let config_dir = match &args.config_dir {
                Some(p) => p.clone(),
                None => xdg_config.as_ref().map(|c| c.join("kata")).ok_or_else(|| {
                    anyhow::anyhow!("HOME/XDG_CONFIG_HOME unset; pass --config-dir explicitly")
                })?,
            };
            let data_dir = match &args.data_dir {
                Some(p) => p.clone(),
                None => xdg_data.as_ref().map(|d| d.join("kata")).ok_or_else(|| {
                    anyhow::anyhow!("HOME/XDG_DATA_HOME unset; pass --data-dir explicitly")
                })?,
            };
            let systemd_dir = match &args.systemd_dir {
                Some(p) => p.clone(),
                None => xdg_config
                    .as_ref()
                    .map(|c| c.join("systemd/user"))
                    .ok_or_else(|| {
                        anyhow::anyhow!("HOME/XDG_CONFIG_HOME unset; pass --systemd-dir explicitly")
                    })?,
            };
            let runtime_dir = if args.data_dir.is_some() {
                data_dir.join("run")
            } else {
                env_path("XDG_RUNTIME_DIR").map_or_else(|| data_dir.join("run"), |r| r.join("kata"))
            };
            (bin_dir, config_dir, data_dir, systemd_dir, runtime_dir)
        }
        InstallMode::System => {
            let bin_dir = args
                .bin_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("/usr/local/bin"));
            let config_dir = args
                .config_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("/etc/kata"));
            let data_dir = args
                .data_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("/var/lib"));
            let systemd_dir = args
                .systemd_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("/etc/systemd/system"));
            let runtime_dir = if args.data_dir.is_some() {
                data_dir.join("run")
            } else {
                PathBuf::from("/run/kata-effects")
            };
            (bin_dir, config_dir, data_dir, systemd_dir, runtime_dir)
        }
    };

    for (label, p) in [
        ("--source-dir", &source_dir),
        ("--bin-dir", &bin_dir),
        ("--config-dir", &config_dir),
        ("--data-dir", &data_dir),
        ("--systemd-dir", &systemd_dir),
        ("runtime_dir", &runtime_dir),
    ] {
        reject_unsafe_path_chars(label, p)?;
    }

    let (control_state, worker_state, effects_state, gateway_state, provider_src_dir) =
        match args.mode {
            InstallMode::User => (
                data_dir.join("control"),
                data_dir.join("worker"),
                data_dir.join("effects"),
                data_dir.join("gateway"),
                data_dir.join("provider-src"),
            ),
            InstallMode::System => {
                let provider_src = if data_dir == Path::new("/var/lib") {
                    data_dir.join("kata-node/provider-src")
                } else {
                    data_dir.join("provider-src")
                };
                (
                    data_dir.join("kata-control"),
                    data_dir.join("kata-node"),
                    data_dir.join("kata-effects"),
                    data_dir.join("kata-gateway"),
                    provider_src,
                )
            }
        };

    // Preserve existing worker slot configuration on re-install when `--worker-slots`
    // is omitted. Symlink/permission checks run in `validate_target_invariants` right
    // after layout resolution, so only peek when the path is a regular non-symlink file.
    let worker_env_path = config_dir.join("worker.env");
    let preserved_slots = if args.worker_slots.is_none() {
        peek_existing_env_value(&worker_env_path, "KATA_NODE_SLOTS")
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&n| n >= 1)
    } else {
        None
    };
    let worker_slots = args
        .worker_slots
        .or(preserved_slots)
        .unwrap_or(DEFAULT_WORKER_SLOTS);

    // Preserve existing KATA_GATEWAY_URL on re-install when neither --gateway-url
    // nor --with-gateway was passed, so refreshed units keep the configured URL.
    let effective_gateway_url = default_gateway_url.or_else(|| {
        peek_existing_env_value(&config_dir.join("control.env"), "KATA_GATEWAY_URL")
            .and_then(|v| validate_gateway_url(&v).ok())
    });

    Ok(Layout {
        mode: args.mode,
        source_dir,
        bin_dir,
        config_dir,
        data_dir,
        systemd_dir,
        control_data: control_state.join("data"),
        control_identity: control_state.join("identity"),
        worker_data: worker_state.join("data"),
        worker_identity: worker_state.join("identity"),
        worker_providers: worker_state.join("providers"),
        gateway_data: gateway_state.join("data"),
        gateway_identity: gateway_state.join("identity"),
        toolhost_dir: provider_src_dir.join("toolhost"),
        effects_socket: runtime_dir.join("effects.sock"),
        runtime_dir,
        control_state,
        worker_state,
        effects_state,
        gateway_state,
        provider_src_dir,
        gateway_url: effective_gateway_url,
        gateway_url_explicit,
        with_gateway: args.with_gateway,
        worker_slots,
        worker_slots_explicit: args.worker_slots.is_some(),
    })
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn reject_unsafe_path_chars(label: &str, path: &Path) -> Result<()> {
    let raw = path.to_string_lossy();
    if raw.is_empty() {
        bail!("{label} path must not be empty");
    }
    if raw.contains(['\n', '\r', '\0']) {
        bail!("{label} path must not contain control or newline characters");
    }
    Ok(())
}

pub(crate) fn validate_gateway_url(raw: &str) -> Result<String> {
    if raw.is_empty() {
        bail!("invalid --gateway-url: URL must not be empty");
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("invalid --gateway-url `{raw}`: must not contain whitespace or control characters");
    }
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .ok_or_else(|| {
            anyhow::anyhow!("invalid --gateway-url `{raw}`: expected http:// or https:// scheme")
        })?;
    if rest.contains(['?', '#']) {
        bail!("invalid --gateway-url `{raw}`: base URL must not contain query or fragment");
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        bail!("invalid --gateway-url `{raw}`: missing host");
    }
    if authority.contains('@') {
        bail!("invalid --gateway-url `{raw}`: must not embed credentials in URL authority");
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            bail!("invalid --gateway-url `{raw}`: unterminated IPv6 literal");
        };
        if ipv6.is_empty() {
            bail!("invalid --gateway-url `{raw}`: empty IPv6 literal");
        }
        let port = match tail {
            "" => None,
            t => match t.strip_prefix(':') {
                Some(p) => Some(p),
                None => bail!("invalid --gateway-url `{raw}`: malformed IPv6 authority"),
            },
        };
        (ipv6, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        bail!("invalid --gateway-url `{raw}`: malformed host `{host}`");
    }
    if let Some(port_str) = port_opt {
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid --gateway-url `{raw}`: invalid port `{port_str}`"))?;
        if port == 0 {
            bail!("invalid --gateway-url `{raw}`: port must be non-zero");
        }
    }
    Ok(raw.trim_end_matches('/').to_owned())
}

fn resolve_binaries(layout: &Layout) -> Result<Vec<PlannedBinary>> {
    let mut planned = Vec::new();

    for &name in REQUIRED_HOST_BINS {
        let src = find_host_binary(&layout.source_dir, name)?;
        planned.push(PlannedBinary {
            name: name.to_owned(),
            source: src,
            destination: layout.bin_dir.join(name),
            mode: "0755",
        });
    }

    if layout.with_gateway {
        let src = find_host_binary(&layout.source_dir, "kata-gateway")?;
        planned.push(PlannedBinary {
            name: "kata-gateway".to_owned(),
            source: src,
            destination: layout.bin_dir.join("kata-gateway"),
            mode: "0755",
        });
    }

    for &name in REQUIRED_GUEST_BINS {
        let src = find_guest_binary(&layout.source_dir, name)?;
        planned.push(PlannedBinary {
            name: format!("provider-src/toolhost/{name}"),
            source: src.clone(),
            destination: layout.toolhost_dir.join(name),
            mode: "0755",
        });
        planned.push(PlannedBinary {
            name: name.to_owned(),
            source: src,
            destination: layout.bin_dir.join(name),
            mode: "0755",
        });
    }

    for &name in OPTIONAL_PROVIDER_BINS {
        if let Some(src) = find_optional_provider_binary(&layout.source_dir, name) {
            planned.push(PlannedBinary {
                name: format!("provider-src/{name}"),
                source: src.clone(),
                destination: layout.provider_src_dir.join(name),
                mode: "0755",
            });
            planned.push(PlannedBinary {
                name: name.to_owned(),
                source: src,
                destination: layout.bin_dir.join(name),
                mode: "0755",
            });
        }
    }

    for &name in OPTIONAL_HOST_BINS {
        if let Ok(src) = find_host_binary(&layout.source_dir, name) {
            planned.push(PlannedBinary {
                name: name.to_owned(),
                source: src,
                destination: layout.bin_dir.join(name),
                mode: "0755",
            });
        }
    }

    Ok(planned)
}

fn is_regular_source_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file())
}

fn find_host_binary(source_dir: &Path, name: &str) -> Result<PathBuf> {
    let candidates = [source_dir.join(name), source_dir.join("bin").join(name)];
    for cand in candidates {
        if is_regular_source_file(&cand) {
            return Ok(cand);
        }
    }
    bail!(
        "missing required binary `{name}` in source directory {}",
        source_dir.display()
    );
}

fn find_guest_binary(source_dir: &Path, name: &str) -> Result<PathBuf> {
    let mut candidates = vec![
        source_dir.join("provider-src/toolhost").join(name),
        source_dir.join("toolhost").join(name),
        source_dir
            .join("../share/kata/provider-source/toolhost")
            .join(name),
    ];
    if name == "kata-vm-init" {
        candidates.push(source_dir.join("../share/kata/microvm").join(name));
    }
    if let Some(profile) = source_dir.file_name().and_then(|n| n.to_str())
        && matches!(profile, "release" | "debug")
    {
        candidates.push(
            source_dir
                .join("../x86_64-unknown-linux-musl")
                .join(profile)
                .join(name),
        );
    }
    candidates.push(source_dir.join(name));
    candidates.push(source_dir.join("bin").join(name));

    for cand in candidates {
        if is_regular_source_file(&cand) {
            return Ok(cand);
        }
    }
    bail!(
        "missing required guest binary `{name}` (expected under provider-src/toolhost/{name}) in \
         source directory {}",
        source_dir.display()
    );
}

fn find_optional_provider_binary(source_dir: &Path, name: &str) -> Option<PathBuf> {
    let candidates = [
        source_dir.join("provider-src").join(name),
        source_dir.join("../share/kata/provider-source").join(name),
        source_dir.join(name),
        source_dir.join("bin").join(name),
    ];
    candidates.into_iter().find(|c| is_regular_source_file(c))
}

fn target_dirs_with_policy(layout: &Layout) -> Vec<(PathBuf, u32, bool)> {
    let mut dirs = vec![
        (layout.bin_dir.clone(), 0o755, false),
        (layout.systemd_dir.clone(), 0o755, false),
    ];

    let config_owner_only = layout.mode == InstallMode::User;
    dirs.push((
        layout.config_dir.clone(),
        if config_owner_only { 0o700 } else { 0o755 },
        config_owner_only,
    ));

    let data_root_owner_only = layout.mode == InstallMode::User;
    dirs.push((
        layout.data_dir.clone(),
        if data_root_owner_only { 0o700 } else { 0o755 },
        data_root_owner_only,
    ));

    let provider_owner_only = layout.mode == InstallMode::User;
    let provider_mode = if provider_owner_only { 0o700 } else { 0o755 };
    dirs.push((
        layout.provider_src_dir.clone(),
        provider_mode,
        provider_owner_only,
    ));
    dirs.push((
        layout.toolhost_dir.clone(),
        provider_mode,
        provider_owner_only,
    ));

    let mut owner_only_dirs = vec![
        layout.runtime_dir.clone(),
        layout.control_state.clone(),
        layout.control_data.clone(),
        layout.control_identity.clone(),
        layout.worker_state.clone(),
        layout.worker_data.clone(),
        layout.worker_identity.clone(),
        layout.worker_providers.clone(),
        layout.effects_state.clone(),
    ];
    if layout.with_gateway {
        owner_only_dirs.push(layout.gateway_state.clone());
        owner_only_dirs.push(layout.gateway_data.clone());
        owner_only_dirs.push(layout.gateway_identity.clone());
    }
    for dir in owner_only_dirs {
        dirs.push((dir, 0o700, true));
    }
    dirs
}

fn validate_target_invariants(layout: &Layout, binaries: &[PlannedBinary]) -> Result<()> {
    for (dir, _mode, owner_only) in target_dirs_with_policy(layout) {
        reject_symlink_dir_chain(&dir)?;
        if owner_only {
            verify_existing_owner_only_dir(&dir)?;
        }
    }

    for bin in binaries {
        reject_symlink_or_non_file(&bin.destination)?;
    }

    for unit_name in unit_names(layout.with_gateway) {
        reject_symlink_or_non_file(&layout.systemd_dir.join(unit_name))?;
    }

    reject_symlink_or_non_file(&layout.config_dir.join("kata.toml"))?;
    reject_symlink_or_non_file(&layout.control_identity.join("control.ed25519.pub"))?;
    reject_symlink_or_non_file(&layout.worker_state.join("control.ed25519.pub"))?;

    let mut secret_files = vec![
        layout.config_dir.join("control.env"),
        layout.config_dir.join("worker.env"),
        layout.config_dir.join("effects.env"),
        layout.control_identity.join("control.ed25519.key"),
        layout.control_identity.join("IDENTITY_FORMAT"),
    ];
    if layout.with_gateway {
        secret_files.push(layout.config_dir.join("gateway.env"));
    }
    for file in secret_files {
        verify_existing_owner_only_file(&file)?;
    }

    Ok(())
}

fn lexical_normalize(path: &Path) -> PathBuf {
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
    normalized
}

fn reject_symlink_dir_chain(path: &Path) -> Result<()> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolve current working directory")?
            .join(path)
    };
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
                                "refusing symlink in target directory {}: {} is a symlink",
                                path.display(),
                                cur.display()
                            );
                        }
                        Ok(meta) if !meta.is_dir() => {
                            bail!(
                                "target directory {} has non-directory component {}",
                                path.display(),
                                cur.display()
                            );
                        }
                        Ok(_) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                        Err(err) => {
                            return Err(err)
                                .with_context(|| format!("inspect target path {}", cur.display()));
                        }
                    }
                }
            }
        }
        Ok(())
    };
    check_prefixes(&abs)?;
    let normalized = lexical_normalize(&abs);
    if normalized != abs {
        check_prefixes(&normalized)?;
    }
    Ok(())
}

fn reject_symlink_or_non_file(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing symlink target file {}", path.display());
        }
        Ok(meta) if !meta.is_file() => {
            bail!(
                "refusing non-regular target file {} (expected regular file)",
                path.display()
            );
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("inspect target file {}", path.display())),
    }
}

fn verify_existing_owner_only_dir(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing symlink directory {}", path.display());
            }
            if !meta.is_dir() {
                bail!("expected directory at {}", path.display());
            }
            #[cfg(unix)]
            {
                let euid = nix::unistd::geteuid().as_raw();
                let mode = meta.mode() & 0o7777;
                if meta.uid() != euid || mode & 0o7077 != 0 {
                    bail!(
                        "refusing pre-existing directory {} with unsafe ownership/mode \
                         (uid={} mode={mode:04o}); expected uid {euid} and owner-only 0700",
                        path.display(),
                        meta.uid()
                    );
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("inspect directory {}", path.display())),
    }
}

fn verify_existing_owner_only_file(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing symlink secret/env file {}", path.display());
            }
            if !meta.is_file() {
                bail!("expected regular file at {}", path.display());
            }
            #[cfg(unix)]
            {
                let euid = nix::unistd::geteuid().as_raw();
                let mode = meta.mode() & 0o7777;
                if meta.uid() != euid || mode & 0o7177 != 0 {
                    bail!(
                        "refusing pre-existing env/secret file {} with unsafe ownership/mode \
                         (uid={} mode={mode:04o}); expected uid {euid} and owner-only 0600",
                        path.display(),
                        meta.uid()
                    );
                }
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("inspect file {}", path.display())),
    }
}

#[cfg(unix)]
fn verify_system_users(with_gateway: bool) -> Result<()> {
    let mut required = vec!["kata-control", "kata-effects", "kata-node"];
    if with_gateway {
        required.push("kata-gateway");
    }
    for user in required {
        match nix::unistd::User::from_name(user)
            .with_context(|| format!("look up host system user `{user}`"))?
        {
            Some(_) => {}
            None => bail!(
                "missing required host system user `{user}` for --mode system; create it with \
                 your OS account tool before installing (kata never creates system users)"
            ),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_system_users(_with_gateway: bool) -> Result<()> {
    Ok(())
}

fn build_directory_plan(layout: &Layout) -> Vec<PlannedDir> {
    target_dirs_with_policy(layout)
        .into_iter()
        .map(|(path, mode, owner_only)| PlannedDir {
            action: if path.exists() { "preserve" } else { "create" },
            path,
            mode: format!("{mode:04o}"),
            owner_only,
        })
        .collect()
}

fn build_config_file_plan(layout: &Layout) -> Vec<PlannedFile> {
    let toml_mode = if layout.mode == InstallMode::User {
        "0600"
    } else {
        "0644"
    };
    let kata_toml = layout.config_dir.join("kata.toml");
    let control_env = layout.config_dir.join("control.env");
    let worker_env = layout.config_dir.join("worker.env");
    let effects_env = layout.config_dir.join("effects.env");

    let mut files = vec![
        PlannedFile {
            action: if kata_toml.exists() {
                "preserve"
            } else {
                "create"
            },
            path: kata_toml,
            mode: toml_mode.to_owned(),
        },
        PlannedFile {
            action: classify_env_action(
                &control_env,
                layout.gateway_url_explicit
                    || (layout.with_gateway && !layout.config_dir.join("gateway.env").exists()),
            ),
            path: control_env,
            mode: "0600".to_owned(),
        },
        PlannedFile {
            action: classify_env_action(
                &worker_env,
                layout.worker_slots_explicit || layout.gateway_url_explicit,
            ),
            path: worker_env,
            mode: "0600".to_owned(),
        },
        PlannedFile {
            action: if effects_env.exists() {
                "preserve"
            } else {
                "create"
            },
            path: effects_env,
            mode: "0600".to_owned(),
        },
    ];
    if layout.with_gateway {
        let gateway_env = layout.config_dir.join("gateway.env");
        files.push(PlannedFile {
            action: if gateway_env.exists() {
                "preserve"
            } else {
                "create"
            },
            path: gateway_env,
            mode: "0600".to_owned(),
        });
    }
    files
}

fn classify_env_action(path: &Path, has_explicit_override: bool) -> &'static str {
    if !path.exists() {
        "create"
    } else if has_explicit_override {
        "update"
    } else {
        "preserve"
    }
}

fn unit_names(with_gateway: bool) -> Vec<&'static str> {
    let mut names = vec!["kata-capsules.slice", "kata-effects.service"];
    if with_gateway {
        names.push("kata-gateway.service");
    }
    names.push("kata-control.service");
    names.push("kata-worker.service");
    names
}

fn service_unit_names(with_gateway: bool) -> Vec<&'static str> {
    let mut names = vec!["kata-effects.service"];
    if with_gateway {
        names.push("kata-gateway.service");
    }
    names.push("kata-control.service");
    names.push("kata-worker.service");
    names
}

fn build_systemctl_commands(
    layout: &Layout,
    _units: &[PlannedUnit],
    no_systemctl: bool,
) -> Vec<Vec<String>> {
    if no_systemctl {
        return Vec::new();
    }
    let services: Vec<String> = service_unit_names(layout.with_gateway)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let prefix = |verb: &str, args: &[String]| -> Vec<String> {
        let mut cmd = vec!["systemctl".to_owned()];
        if layout.mode == InstallMode::User {
            cmd.push("--user".to_owned());
        }
        cmd.push(verb.to_owned());
        cmd.extend(args.iter().cloned());
        cmd
    };
    vec![
        prefix("daemon-reload", &[]),
        prefix("enable", &services),
        prefix("restart", &services),
    ]
}

fn escape_systemd(value: &str) -> String {
    value.replace('%', "%%")
}

fn escape_systemd_path(path: &Path) -> String {
    escape_systemd(&path.to_string_lossy())
}

fn render_all_units(layout: &Layout) -> Vec<PlannedUnit> {
    let is_system = layout.mode == InstallMode::System;
    let wanted_by = if is_system {
        "multi-user.target"
    } else {
        "default.target"
    };

    let bin_dir = escape_systemd_path(&layout.bin_dir);
    let config_dir = escape_systemd_path(&layout.config_dir);
    let control_state = escape_systemd_path(&layout.control_state);
    let worker_state = escape_systemd_path(&layout.worker_state);
    let effects_state = escape_systemd_path(&layout.effects_state);
    let gateway_state = escape_systemd_path(&layout.gateway_state);
    let runtime_dir = escape_systemd_path(&layout.runtime_dir);
    let toolhost_dir = escape_systemd_path(&layout.toolhost_dir);
    let gateway_env_line = layout
        .gateway_url
        .as_deref()
        .map(|u| format!("Environment=KATA_GATEWAY_URL={}\n", escape_systemd(u)))
        .unwrap_or_default();

    let mut units = Vec::new();

    // 1. kata-capsules.slice
    let slice_text = "\
[Unit]
Description=Delegated cgroup v2 slice for kata execution nodes and rootless OCI capsules

[Slice]
CPUAccounting=yes
MemoryAccounting=yes
IOAccounting=yes
TasksAccounting=yes
CPUWeight=50
IOWeight=50
"
    .to_owned();
    units.push(PlannedUnit {
        name: "kata-capsules.slice".to_owned(),
        path: layout.systemd_dir.join("kata-capsules.slice"),
        mode: "0644",
        content: slice_text,
    });

    // 2. kata-effects.service
    let effects_unit_deps = if is_system {
        "After=network-online.target\nWants=network-online.target\n"
    } else {
        "After=basic.target\n"
    };
    let effects_sys_extra = if is_system {
        "User=kata-effects\n\
         Group=kata-effects\n\
         StateDirectory=kata-effects\n\
         StateDirectoryMode=0700\n\
         RuntimeDirectory=kata-effects\n\
         RuntimeDirectoryMode=0750\n\
         ProtectHome=yes\n"
    } else {
        ""
    };
    let effects_rw = if effects_state == runtime_dir {
        effects_state.clone()
    } else {
        format!("{effects_state} {runtime_dir}")
    };
    let effects_text = format!(
        "[Unit]\n\
         Description=kata isolated VCS and forge effects worker ({mode} mode)\n\
         {effects_unit_deps}\n\
         [Service]\n\
         Type=notify\n\
         NotifyAccess=main\n\
         WatchdogSec=15s\n\
         KillMode=control-group\n\
         {effects_sys_extra}\
         WorkingDirectory={effects_state}\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=strict\n\
         ReadWritePaths={effects_rw}\n\
         Restart=on-failure\n\
         RestartSec=2s\n\
         LimitNOFILE=65536\n\
         EnvironmentFile=-{config_dir}/effects.env\n\
         ExecStart={bin_dir}/kata-effects\n\n\
         [Install]\n\
         WantedBy={wanted_by}\n",
        mode = layout.mode.as_str()
    );
    units.push(PlannedUnit {
        name: "kata-effects.service".to_owned(),
        path: layout.systemd_dir.join("kata-effects.service"),
        mode: "0644",
        content: effects_text,
    });

    // 3. Optional kata-gateway.service
    if layout.with_gateway {
        let gw_unit_deps = if is_system {
            "After=network-online.target\nWants=network-online.target\n"
        } else {
            "After=basic.target\n"
        };
        let gw_sys_extra = if is_system {
            "User=kata-gateway\n\
             Group=kata-gateway\n\
             StateDirectory=kata-gateway\n\
             StateDirectoryMode=0700\n\
             ProtectHome=yes\n"
        } else {
            ""
        };
        let gw_text = format!(
            "[Unit]\n\
             Description=kata Linux Model Gateway ({mode} mode)\n\
             {gw_unit_deps}\n\
             [Service]\n\
             Type=notify\n\
             NotifyAccess=main\n\
             WatchdogSec=15s\n\
             KillMode=control-group\n\
             {gw_sys_extra}\
             WorkingDirectory={gateway_state}\n\
             NoNewPrivileges=yes\n\
             PrivateTmp=yes\n\
             ProtectSystem=strict\n\
             ReadWritePaths={gateway_state}\n\
             Restart=on-failure\n\
             RestartSec=2s\n\
             LimitNOFILE=65536\n\
             EnvironmentFile=-{config_dir}/gateway.env\n\
             ExecStart={bin_dir}/kata-gateway\n\n\
             [Install]\n\
             WantedBy={wanted_by}\n",
            mode = layout.mode.as_str()
        );
        units.push(PlannedUnit {
            name: "kata-gateway.service".to_owned(),
            path: layout.systemd_dir.join("kata-gateway.service"),
            mode: "0644",
            content: gw_text,
        });
    }

    // 4. kata-control.service
    let control_unit_deps = if is_system {
        "After=network-online.target kata-effects.service kata-gateway.service\n\
         Wants=network-online.target\n"
    } else if layout.with_gateway {
        "After=basic.target kata-effects.service kata-gateway.service\n\
         Wants=kata-effects.service kata-gateway.service\n"
    } else {
        "After=basic.target kata-effects.service kata-gateway.service\n\
         Wants=kata-effects.service\n"
    };
    let control_sys_extra = if is_system {
        "User=kata-control\n\
         Group=kata-control\n\
         StateDirectory=kata-control\n\
         StateDirectoryMode=0700\n\
         ProtectHome=yes\n"
    } else {
        ""
    };
    let control_text = format!(
        "[Unit]\n\
         Description=kata durable control plane ({mode} mode)\n\
         {control_unit_deps}\n\
         [Service]\n\
         Type=notify\n\
         NotifyAccess=main\n\
         WatchdogSec=15s\n\
         TimeoutStartSec=300\n\
         KillMode=control-group\n\
         {control_sys_extra}\
         WorkingDirectory={control_state}\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=strict\n\
         ReadWritePaths={control_state}\n\
         Restart=on-failure\n\
         RestartSec=2s\n\
         LimitNOFILE=65536\n\
         {gateway_env_line}\
         EnvironmentFile=-{config_dir}/control.env\n\
         ExecStart={bin_dir}/kata-control serve --config {config_dir}/kata.toml\n\n\
         [Install]\n\
         WantedBy={wanted_by}\n",
        mode = layout.mode.as_str()
    );
    units.push(PlannedUnit {
        name: "kata-control.service".to_owned(),
        path: layout.systemd_dir.join("kata-control.service"),
        mode: "0644",
        content: control_text,
    });

    // 5. kata-worker.service
    let worker_unit_deps = if is_system {
        "After=network-online.target kata-control.service\n\
         Wants=network-online.target\n"
    } else {
        "After=basic.target kata-control.service\n\
         Wants=kata-control.service\n"
    };
    let worker_sys_extra = if is_system {
        "User=kata-node\n\
         Group=kata-node\n\
         StateDirectory=kata-node\n\
         StateDirectoryMode=0700\n"
    } else {
        ""
    };
    let worker_text = format!(
        "[Unit]\n\
         Description=kata execution node ({mode} mode, rootless OCI on pinned youki)\n\
         {worker_unit_deps}\n\
         [Service]\n\
         Type=notify\n\
         Slice=kata-capsules.slice\n\
         {worker_sys_extra}\
         WorkingDirectory={worker_state}\n\
         Delegate=cpu io memory pids\n\
         CPUAccounting=yes\n\
         MemoryAccounting=yes\n\
         IOAccounting=yes\n\
         TasksAccounting=yes\n\
         Nice=5\n\
         CPUWeight=50\n\
         IOWeight=50\n\
         KillMode=control-group\n\
         KillSignal=SIGKILL\n\
         WatchdogSec=10s\n\
         WatchdogSignal=SIGKILL\n\
         NotifyAccess=main\n\
         Restart=on-failure\n\
         RestartSec=2s\n\
         LimitNOFILE=65536\n\
         Environment=KATA_FIRECRACKER_INIT_BIN={toolhost_dir}/kata-vm-init\n\
         Environment=KATA_FIRECRACKER_TOOLHOST_BIN={toolhost_dir}/kata-toolhost\n\
         Environment=KATA_FIRECRACKER_HARNESS_BIN={toolhost_dir}/kata-harness\n\
         {gateway_env_line}\
         EnvironmentFile=-{config_dir}/worker.env\n\
         EnvironmentFile=-{worker_state}/provider.env\n\
         ExecStart={bin_dir}/kata-worker connect\n\n\
         [Install]\n\
         WantedBy={wanted_by}\n",
        mode = layout.mode.as_str()
    );
    units.push(PlannedUnit {
        name: "kata-worker.service".to_owned(),
        path: layout.systemd_dir.join("kata-worker.service"),
        mode: "0644",
        content: worker_text,
    });

    units
}

fn apply_install(layout: &Layout, plan: &InstallPlan, no_systemctl: bool) -> Result<()> {
    // 1. Create directories with strict permissions (re-verifying no symlinks).
    for (dir, mode, owner_only) in target_dirs_with_policy(layout) {
        ensure_dir_with_mode(&dir, mode, owner_only)?;
    }

    // 2. Stage binaries atomically (temp file + chmod 0755 + rename).
    for bin in &plan.binaries {
        atomic_copy_file(&bin.source, &bin.destination, 0o755)?;
    }

    // 3. Ensure or preserve control-plane Ed25519 identity without clobbering existing keys.
    let control_pubkey_hex = ensure_or_preserve_control_identity(&layout.control_identity)?;
    let worker_control_pub = layout.worker_state.join("control.ed25519.pub");
    if !worker_control_pub.exists() {
        atomic_write_bytes(
            &worker_control_pub,
            format!("{control_pubkey_hex}\n").as_bytes(),
            0o644,
        )?;
    }

    // 4. Write kata.toml ONLY if absent (never clobber operator edits).
    let kata_toml_path = layout.config_dir.join("kata.toml");
    if !kata_toml_path.exists() {
        let toml_mode = if layout.mode == InstallMode::User {
            0o600
        } else {
            0o644
        };
        let toml_content = render_default_kata_toml(layout);
        atomic_write_bytes(&kata_toml_path, toml_content.as_bytes(), toml_mode)?;
    }

    // 5. Write or preserve owner-only (0600) environment files.
    write_or_preserve_env_files(layout, &control_pubkey_hex)?;

    // 6. Atomically stage systemd unit files (always refreshed on upgrade).
    for unit in &plan.units {
        atomic_write_bytes(&unit.path, unit.content.as_bytes(), 0o644)?;
    }

    // 7. Activate units via systemctl unless `--no-systemctl`.
    if !no_systemctl {
        for argv in &plan.systemctl_commands {
            let (program, rest) = argv
                .split_first()
                .ok_or_else(|| anyhow::anyhow!("empty systemctl argv"))?;
            let status = ProcessCommand::new(program)
                .args(rest)
                .status()
                .with_context(|| format!("execute `{}`", argv.join(" ")))?;
            if !status.success() {
                bail!("`{}` exited with {status}", argv.join(" "));
            }
        }
    }

    Ok(())
}

fn ensure_dir_with_mode(path: &Path, mode: u32, owner_only: bool) -> Result<()> {
    reject_symlink_dir_chain(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                bail!(
                    "target directory {} is not a real directory",
                    path.display()
                );
            }
            if owner_only {
                verify_existing_owner_only_dir(path)?;
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
                && !parent.exists()
            {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create parent directory {}", parent.display()))?;
            }
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            builder.mode(mode);
            builder
                .create(path)
                .with_context(|| format!("create directory {}", path.display()))?;
            #[cfg(unix)]
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("chmod {mode:04o} {}", path.display()))?;
            Ok(())
        }
        Err(err) => Err(err).with_context(|| format!("inspect directory {}", path.display())),
    }
}

fn ensure_or_preserve_control_identity(identity_dir: &Path) -> Result<String> {
    verify_existing_owner_only_dir(identity_dir)?;
    kata_types::identity_dir::ensure_or_verify_identity_dir(identity_dir).with_context(|| {
        format!(
            "verify control identity directory {}",
            identity_dir.display()
        )
    })?;

    let key_path = identity_dir.join("control.ed25519.key");
    let pub_path = identity_dir.join("control.ed25519.pub");

    if key_path.exists() {
        verify_existing_owner_only_file(&key_path)?;
        let raw = std::fs::read_to_string(&key_path)
            .with_context(|| format!("read control key {}", key_path.display()))?;
        let seed_bytes = hex::decode(raw.trim())
            .with_context(|| format!("decode hex seed in {}", key_path.display()))?;
        let seed: [u8; 32] = seed_bytes.try_into().map_err(|_| {
            anyhow::anyhow!(
                "control key {} must be 32 bytes (64 hex chars)",
                key_path.display()
            )
        })?;
        let sk = SigningKey::from_seed(seed);
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());
        if !pub_path.exists() {
            atomic_write_bytes(&pub_path, format!("{pub_hex}\n").as_bytes(), 0o644)?;
        }
        return Ok(pub_hex);
    }

    let entropy = kata_crypto::generate_shared_secret();
    let digest = kata_crypto::blake3_bytes(entropy.as_bytes());
    let seed: [u8; 32] = digest
        .as_bytes()
        .try_into()
        .expect("blake3 digest is 32 bytes");
    let sk = SigningKey::from_seed(seed);
    let seed_hex = format!("{}\n", hex::encode(sk.to_bytes()));
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    atomic_write_bytes(&key_path, seed_hex.as_bytes(), 0o600)?;
    if !pub_path.exists() {
        atomic_write_bytes(&pub_path, format!("{pub_hex}\n").as_bytes(), 0o644)?;
    }
    Ok(pub_hex)
}

fn render_default_kata_toml(layout: &Layout) -> String {
    let host = std::fs::read_to_string("/etc/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|s| s.trim().split('.').next().unwrap_or("linux").to_owned())
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        .unwrap_or_else(|| "linux".to_owned());
    let node_id = format!("kata-control-{host}");
    format!(
        "[node]\n\
         id = {node_id:?}\n\
         data_dir = {data_dir:?}\n\
         identity_dir = {identity_dir:?}\n\n\
         [workers]\n\
         dispatch_deadline_ms = 30000\n\
         heartbeat_interval_ms = 2000\n\
         heartbeat_grace_ms = 6000\n\
         max_workers = 8\n\n\
         [api]\n\
         bind = {api_bind:?}\n\n\
         [api.auth]\n\
         type = \"disabled\"\n\n\
         [agents.shell]\n",
        data_dir = layout.control_data.to_string_lossy(),
        identity_dir = layout.control_identity.to_string_lossy(),
        api_bind = DEFAULT_API_BIND,
    )
}

fn service_path(layout: &Layout) -> String {
    let mut dirs = vec![layout.bin_dir.to_string_lossy().into_owned()];
    if layout.mode == InstallMode::User
        && let Some(home) = env_path("HOME")
    {
        dirs.push(home.join(".local/bin").to_string_lossy().into_owned());
        dirs.push(home.join(".nix-profile/bin").to_string_lossy().into_owned());
    }
    for standard in [
        "/nix/var/nix/profiles/default/bin",
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ] {
        dirs.push(standard.to_owned());
    }
    let mut seen = BTreeSet::new();
    let mut deduped = Vec::new();
    for d in dirs {
        if !d.is_empty() && seen.insert(d.clone()) {
            deduped.push(d);
        }
    }
    deduped.join(":")
}

fn write_or_preserve_env_files(layout: &Layout, control_pubkey_hex: &str) -> Result<()> {
    let control_env_path = layout.config_dir.join("control.env");
    let worker_env_path = layout.config_dir.join("worker.env");
    let effects_env_path = layout.config_dir.join("effects.env");
    let gateway_env_path = layout.config_dir.join("gateway.env");
    let svc_path = service_path(layout);

    let content_plane_token =
        peek_existing_env_value(&control_env_path, "KATA_CONTENT_PLANE_TOKEN")
            .or_else(|| peek_existing_env_value(&worker_env_path, "KATA_CONTENT_PLANE_TOKEN"))
            .unwrap_or_else(kata_crypto::generate_shared_secret);

    let gateway_control_token = if layout.with_gateway {
        Some(
            peek_existing_env_value(&gateway_env_path, "KATA_GATEWAY_CONTROL_TOKEN")
                .or_else(|| {
                    peek_existing_env_value(&control_env_path, "KATA_GATEWAY_CONTROL_TOKEN")
                })
                .unwrap_or_else(kata_crypto::generate_shared_secret),
        )
    } else {
        None
    };

    // 1. control.env
    if control_env_path.exists() {
        let mut updates = Vec::new();
        if layout.gateway_url_explicit
            && let Some(url) = &layout.gateway_url
        {
            updates.push(("KATA_GATEWAY_URL", url.as_str()));
        } else if layout.with_gateway
            && peek_existing_env_value(&control_env_path, "KATA_GATEWAY_URL").is_none()
            && let Some(url) = &layout.gateway_url
        {
            updates.push(("KATA_GATEWAY_URL", url.as_str()));
        }
        if layout.with_gateway
            && peek_existing_env_value(&control_env_path, "KATA_GATEWAY_CONTROL_TOKEN").is_none()
            && let Some(tok) = &gateway_control_token
        {
            updates.push(("KATA_GATEWAY_CONTROL_TOKEN", tok.as_str()));
        }
        if !updates.is_empty() {
            update_env_keys_preserving_rest(&control_env_path, &updates)?;
        }
    } else {
        let mut buf = format!(
            "PATH={svc_path}\n\
             KATA_CONTROL_IDENTITY_DIR={}\n\
             KATA_NODE_SESSION_LISTEN={DEFAULT_NODE_SESSION_BIND}\n\
             KATA_CONTENT_PLANE_LISTEN={DEFAULT_CONTENT_PLANE_BIND}\n\
             KATA_CONTENT_PLANE_TOKEN={content_plane_token}\n\
             KATA_EFFECTS_SOCKET={}\n",
            layout.control_identity.display(),
            layout.effects_socket.display(),
        );
        if let Some(url) = &layout.gateway_url {
            let _ = writeln!(buf, "KATA_GATEWAY_URL={url}");
        }
        if let Some(tok) = &gateway_control_token {
            let _ = writeln!(buf, "KATA_GATEWAY_CONTROL_TOKEN={tok}");
        }
        atomic_write_bytes(&control_env_path, buf.as_bytes(), 0o600)?;
    }

    // 2. effects.env
    if !effects_env_path.exists() {
        let buf = format!(
            "PATH={svc_path}\n\
             KATA_EFFECTS_SOCKET={}\n\
             KATA_EFFECTS_IDLE_TIMEOUT_SECS=0\n\
             KATA_EFFECTS_CONTROL_PUBKEYS={control_pubkey_hex}\n",
            layout.effects_socket.display(),
        );
        atomic_write_bytes(&effects_env_path, buf.as_bytes(), 0o600)?;
    }

    // 3. gateway.env (when --with-gateway)
    if layout.with_gateway && !gateway_env_path.exists() {
        let tok = gateway_control_token.as_deref().unwrap_or_default();
        let buf = format!(
            "KATA_GATEWAY_LISTEN={DEFAULT_GATEWAY_BIND}\n\
             KATA_GATEWAY_DB={}/gateway.db\n\
             KATA_GATEWAY_IDENTITY_DIR={}\n\
             KATA_GATEWAY_CONTROL_TOKEN={tok}\n\
             KATA_OPENAI_BASE_URL=https://api.openai.com\n\
             KATA_ANTHROPIC_BASE_URL=https://api.anthropic.com\n",
            layout.gateway_data.display(),
            layout.gateway_identity.display(),
        );
        atomic_write_bytes(&gateway_env_path, buf.as_bytes(), 0o600)?;
    }

    // 4. worker.env (zero provider/forge/gateway secrets)
    let slots_str = layout.worker_slots.to_string();
    if worker_env_path.exists() {
        let mut updates = Vec::new();
        if layout.worker_slots_explicit {
            updates.push(("KATA_NODE_SLOTS", slots_str.as_str()));
        }
        if layout.gateway_url_explicit
            && let Some(url) = &layout.gateway_url
        {
            updates.push(("KATA_GATEWAY_URL", url.as_str()));
        }
        if !updates.is_empty() {
            update_env_keys_preserving_rest(&worker_env_path, &updates)?;
        }
    } else {
        let mut buf = format!(
            "PATH={svc_path}\n\
             KATA_STATE_DIR={}\n\
             KATA_NODE_IDENTITY_DIR={}\n\
             KATA_CONTROL_URL=ws://{DEFAULT_NODE_SESSION_BIND}\n\
             KATA_CONTROL_PUBKEY={}/control.ed25519.pub\n\
             KATA_NODE_SLOTS={slots_str}\n\
             KATA_CONTENT_PLANE_URL=http://{DEFAULT_CONTENT_PLANE_BIND}\n\
             KATA_CONTENT_PLANE_TOKEN={content_plane_token}\n\
             KATA_EXTERNAL_PROVIDER_STORE={}\n\
             KATA_EXTERNAL_EXECUTION_PROVIDER=youki\n\
             KATA_FIRECRACKER_INIT_BIN={}/kata-vm-init\n\
             KATA_FIRECRACKER_TOOLHOST_BIN={}/kata-toolhost\n\
             KATA_FIRECRACKER_HARNESS_BIN={}/kata-harness\n",
            layout.worker_data.display(),
            layout.worker_identity.display(),
            layout.worker_state.display(),
            layout.worker_providers.display(),
            layout.toolhost_dir.display(),
            layout.toolhost_dir.display(),
            layout.toolhost_dir.display(),
        );
        if let Some(url) = &layout.gateway_url {
            let _ = writeln!(buf, "KATA_GATEWAY_URL={url}");
        }
        atomic_write_bytes(&worker_env_path, buf.as_bytes(), 0o600)?;
    }

    Ok(())
}

fn peek_existing_env_value(path: &Path, key: &str) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let content = std::fs::read_to_string(path).ok()?;
    let prefix = format!("{key}=");
    content
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix))
        .next_back()
        .map(str::to_owned)
}

fn update_env_keys_preserving_rest(path: &Path, updates: &[(&str, &str)]) -> Result<()> {
    verify_existing_owner_only_file(path)?;
    let original = std::fs::read_to_string(path)
        .with_context(|| format!("read existing env file {}", path.display()))?;
    let mut updated_keys = BTreeSet::new();
    let mut out_lines: Vec<String> = Vec::new();
    let mut changed = false;

    for line in original.lines() {
        if let Some((k, current_val)) = line.split_once('=')
            && let Some(&(_, new_val)) = updates.iter().find(|&&(uk, _)| uk == k)
        {
            updated_keys.insert(k);
            if current_val != new_val {
                changed = true;
            }
            out_lines.push(format!("{k}={new_val}"));
            continue;
        }
        out_lines.push(line.to_owned());
    }
    for &(k, v) in updates {
        if !updated_keys.contains(k) {
            out_lines.push(format!("{k}={v}"));
            changed = true;
        }
    }
    if !changed {
        return Ok(());
    }
    let mut rendered = out_lines.join("\n");
    rendered.push('\n');
    atomic_write_bytes(path, rendered.as_bytes(), 0o600)
}

fn unique_temp_path(target: &Path) -> Result<PathBuf> {
    let parent = target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("target {} has no parent directory", target.display()))?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("target {} has no valid filename", target.display()))?;
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id())))
}

fn atomic_copy_file(src: &Path, dst: &Path, mode: u32) -> Result<()> {
    reject_symlink_or_non_file(dst)?;
    let tmp = unique_temp_path(dst)?;
    let mut src_file =
        File::open(src).with_context(|| format!("open source binary {}", src.display()))?;
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut tmp_file = opts
        .open(&tmp)
        .with_context(|| format!("create staging file {}", tmp.display()))?;
    let copy_res = (|| -> Result<()> {
        std::io::copy(&mut src_file, &mut tmp_file)
            .with_context(|| format!("copy {} -> {}", src.display(), tmp.display()))?;
        #[cfg(unix)]
        tmp_file
            .set_permissions(std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {mode:04o} {}", tmp.display()))?;
        tmp_file
            .sync_all()
            .with_context(|| format!("fsync {}", tmp.display()))?;
        Ok(())
    })();
    drop(tmp_file);
    if let Err(err) = copy_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("rename {} -> {}", tmp.display(), dst.display()));
    }
    sync_parent_dir(dst);
    Ok(())
}

fn atomic_write_bytes(dst: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    reject_symlink_or_non_file(dst)?;
    let tmp = unique_temp_path(dst)?;
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut tmp_file = opts
        .open(&tmp)
        .with_context(|| format!("create temp file {}", tmp.display()))?;
    let write_res = (|| -> Result<()> {
        tmp_file
            .write_all(bytes)
            .with_context(|| format!("write {}", tmp.display()))?;
        #[cfg(unix)]
        tmp_file
            .set_permissions(std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("chmod {mode:04o} {}", tmp.display()))?;
        tmp_file
            .sync_all()
            .with_context(|| format!("fsync {}", tmp.display()))?;
        Ok(())
    })();
    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("rename {} -> {}", tmp.display(), dst.display()));
    }
    sync_parent_dir(dst);
    Ok(())
}

fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

fn emit_plan(plan: &InstallPlan, as_json: bool) -> Result<()> {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(plan).context("serialize install plan to JSON")?
        );
        return Ok(());
    }
    let header = if plan.dry_run {
        "kata-control install (dry-run — no files modified)"
    } else {
        "kata-control install complete"
    };
    println!("{header}");
    println!("  mode:         {}", plan.mode.as_str()); // kata-spacing: intentional
    println!("  source-dir:   {}", plan.source_dir.display()); // kata-spacing: intentional
    println!("  bin-dir:      {}", plan.bin_dir.display()); // kata-spacing: intentional
    println!("  config-dir:   {}", plan.config_dir.display()); // kata-spacing: intentional
    println!("  data-dir:     {}", plan.data_dir.display()); // kata-spacing: intentional
    println!("  systemd-dir:  {}", plan.systemd_dir.display());
    println!("  worker-slots: {}", plan.worker_slots);
    if let Some(url) = &plan.gateway_url {
        println!("  gateway-url:  {url}");
    }
    println!("  binaries ({}):", plan.binaries.len());
    for b in &plan.binaries {
        println!(
            "    [{}] {} -> {}",
            b.mode,
            b.source.display(),
            b.destination.display()
        );
    }
    println!(
        "  identity:     [{} {}] {}", // kata-spacing: intentional
        plan.identity_dir.action,
        plan.identity_dir.mode,
        plan.identity_dir.path.display()
    );
    println!("  config ({}):", plan.config_files.len());
    for f in &plan.config_files {
        println!("    [{} {}] {}", f.action, f.mode, f.path.display());
    }
    println!("  units ({}):", plan.units.len());
    for u in &plan.units {
        println!("    [{}] {}", u.mode, u.path.display());
    }
    if plan.systemctl_commands.is_empty() {
        println!("  systemctl:    skipped (--no-systemctl)"); // kata-spacing: intentional
    } else {
        println!("  systemctl:");
        for cmd in &plan.systemctl_commands {
            println!("    {}", cmd.join(" "));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_gateway_url_accepts_http_https_and_refuses_malformed_inputs() {
        assert_eq!(
            validate_gateway_url("https://gw.example.com/").unwrap(),
            "https://gw.example.com"
        );
        assert_eq!(
            validate_gateway_url("http://127.0.0.1:8460").unwrap(),
            "http://127.0.0.1:8460"
        );
        assert_eq!(
            validate_gateway_url("https://[::1]:8460/v1").unwrap(),
            "https://[::1]:8460/v1"
        );
        for bad in [
            "",
            "gw.example.com",
            "ftp://gw.example.com",
            "http://",
            "https://user:pass@gw.example.com",
            "https://gw.example.com:0",
            "https://gw.example.com:99999",
            "https://gw.example.com?foo=bar",
            "https://gw.example.com#frag",
            "https://gw.example.com\nKATA_EVIL=1",
            "https://gw example.com",
        ] {
            assert!(
                validate_gateway_url(bad).is_err(),
                "expected `{bad}` to be refused"
            );
        }
    }
}
