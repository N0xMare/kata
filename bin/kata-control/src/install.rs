//! Self-installing Linux deployment engine (`kata-control install`, ADR 0003 §10 Stage R).
//!
//! Atomically stages kata binaries, OCI provider members, and static-ELF guest
//! assets (`provider-src/toolhost/{kata-toolhost,kata-harness,kata-vm-init}`),
//! provisions `<worker_state>/providers` and `<worker_state>/provider.env`,
//! enforces owner-only `0700` dirs and `0600` env/secret files without following
//! symlinks or weakening permissions, and renders hardened systemd unit files.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::Ipv6Addr;
#[cfg(unix)]
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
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
const REQUIRED_PROVIDER_BINS: &[&str] = &["kata-provider-youki", "kata-oci-hook"];
const REQUIRED_GUEST_BINS: &[&str] = &["kata-toolhost", "kata-harness", "kata-vm-init"];
const OPTIONAL_HOST_BINS: &[&str] = &["kata-provider-firecracker"];

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;
const PT_INTERP: u32 = 3;
const MAX_ELF_PHDRS: usize = 1024;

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

    /// Optional jj/git repository path configured as `KATA_EFFECTS_REPO` in `effects.env`.
    #[arg(long)]
    pub repo: Option<PathBuf>,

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
    repo: Option<PathBuf>,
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

#[allow(clippy::struct_excessive_bools)]
struct Layout {
    mode: InstallMode,
    source_dir: PathBuf,
    bin_dir: PathBuf,
    config_dir: PathBuf,
    data_dir: PathBuf,
    systemd_dir: PathBuf,
    runtime_dir: PathBuf,
    repo: Option<PathBuf>,
    repo_explicit: bool,
    control_state: PathBuf,
    control_data: PathBuf,
    control_identity: PathBuf,
    worker_state: PathBuf,
    worker_data: PathBuf,
    worker_identity: PathBuf,
    worker_providers: PathBuf,
    worker_provider_env: PathBuf,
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
    let plan = InstallPlan {
        mode: layout.mode,
        dry_run: args.dry_run,
        source_dir: layout.source_dir.clone(),
        bin_dir: layout.bin_dir.clone(),
        config_dir: layout.config_dir.clone(),
        data_dir: layout.data_dir.clone(),
        systemd_dir: layout.systemd_dir.clone(),
        runtime_dir: layout.runtime_dir.clone(),
        repo: layout.repo.clone(),
        gateway_url: layout.gateway_url.clone(),
        with_gateway: layout.with_gateway,
        worker_slots: layout.worker_slots,
        directories: build_directory_plan(&layout),
        binaries,
        identity_dir: PlannedFile {
            path: layout.control_identity.clone(),
            mode: "0700".to_owned(),
            action: if layout.control_identity.join("control.ed25519.key").exists() {
                "preserve"
            } else {
                "create"
            },
        },
        config_files: build_config_file_plan(&layout),
        systemctl_commands: build_systemctl_commands(&layout, args.no_systemctl),
        units,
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

    let validated_gateway_url = args
        .gateway_url
        .as_deref()
        .map(validate_gateway_url)
        .transpose()?;
    let gateway_url_explicit = validated_gateway_url.is_some();
    let default_gateway_url = validated_gateway_url.or_else(|| {
        args.with_gateway
            .then(|| format!("http://{DEFAULT_GATEWAY_BIND}"))
    });

    let raw_source_dir = if let Some(dir) = &args.source_dir {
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
    reject_unsafe_path_chars("--source-dir", &raw_source_dir)?;
    let source_dir = crate::absolutize_and_normalize(&raw_source_dir)?;
    if !source_dir.is_dir() {
        bail!(
            "--source-dir {} does not exist or is not a directory",
            source_dir.display()
        );
    }

    let (raw_bin, raw_cfg, raw_data, raw_systemd, raw_runtime) = resolve_raw_dirs(args)?;
    let bin_dir = validate_and_normalize_dir("--bin-dir", &raw_bin)?;
    let config_dir = validate_and_normalize_dir("--config-dir", &raw_cfg)?;
    let data_dir = validate_and_normalize_dir("--data-dir", &raw_data)?;
    let systemd_dir = validate_and_normalize_dir("--systemd-dir", &raw_systemd)?;
    let runtime_dir = validate_and_normalize_dir("runtime_dir", &raw_runtime)?;

    let repo_explicit = args.repo.is_some();
    let repo = match &args.repo {
        Some(raw_repo) => Some(validate_and_normalize_dir("--repo", raw_repo)?),
        None => peek_existing_env_value(&config_dir.join("effects.env"), "KATA_EFFECTS_REPO")
            .filter(|v| !v.is_empty())
            .and_then(|v| {
                let p = PathBuf::from(v);
                reject_unsafe_path_chars("KATA_EFFECTS_REPO", &p)
                    .ok()
                    .and_then(|()| crate::absolutize_and_normalize(&p).ok())
            }),
    };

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
        effects_socket: runtime_dir.join("effects.sock"),
        runtime_dir,
        repo,
        repo_explicit,
        control_data: control_state.join("data"),
        control_identity: control_state.join("identity"),
        worker_data: worker_state.join("data"),
        worker_identity: worker_state.join("identity"),
        worker_providers: worker_state.join("providers"),
        worker_provider_env: worker_state.join("provider.env"),
        gateway_data: gateway_state.join("data"),
        gateway_identity: gateway_state.join("identity"),
        toolhost_dir: provider_src_dir.join("toolhost"),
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

fn resolve_raw_dirs(args: &InstallArgs) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf, PathBuf)> {
    match args.mode {
        InstallMode::User => {
            let home = env_path("HOME");
            let xdg_config =
                env_path("XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|h| h.join(".config")));
            let xdg_data =
                env_path("XDG_DATA_HOME").or_else(|| home.as_ref().map(|h| h.join(".local/share")));
            let bin_dir = args
                .bin_dir
                .clone()
                .or_else(|| home.as_ref().map(|h| h.join(".local/bin")))
                .ok_or_else(|| anyhow::anyhow!("HOME is unset; pass --bin-dir explicitly"))?;
            let config_dir = args
                .config_dir
                .clone()
                .or_else(|| xdg_config.as_ref().map(|c| c.join("kata")))
                .ok_or_else(|| {
                    anyhow::anyhow!("HOME/XDG_CONFIG_HOME unset; pass --config-dir explicitly")
                })?;
            let data_dir = args
                .data_dir
                .clone()
                .or_else(|| xdg_data.as_ref().map(|d| d.join("kata")))
                .ok_or_else(|| {
                    anyhow::anyhow!("HOME/XDG_DATA_HOME unset; pass --data-dir explicitly")
                })?;
            let systemd_dir = args
                .systemd_dir
                .clone()
                .or_else(|| xdg_config.as_ref().map(|c| c.join("systemd/user")))
                .ok_or_else(|| {
                    anyhow::anyhow!("HOME/XDG_CONFIG_HOME unset; pass --systemd-dir explicitly")
                })?;
            let runtime_dir = if args.data_dir.is_some() {
                data_dir.join("run")
            } else {
                env_path("XDG_RUNTIME_DIR").map_or_else(|| data_dir.join("run"), |r| r.join("kata"))
            };
            Ok((bin_dir, config_dir, data_dir, systemd_dir, runtime_dir))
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
            Ok((bin_dir, config_dir, data_dir, systemd_dir, runtime_dir))
        }
    }
}

fn validate_and_normalize_dir(label: &str, raw: &Path) -> Result<PathBuf> {
    reject_unsafe_path_chars(label, raw)?;
    // Reject symlinks BEFORE lexical normalization so `/dir/symlink/..` fails closed.
    crate::reject_symlink_ancestors(raw, label, raw)?;
    crate::absolutize_and_normalize(raw)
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
    if let Some(bad) = raw.chars().find(|&c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '"' | '\'' | '\\' | ';' | '$' | '%' | '`')
    }) {
        bail!(
            "{label} path `{raw}` contains forbidden systemd/shell character `{}`",
            bad.escape_debug()
        );
    }
    Ok(())
}

pub(crate) fn validate_gateway_url(raw: &str) -> Result<String> {
    if raw.is_empty() {
        bail!("invalid --gateway-url: URL must not be empty");
    }
    if let Some(bad) = raw.chars().find(|&c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '"' | '\'' | '\\' | ';' | '$' | '%' | '`')
    }) {
        bail!(
            "invalid --gateway-url `{raw}`: contains forbidden character `{}`",
            bad.escape_debug()
        );
    }
    if raw.contains(['?', '#']) {
        bail!("invalid --gateway-url `{raw}`: base URL must not contain query or fragment");
    }
    let uri =
        axum::http::Uri::try_from(raw).with_context(|| format!("invalid --gateway-url `{raw}`"))?;
    match uri.scheme_str() {
        Some("http" | "https") => {}
        _ => bail!("invalid --gateway-url `{raw}`: expected http:// or https:// scheme"),
    }
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow::anyhow!("invalid --gateway-url `{raw}`: missing host"))?;
    if authority.as_str().contains('@') {
        bail!("invalid --gateway-url `{raw}`: must not embed credentials in URL authority");
    }
    let host = authority.host();
    if host.is_empty() {
        bail!("invalid --gateway-url `{raw}`: missing host");
    }
    if let Some(bracketed) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        bracketed
            .parse::<Ipv6Addr>()
            .with_context(|| format!("invalid --gateway-url `{raw}`: invalid IPv6 host"))?;
    } else if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        bail!("invalid --gateway-url `{raw}`: malformed host `{host}`");
    }
    if let Some(after_host) = authority.as_str().strip_prefix(host)
        && !after_host.is_empty()
    {
        let port_str = after_host
            .strip_prefix(':')
            .ok_or_else(|| anyhow::anyhow!("invalid --gateway-url `{raw}`: malformed authority"))?;
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid --gateway-url `{raw}`: invalid port `{port_str}`"))?;
        if port == 0 {
            bail!("invalid --gateway-url `{raw}`: port must be non-zero");
        }
    }
    let path = uri.path();
    if !path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '/' | '-'))
    {
        bail!("invalid --gateway-url `{raw}`: malformed path `{path}`");
    }
    Ok(raw.trim_end_matches('/').to_owned())
}

/// Pure-Rust ELF64 check proving a guest binary has ZERO `PT_INTERP` program header
/// (i.e. statically linked for capsules / Firecracker microVMs where no host loader exists).
pub(crate) fn verify_static_elf64(path: &Path, name: &str) -> Result<()> {
    let mut file = File::open(path)
        .with_context(|| format!("open guest binary `{name}` at {}", path.display()))?;
    let mut hdr = [0u8; 64];
    file.read_exact(&mut hdr).map_err(|_| {
        anyhow::anyhow!(
            "guest binary `{name}` at {} is not a valid ELF64 executable (too short)",
            path.display()
        )
    })?;
    if &hdr[0..4] != ELF_MAGIC {
        bail!(
            "guest binary `{name}` at {} is not an ELF executable (missing \\x7fELF magic)",
            path.display()
        );
    }
    if hdr[4] != ELFCLASS64 {
        bail!(
            "guest binary `{name}` at {} is not ELF64 (EI_CLASS={})",
            path.display(),
            hdr[4]
        );
    }
    let little_endian = match hdr[5] {
        ELFDATA2LSB => true,
        ELFDATA2MSB => false,
        other => bail!(
            "guest binary `{name}` at {} has invalid ELF endianness ({other})",
            path.display()
        ),
    };
    let read_u16 = |b: &[u8]| -> u16 {
        let arr: [u8; 2] = b.try_into().expect("2 bytes");
        if little_endian {
            u16::from_le_bytes(arr)
        } else {
            u16::from_be_bytes(arr)
        }
    };
    let read_u32 = |b: &[u8]| -> u32 {
        let arr: [u8; 4] = b.try_into().expect("4 bytes");
        if little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };
    let read_u64 = |b: &[u8]| -> u64 {
        let arr: [u8; 8] = b.try_into().expect("8 bytes");
        if little_endian {
            u64::from_le_bytes(arr)
        } else {
            u64::from_be_bytes(arr)
        }
    };

    let e_phoff = read_u64(&hdr[32..40]);
    let e_phentsize = usize::from(read_u16(&hdr[54..56]));
    let e_phnum = usize::from(read_u16(&hdr[56..58]));
    if e_phoff == 0 || !(56..=256).contains(&e_phentsize) || !(1..=MAX_ELF_PHDRS).contains(&e_phnum)
    {
        bail!(
            "guest binary `{name}` at {} has invalid ELF64 program header table \
             (phoff={e_phoff}, phentsize={e_phentsize}, phnum={e_phnum})",
            path.display()
        );
    }

    let table_len = e_phentsize.checked_mul(e_phnum).ok_or_else(|| {
        anyhow::anyhow!("guest binary `{name}` program header table size overflow")
    })?;
    let mut table = vec![0u8; table_len];
    file.seek(SeekFrom::Start(e_phoff))
        .with_context(|| format!("seek ELF64 program headers in {}", path.display()))?;
    file.read_exact(&mut table)
        .with_context(|| format!("read ELF64 program headers in {}", path.display()))?;

    for idx in 0..e_phnum {
        let off = idx * e_phentsize;
        let p_type = read_u32(&table[off..off + 4]);
        if p_type == PT_INTERP {
            bail!(
                "guest binary `{name}` at {} is dynamically linked (ELF PT_INTERP present); \
                 build it static with `cargo build --release --locked --target \
                 x86_64-unknown-linux-musl -p {name}`",
                path.display()
            );
        }
    }
    Ok(())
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

    for &name in REQUIRED_PROVIDER_BINS {
        let src = find_provider_binary(&layout.source_dir, name)?;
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
    for cand in [source_dir.join(name), source_dir.join("bin").join(name)] {
        if is_regular_source_file(&cand) {
            return Ok(cand);
        }
    }
    bail!(
        "missing required binary `{name}` in source directory {}",
        source_dir.display()
    );
}

fn find_provider_binary(source_dir: &Path, name: &str) -> Result<PathBuf> {
    let candidates = [
        source_dir.join("provider-src").join(name),
        source_dir.join("../share/kata/provider-source").join(name),
        source_dir.join(name),
        source_dir.join("bin").join(name),
    ];
    for cand in candidates {
        if is_regular_source_file(&cand) {
            return Ok(cand);
        }
    }
    bail!(
        "missing required OCI provider binary `{name}` in source directory {}",
        source_dir.display()
    );
}

fn find_guest_binary(source_dir: &Path, name: &str) -> Result<PathBuf> {
    // Never fall back to flat `source_dir/<name>` where `cargo build --workspace`
    // places dynamically-linked glibc binaries.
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

    for cand in candidates {
        if is_regular_source_file(&cand) {
            verify_static_elf64(&cand, name)?;
            return Ok(cand);
        }
    }
    bail!(
        "missing required static guest binary `{name}` (expected under \
         provider-src/toolhost/{name} or x86_64-unknown-linux-musl/<profile>/{name}) in source \
         directory {}",
        source_dir.display()
    );
}

fn find_ip_binary(source_dir: &Path) -> Option<PathBuf> {
    let local = source_dir.join("provider-src/ip");
    if is_regular_source_file(&local) {
        return Some(local);
    }
    let members = source_dir.join("../share/kata/provider-members.toml");
    if let Ok(text) = std::fs::read_to_string(&members) {
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("ip = \"")
                && let Some(val) = rest.strip_suffix('"')
            {
                let p = PathBuf::from(val);
                if is_regular_source_file(&p) {
                    return Some(p);
                }
            }
        }
    }
    std::env::var_os("PATH").and_then(|path_var| {
        std::env::split_paths(&path_var)
            .map(|dir| dir.join("ip"))
            .find(|p| is_regular_source_file(p))
    })
}

fn target_dirs_with_policy(layout: &Layout) -> Vec<(PathBuf, u32, bool)> {
    let is_user = layout.mode == InstallMode::User;
    let restricted_root_mode = if is_user { 0o700 } else { 0o755 };
    let mut dirs = vec![
        (layout.bin_dir.clone(), 0o755, false),
        (layout.systemd_dir.clone(), 0o755, false),
        (layout.config_dir.clone(), restricted_root_mode, is_user),
        (layout.data_dir.clone(), restricted_root_mode, is_user),
        (
            layout.provider_src_dir.clone(),
            restricted_root_mode,
            is_user,
        ),
        (layout.toolhost_dir.clone(), restricted_root_mode, is_user),
    ];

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
        crate::reject_symlink_ancestors(&dir, "target directory", &dir)?;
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
        layout.worker_provider_env.clone(),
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
        if nix::unistd::User::from_name(user)
            .with_context(|| format!("look up host system user `{user}`"))?
            .is_none()
        {
            bail!(
                "missing required host system user `{user}` for --mode system; create it with \
                 your OS account tool before installing (kata never creates system users)"
            );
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
            action: classify_env_action(&effects_env, layout.repo_explicit),
            path: effects_env,
            mode: "0600".to_owned(),
        },
        PlannedFile {
            action: "provision",
            path: layout.worker_provider_env.clone(),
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

fn build_systemctl_commands(layout: &Layout, no_systemctl: bool) -> Vec<Vec<String>> {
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

struct HardenedServiceSpec<'a> {
    name: &'a str,
    description: &'a str,
    unit_deps: &'a str,
    system_user: &'a str,
    state_dir_name: &'a str,
    runtime_dir_name: Option<&'a str>,
    timeout_start_secs: Option<u32>,
    working_dir: &'a Path,
    read_write_paths: Vec<&'a Path>,
    extra_env_lines: &'a str,
    env_file: PathBuf,
    exec_start: String,
}

fn render_hardened_service(layout: &Layout, spec: &HardenedServiceSpec<'_>) -> PlannedUnit {
    let is_system = layout.mode == InstallMode::System;
    let wanted_by = if is_system {
        "multi-user.target"
    } else {
        "default.target"
    };
    let mut sys_extra = String::new();
    if is_system {
        let _ = writeln!(sys_extra, "User={}", spec.system_user);
        let _ = writeln!(sys_extra, "Group={}", spec.system_user);
        let _ = writeln!(sys_extra, "StateDirectory={}", spec.state_dir_name);
        sys_extra.push_str("StateDirectoryMode=0700\n");
        if let Some(rt) = spec.runtime_dir_name {
            let _ = writeln!(sys_extra, "RuntimeDirectory={rt}");
            sys_extra.push_str("RuntimeDirectoryMode=0750\n");
        }
        sys_extra.push_str("ProtectHome=yes\n");
    }
    let timeout_line = spec
        .timeout_start_secs
        .map(|s| format!("TimeoutStartSec={s}\n"))
        .unwrap_or_default();
    let rw_paths = spec
        .read_write_paths
        .iter()
        .map(|p| format!("\"{}\"", p.display()))
        .collect::<Vec<_>>()
        .join(" ");

    let content = format!(
        "[Unit]\n\
         Description={desc} ({mode} mode)\n\
         {unit_deps}\n\
         [Service]\n\
         Type=notify\n\
         NotifyAccess=main\n\
         WatchdogSec=15s\n\
         {timeout_line}\
         KillMode=control-group\n\
         {sys_extra}\
         WorkingDirectory={wd}\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=strict\n\
         ReadWritePaths={rw_paths}\n\
         Restart=on-failure\n\
         RestartSec=2s\n\
         LimitNOFILE=65536\n\
         {extra_env}\
         EnvironmentFile=-{env_file}\n\
         ExecStart={exec_start}\n\n\
         [Install]\n\
         WantedBy={wanted_by}\n",
        desc = spec.description,
        mode = layout.mode.as_str(),
        unit_deps = spec.unit_deps,
        wd = spec.working_dir.display(),
        extra_env = spec.extra_env_lines,
        env_file = spec.env_file.display(),
        exec_start = spec.exec_start,
    );
    PlannedUnit {
        name: spec.name.to_owned(),
        path: layout.systemd_dir.join(spec.name),
        mode: "0644",
        content,
    }
}

fn render_all_units(layout: &Layout) -> Vec<PlannedUnit> {
    let is_system = layout.mode == InstallMode::System;
    let wanted_by = if is_system {
        "multi-user.target"
    } else {
        "default.target"
    };
    let gateway_env_line = layout
        .gateway_url
        .as_deref()
        .map(|u| format!("Environment=\"KATA_GATEWAY_URL={u}\"\n"))
        .unwrap_or_default();

    let mut units = vec![PlannedUnit {
        name: "kata-capsules.slice".to_owned(),
        path: layout.systemd_dir.join("kata-capsules.slice"),
        mode: "0644",
        content: "\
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
        .to_owned(),
    }];

    let base_deps = if is_system {
        "After=network-online.target\nWants=network-online.target\n"
    } else {
        "After=basic.target\n"
    };

    let mut effects_rw: Vec<&Path> = vec![&layout.effects_state];
    if layout.runtime_dir != layout.effects_state {
        effects_rw.push(&layout.runtime_dir);
    }
    if let Some(repo) = &layout.repo {
        effects_rw.push(repo);
    }
    units.push(render_hardened_service(
        layout,
        &HardenedServiceSpec {
            name: "kata-effects.service",
            description: "kata isolated VCS and forge effects worker",
            unit_deps: base_deps,
            system_user: "kata-effects",
            state_dir_name: "kata-effects",
            runtime_dir_name: Some("kata-effects"),
            timeout_start_secs: None,
            working_dir: &layout.effects_state,
            read_write_paths: effects_rw,
            extra_env_lines: "",
            env_file: layout.config_dir.join("effects.env"),
            exec_start: format!("\"{}\"", layout.bin_dir.join("kata-effects").display()),
        },
    ));

    if layout.with_gateway {
        units.push(render_hardened_service(
            layout,
            &HardenedServiceSpec {
                name: "kata-gateway.service",
                description: "kata Linux Model Gateway",
                unit_deps: base_deps,
                system_user: "kata-gateway",
                state_dir_name: "kata-gateway",
                runtime_dir_name: None,
                timeout_start_secs: None,
                working_dir: &layout.gateway_state,
                read_write_paths: vec![&layout.gateway_state],
                extra_env_lines: "",
                env_file: layout.config_dir.join("gateway.env"),
                exec_start: format!("\"{}\"", layout.bin_dir.join("kata-gateway").display()),
            },
        ));
    }

    let control_deps = if is_system {
        "After=network-online.target kata-effects.service kata-gateway.service\n\
         Wants=network-online.target\n"
    } else if layout.with_gateway {
        "After=basic.target kata-effects.service kata-gateway.service\n\
         Wants=kata-effects.service kata-gateway.service\n"
    } else {
        "After=basic.target kata-effects.service kata-gateway.service\n\
         Wants=kata-effects.service\n"
    };
    units.push(render_hardened_service(
        layout,
        &HardenedServiceSpec {
            name: "kata-control.service",
            description: "kata durable control plane",
            unit_deps: control_deps,
            system_user: "kata-control",
            state_dir_name: "kata-control",
            runtime_dir_name: None,
            timeout_start_secs: Some(300),
            working_dir: &layout.control_state,
            read_write_paths: vec![&layout.control_state],
            extra_env_lines: &gateway_env_line,
            env_file: layout.config_dir.join("control.env"),
            exec_start: format!(
                "\"{}\" serve --config \"{}\"",
                layout.bin_dir.join("kata-control").display(),
                layout.config_dir.join("kata.toml").display()
            ),
        },
    ));

    let worker_deps = if is_system {
        "After=network-online.target kata-control.service\nWants=network-online.target\n"
    } else {
        "After=basic.target kata-control.service\nWants=kata-control.service\n"
    };
    let worker_sys_extra = if is_system {
        "User=kata-node\nGroup=kata-node\nStateDirectory=kata-node\nStateDirectoryMode=0700\n"
    } else {
        ""
    };
    let worker_text = format!(
        "[Unit]\n\
         Description=kata execution node ({mode} mode, rootless OCI on pinned youki)\n\
         {worker_deps}\n\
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
         Environment=\"KATA_FIRECRACKER_INIT_BIN={toolhost}/kata-vm-init\"\n\
         Environment=\"KATA_FIRECRACKER_TOOLHOST_BIN={toolhost}/kata-toolhost\"\n\
         Environment=\"KATA_FIRECRACKER_HARNESS_BIN={toolhost}/kata-harness\"\n\
         {gateway_env_line}\
         EnvironmentFile=-{config_dir}/worker.env\n\
         EnvironmentFile=-{provider_env}\n\
         ExecStart=\"{worker_bin}\" connect\n\n\
         [Install]\n\
         WantedBy={wanted_by}\n",
        mode = layout.mode.as_str(),
        worker_state = layout.worker_state.display(),
        toolhost = layout.toolhost_dir.display(),
        config_dir = layout.config_dir.display(),
        provider_env = layout.worker_provider_env.display(),
        worker_bin = layout.bin_dir.join("kata-worker").display(),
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
        atomic_write_bytes(
            &kata_toml_path,
            render_default_kata_toml(layout).as_bytes(),
            toml_mode,
        )?;
    }

    // 5. Provision rootless youki provider into the worker's by-hash store and
    //    write 0600 `<worker_state>/provider.env` (`KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS`).
    provision_youki_provider(layout)?;

    // 6. Write or preserve owner-only (0600) environment files.
    write_or_preserve_env_files(layout, &control_pubkey_hex)?;

    // 7. Atomically stage systemd unit files (always refreshed on upgrade).
    for unit in &plan.units {
        atomic_write_bytes(&unit.path, unit.content.as_bytes(), 0o644)?;
    }

    // 8. Activate units via systemctl unless `--no-systemctl`.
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

/// Stage a clean temporary OCI provider directory containing `kata-provider-youki`,
/// `kata-oci-hook`, optional `ip`, and the exact 2-file `toolhost/{kata-toolhost,kata-harness}`
/// pair, then invoke `kata-worker sandbox install-external-provider --name youki <stage>`
/// and write `<worker_state>/provider.env` (`0600`).
fn provision_youki_provider(layout: &Layout) -> Result<()> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage = layout
        .worker_state
        .join(format!(".provider-stage-{}-{seq}", std::process::id()));
    let stage_toolhost = stage.join("toolhost");

    let run = (|| -> Result<()> {
        ensure_dir_with_mode(&stage, 0o700, true)?;
        ensure_dir_with_mode(&stage_toolhost, 0o700, true)?;
        for name in REQUIRED_PROVIDER_BINS {
            atomic_copy_file(
                &layout.provider_src_dir.join(name),
                &stage.join(name),
                0o755,
            )?;
        }
        for name in ["kata-toolhost", "kata-harness"] {
            atomic_copy_file(
                &layout.toolhost_dir.join(name),
                &stage_toolhost.join(name),
                0o755,
            )?;
        }
        if let Some(ip_src) = find_ip_binary(&layout.source_dir) {
            atomic_copy_file(&ip_src, &stage.join("ip"), 0o755)?;
        }

        let worker_bin = layout.bin_dir.join("kata-worker");
        let output = ProcessCommand::new(&worker_bin)
            .args(["sandbox", "install-external-provider", "--name", "youki"])
            .arg(&stage)
            .env("KATA_EXTERNAL_PROVIDER_STORE", &layout.worker_providers)
            .output()
            .with_context(|| {
                format!(
                    "provision youki external provider via {}",
                    worker_bin.display()
                )
            })?;
        if !output.status.success() {
            bail!(
                "`{} sandbox install-external-provider --name youki` failed ({}):\n{}",
                worker_bin.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let addr = stdout
            .lines()
            .filter_map(|line| {
                line.strip_prefix("export KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS=")
            })
            .next_back()
            .map(str::trim)
            .filter(|v| !v.is_empty() && !v.chars().any(|c| c.is_control() || c.is_whitespace()))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "kata-worker sandbox install-external-provider emitted no valid \
                     KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS:\n{stdout}"
                )
            })?;
        atomic_write_bytes(
            &layout.worker_provider_env,
            format!("KATA_EXTERNAL_EXECUTION_PROVIDER_ADDRESS={addr}\n").as_bytes(),
            0o600,
        )?;
        Ok(())
    })();

    let _ = std::fs::remove_dir_all(&stage);
    run
}

fn ensure_dir_with_mode(path: &Path, mode: u32, owner_only: bool) -> Result<()> {
    crate::reject_symlink_ancestors(path, "target directory", path)?;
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
    if effects_env_path.exists() {
        if layout.repo_explicit
            && let Some(repo) = &layout.repo
        {
            let repo_str = repo.to_string_lossy();
            update_env_keys_preserving_rest(
                &effects_env_path,
                &[("KATA_EFFECTS_REPO", repo_str.as_ref())],
            )?;
        }
    } else {
        let mut buf = format!(
            "PATH={svc_path}\n\
             KATA_EFFECTS_SOCKET={}\n\
             KATA_EFFECTS_IDLE_TIMEOUT_SECS=0\n\
             KATA_EFFECTS_CONTROL_PUBKEYS={control_pubkey_hex}\n",
            layout.effects_socket.display(),
        );
        if let Some(repo) = &layout.repo {
            let _ = writeln!(buf, "KATA_EFFECTS_REPO={}", repo.display());
        }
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

fn atomic_stage_with<F>(dst: &Path, mode: u32, write_fn: F) -> Result<()>
where
    F: FnOnce(&mut File) -> Result<()>,
{
    reject_symlink_or_non_file(dst)?;
    let tmp = unique_temp_path(dst)?;
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut tmp_file = opts
        .open(&tmp)
        .with_context(|| format!("create staging file {}", tmp.display()))?;
    let res = (|| -> Result<()> {
        write_fn(&mut tmp_file)?;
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
    if let Err(err) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, dst) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("rename {} -> {}", tmp.display(), dst.display()));
    }
    if let Some(parent) = dst.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn atomic_copy_file(src: &Path, dst: &Path, mode: u32) -> Result<()> {
    let mut src_file =
        File::open(src).with_context(|| format!("open source binary {}", src.display()))?;
    atomic_stage_with(dst, mode, |tmp| {
        std::io::copy(&mut src_file, tmp)
            .with_context(|| format!("copy {} -> {}", src.display(), dst.display()))?;
        Ok(())
    })
}

fn atomic_write_bytes(dst: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    atomic_stage_with(dst, mode, |tmp| {
        tmp.write_all(bytes)
            .with_context(|| format!("write {}", dst.display()))
    })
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
    if let Some(repo) = &plan.repo {
        println!("  repo:         {}", repo.display()); // kata-spacing: intentional
    }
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

    fn synthetic_elf64(phdr_types: &[u32]) -> Vec<u8> {
        let mut buf = vec![0u8; 64 + phdr_types.len() * 56];
        buf[0..4].copy_from_slice(ELF_MAGIC);
        buf[4] = ELFCLASS64;
        buf[5] = ELFDATA2LSB;
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(
            &u16::try_from(phdr_types.len())
                .expect("phdr count")
                .to_le_bytes(),
        );
        for (idx, &p_type) in phdr_types.iter().enumerate() {
            let off = 64 + idx * 56;
            buf[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
        }
        buf
    }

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
            "http://a:b:80",
            "https://user:pass@gw.example.com",
            "https://gw.example.com:0",
            "https://gw.example.com:99999",
            "https://gw.example.com?foo=bar",
            "https://gw.example.com#frag",
            "https://gw.example.com/a\"b",
            "https://gw.example.com/a\\b",
            "https://gw.example.com/%h",
            "https://gw.example.com\nKATA_EVIL=1",
            "https://gw example.com",
        ] {
            assert!(
                validate_gateway_url(bad).is_err(),
                "expected `{bad}` to be refused"
            );
        }
    }

    #[test]
    fn verify_static_elf64_accepts_static_and_refuses_dynamic_or_non_elf() {
        let tmp = tempfile::tempdir().unwrap();
        let static_bin = tmp.path().join("static-elf");
        std::fs::write(&static_bin, synthetic_elf64(&[1, 2])).unwrap(); // PT_LOAD + PT_DYNAMIC (static-PIE)
        verify_static_elf64(&static_bin, "kata-harness").expect("static ELF64 accepted");

        let dyn_bin = tmp.path().join("dyn-elf");
        std::fs::write(&dyn_bin, synthetic_elf64(&[1, PT_INTERP])).unwrap();
        let err = verify_static_elf64(&dyn_bin, "kata-harness").unwrap_err();
        assert!(err.to_string().contains("PT_INTERP"), "{err}");

        let script = tmp.path().join("script");
        std::fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();
        assert!(verify_static_elf64(&script, "kata-harness").is_err());
    }
}
