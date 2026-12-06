//! Crash-safe, process-wide authority lock for a `kata-control` data directory.
//!
//! [`DataDirLock`] holds a kernel advisory `flock(2)` on `<data_dir>/main.lock`
//! for the entire control-plane or offline-maintenance lifetime. The kernel
//! drops the lock on process death, including `SIGKILL`. Unlike the retired
//! single-host desktop monolith, there is no global per-user desktop discovery
//! singleton: every canonical `data_dir` carries its own independent authority
//! lock.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use kata_core::store::{CasStore, SqliteNativeMemoryStore, SqliteWorkflowStore};
use kata_core::{DurableEventLog, IdempotencyStore, InFlightLedger, OperationalDb};
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::authority_file::{
    AuthorityFilePolicy, MAX_DATA_DIRECTORY_IDENTITY_BYTES, normalize_new_owner_only_file,
    read_bounded_file,
};

const IDENTITY_FILE: &str = "main-identity.json";
const LOCK_FILE: &str = "main.lock";
const MAX_MAIN_LOCK_METADATA_BYTES: u64 = 64 * 1024;
/// The data-directory format generation this binary initializes and accepts.
pub const FORMAT_GENERATION: u32 = 7;

const INITIALIZED_ENGINE_FILES: &[&str] = &[
    "ledger_events.db",
    "operational.db",
    "idempotency.db",
    "memory.db",
    "stage_cache.db",
    "cas.db",
];
const REQUIRED_AUTHORITY_FILES: &[&str] = &[
    "ledger_events.db",
    "operational.db",
    "idempotency.db",
    "memory.db",
    "cas.db",
];
/// Only the authority lock file itself may pre-exist before `<data_dir>` is
/// initialized: keys and `admission.db` live in the separate `<identity_dir>`
/// (ADR 0003 §2).
const ALLOWED_PRE_BOOT_ENTRIES: &[&str] = &[LOCK_FILE];
/// Exact top-level entries permitted in an identity-less directory produced by
/// `kata-control restore` before its first `kata-control serve` mints a fresh
/// `main-identity.json`.
const ALLOWED_RESTORED_ENTRIES: &[&str] = &[
    LOCK_FILE,
    "ledger_events.db",
    "operational.db",
    "idempotency.db",
    "memory.db",
    "stage_cache.db",
    "cas.db",
    "cas",
    "recovery-evidence",
    "recovery-generations",
];

/// Product mode holding the data-directory authority lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MainMode {
    /// The operator's durable control-plane authority.
    Installed,
    /// Retired scratch identity read off disk only (refused by control plane).
    Scratch,
}

/// Immutable identity stored inside every initialized control-plane data directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataDirIdentity {
    pub directory_id: String,
    pub format_generation: u32,
    pub mode: MainMode,
}

/// Non-authoritative diagnostics written after the kernel lock is acquired.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MainLockMetadata {
    pub directory_id: String,
    pub format_generation: u32,
    pub mode: MainMode,
    pub pid: u32,
    pub started_at_unix_ms: u64,
    pub boot_id: Option<String>,
    pub process_generation: String,
    pub binary_version: String,
    pub control_endpoint: Option<String>,
}

/// Exclusive lifetime authority for one canonical `kata-control` data directory.
#[derive(Debug)]
pub struct DataDirLock {
    canonical_data_dir: PathBuf,
    identity: DataDirIdentity,
    metadata: MainLockMetadata,
    _lock: Flock<File>,
}

/// Exclusive writer authority for extracting an incomplete data snapshot into
/// an identity-less offline directory.
#[derive(Debug)]
pub struct OfflineRestoreLock {
    canonical_data_dir: PathBuf,
    _lock: Flock<File>,
}

impl OfflineRestoreLock {
    pub fn acquire(data_dir: &Path) -> Result<Self> {
        reject_final_symlink(data_dir)?;
        std::fs::create_dir_all(data_dir)
            .with_context(|| format!("creating offline restore target {}", data_dir.display()))?;
        reject_final_symlink(data_dir)?;
        let canonical_data_dir = data_dir.canonicalize().with_context(|| {
            format!(
                "canonicalizing offline restore target {}",
                data_dir.display()
            )
        })?;
        refuse_identified_restore_target(&canonical_data_dir)?;

        let lock_path = canonical_data_dir.join(LOCK_FILE);
        let file = open_lock_file(&lock_path)
            .with_context(|| format!("opening offline restore lock {}", lock_path.display()))?;
        let lock = match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(lock) => lock,
            Err((_file, Errno::EWOULDBLOCK)) => bail!(
                "offline restore target {} is already locked; stop kata-control or concurrent maintenance operation before restoring",
                canonical_data_dir.display()
            ),
            Err((_file, errno)) => bail!(
                "Kata cannot establish the required exclusive restore lock on {}: {errno}",
                lock_path.display()
            ),
        };
        verify_lock_contention(&lock_path)?;
        refuse_identified_restore_target(&canonical_data_dir)?;
        Ok(Self {
            canonical_data_dir,
            _lock: lock,
        })
    }

    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.canonical_data_dir
    }
}

fn refuse_identified_restore_target(data_dir: &Path) -> Result<()> {
    let identity = data_dir.join(IDENTITY_FILE);
    match std::fs::symlink_metadata(&identity) {
        Ok(_) => bail!(
            "offline data-snapshot restore refuses identified runtime directory {}; use a separate empty target and preserve both directories offline",
            data_dir.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspect {}", identity.display())),
    }
}

impl DataDirLock {
    /// Initialize or open `data_dir`, reject a final-component symlink, and
    /// acquire its exclusive kernel lock without blocking.
    ///
    /// No caller may open a durable Kata store before this succeeds.
    pub fn acquire(data_dir: &Path, control_endpoint: Option<String>) -> Result<Self> {
        Self::acquire_inner(data_dir, MainMode::Installed, control_endpoint)
    }

    fn acquire_inner(
        data_dir: &Path,
        mode: MainMode,
        control_endpoint: Option<String>,
    ) -> Result<Self> {
        reject_final_symlink(data_dir)?;
        std::fs::create_dir_all(data_dir).with_context(|| {
            format!(
                "creating Kata control data directory {}",
                data_dir.display()
            )
        })?;
        reject_final_symlink(data_dir)?;

        let canonical_data_dir = data_dir.canonicalize().with_context(|| {
            format!(
                "canonicalizing Kata control data directory {}",
                data_dir.display()
            )
        })?;
        let identity_path = canonical_data_dir.join(IDENTITY_FILE);
        if identity_path.exists() {
            inspect_identity(&canonical_data_dir)?
                .expect("identity path exists after successful inspection");
            preflight_clean_installed_engine(&canonical_data_dir)?;
        }
        if !identity_path.exists() && !is_clean_offline_restored_dir(&canonical_data_dir)? {
            refuse_identityless_residue(&canonical_data_dir)?;
        }
        let lock_path = canonical_data_dir.join(LOCK_FILE);
        let file = open_lock_file(&lock_path)
            .with_context(|| format!("opening control authority lock {}", lock_path.display()))?;

        let mut lock = match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(lock) => lock,
            Err((mut file, Errno::EWOULDBLOCK)) => {
                let mut current = String::new();
                let _ = std::io::Read::by_ref(&mut file)
                    .take(MAX_MAIN_LOCK_METADATA_BYTES + 1)
                    .read_to_string(&mut current);
                if u64::try_from(current.len()).unwrap_or(u64::MAX) > MAX_MAIN_LOCK_METADATA_BYTES {
                    current.clear();
                    current.push_str("<holder metadata exceeds safety bound>");
                }
                let holder = current.trim();
                bail!(
                    "Kata control data directory {} is already locked by another process{}; stop kata-control before retrying",
                    canonical_data_dir.display(),
                    if holder.is_empty() {
                        String::new()
                    } else {
                        format!("; diagnostic holder metadata: {holder}")
                    }
                );
            }
            Err((_file, errno)) => {
                bail!(
                    "Kata cannot establish the required exclusive lock on {}: {errno}; this filesystem/host does not provide usable authority lock semantics",
                    lock_path.display()
                );
            }
        };

        verify_lock_contention(&lock_path)?;
        if !identity_path.exists() && !is_clean_offline_restored_dir(&canonical_data_dir)? {
            refuse_identityless_residue(&canonical_data_dir)?;
        }
        let identity = load_or_initialize_identity(&canonical_data_dir, mode)?;
        preflight_clean_installed_engine(&canonical_data_dir)?;
        validate_clean_engine_store_set(&canonical_data_dir)?;

        let metadata = MainLockMetadata {
            directory_id: identity.directory_id.clone(),
            format_generation: identity.format_generation,
            mode,
            pid: std::process::id(),
            started_at_unix_ms: kata_types::time::now_ms(),
            boot_id: host_boot_id(),
            process_generation: Ulid::new().to_string(),
            binary_version: env!("CARGO_PKG_VERSION").to_string(),
            control_endpoint,
        };
        let encoded = serde_json::to_vec(&metadata).context("serializing main lock metadata")?;
        lock.set_len(0)
            .with_context(|| format!("truncating main lock metadata {}", lock_path.display()))?;
        lock.seek(SeekFrom::Start(0))
            .with_context(|| format!("seeking main lock metadata {}", lock_path.display()))?;
        lock.write_all(&encoded)
            .map_err(|error| authority_write_error("writing", &lock_path, error))?;
        lock.write_all(b"\n")
            .map_err(|error| authority_write_error("finishing", &lock_path, error))?;
        lock.sync_data()
            .map_err(|error| authority_write_error("syncing", &lock_path, error))?;

        Ok(Self {
            canonical_data_dir,
            identity,
            metadata,
            _lock: lock,
        })
    }

    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.canonical_data_dir
    }

    #[must_use]
    pub fn identity(&self) -> &DataDirIdentity {
        &self.identity
    }

    #[must_use]
    pub fn metadata(&self) -> &MainLockMetadata {
        &self.metadata
    }
}

/// Read an existing immutable directory identity without creating or locking
/// the directory.
pub fn inspect_identity(data_dir: &Path) -> Result<Option<DataDirIdentity>> {
    let path = data_dir.join(IDENTITY_FILE);
    match read_identity_bytes(&path) {
        Ok(bytes) => {
            let identity = serde_json::from_slice(&bytes)
                .with_context(|| format!("parsing data-directory identity {}", path.display()))?;
            validate_identity(&identity, &path)?;
            Ok(Some(identity))
        }
        Err(error) if is_not_found(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Read bounded non-authoritative holder diagnostics without acquiring the lock.
pub fn inspect_lock_metadata(data_dir: &Path) -> Result<Option<MainLockMetadata>> {
    let path = data_dir.join(LOCK_FILE);
    match read_bounded_file(
        &path,
        AuthorityFilePolicy::owner_only(
            "main authority lock metadata",
            MAX_MAIN_LOCK_METADATA_BYTES,
        ),
    ) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing main lock metadata {}", path.display()))
            .map(Some),
        Err(error) if is_not_found(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

fn host_boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn reject_final_symlink(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => bail!(
            "Kata control data directory {} is a symlink; use the canonical directory itself so one spelling cannot create a second authority",
            path.display()
        ),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error)
            .with_context(|| format!("inspecting Kata control data directory {}", path.display())),
    }
}

fn load_or_initialize_identity(data_dir: &Path, mode: MainMode) -> Result<DataDirIdentity> {
    let path = data_dir.join(IDENTITY_FILE);
    match read_identity_bytes(&path) {
        Ok(bytes) => {
            let identity: DataDirIdentity = serde_json::from_slice(&bytes).with_context(|| {
                format!(
                    "parsing immutable data-directory identity {}",
                    path.display()
                )
            })?;
            validate_identity(&identity, &path)?;
            if identity.mode != mode {
                bail!(
                    "Kata data directory {} was initialized for {:?} mode and cannot be opened as {:?}; scratch and control-plane authority never share a data directory",
                    path.display(),
                    identity.mode,
                    mode
                );
            }
            Ok(identity)
        }
        Err(error) if is_not_found(&error) => {
            if is_clean_offline_restored_dir(data_dir)? {
                preflight_clean_installed_engine(data_dir)?;
                validate_clean_engine_store_set(data_dir)?;
            } else {
                refuse_identityless_residue(data_dir)?;
                initialize_clean_installed_engine(data_dir)?;
                preflight_clean_installed_engine(data_dir)?;
            }
            let identity = DataDirIdentity {
                directory_id: Ulid::new().to_string(),
                format_generation: FORMAT_GENERATION,
                mode,
            };
            let temporary = data_dir.join(format!(".main-identity-{}.tmp", Ulid::new()));
            let mut file = open_identity_for_create(&temporary).with_context(|| {
                format!(
                    "creating temporary data-directory identity {}",
                    temporary.display()
                )
            })?;
            normalize_new_owner_only_file(
                &file,
                &temporary,
                "immutable data-directory identity temporary",
            )?;
            let mut encoded = serde_json::to_vec_pretty(&identity)
                .context("serializing data-directory identity")?;
            encoded.push(b'\n');
            file.write_all(&encoded).with_context(|| {
                format!("writing data-directory identity {}", temporary.display())
            })?;
            file.sync_all().with_context(|| {
                format!("syncing data-directory identity {}", temporary.display())
            })?;
            drop(file);
            std::fs::rename(&temporary, &path).with_context(|| {
                format!(
                    "publishing immutable data-directory identity {} -> {}",
                    temporary.display(),
                    path.display()
                )
            })?;
            sync_directory(data_dir)?;
            Ok(identity)
        }
        Err(error) => Err(error),
    }
}

fn initialize_clean_installed_engine(data_dir: &Path) -> Result<()> {
    drop(
        InFlightLedger::open_at(&data_dir.join("ledger_events.db"))
            .context("initialize clean ledger_events.db")?,
    );
    drop(
        OperationalDb::open(data_dir.join("operational.db"))
            .context("initialize clean operational.db")?,
    );
    drop(
        IdempotencyStore::open(data_dir.join("idempotency.db"))
            .context("initialize clean idempotency.db")?,
    );
    drop(
        SqliteNativeMemoryStore::open(data_dir.join("memory.db"))
            .context("initialize clean memory.db")?,
    );
    drop(
        SqliteWorkflowStore::open(data_dir.join("stage_cache.db"))
            .context("initialize clean stage-cache/CAS store set")?,
    );
    std::fs::create_dir(data_dir.join("recovery-evidence"))
        .context("initialize authoritative imported recovery evidence root")?;
    validate_clean_engine_store_set(data_dir)
        .context("validate the freshly initialized clean engine store set")?;
    for name in INITIALIZED_ENGINE_FILES {
        kata_core::store::sqlite_backed::checkpoint_and_sync_initialized_file(
            &data_dir.join(name),
            name,
        )
        .with_context(|| format!("durably publish initialized {name}"))?;
    }
    sync_directory(data_dir).context("sync clean engine store-set directory")
}

pub(crate) fn preflight_clean_installed_engine(data_dir: &Path) -> Result<()> {
    kata_core::durable_assets::refuse_undeclared_databases(data_dir)?;
    let mut missing = Vec::new();
    for name in REQUIRED_AUTHORITY_FILES {
        let path = data_dir.join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => {}
            Ok(_) => bail!(
                "clean engine authority {} is not a regular file; refusing before metadata or store mutation",
                path.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => missing.push(*name),
            Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
        }
    }
    for (name, missing_name) in [("cas", "cas/"), ("recovery-evidence", "recovery-evidence/")] {
        let tree = data_dir.join(name);
        match std::fs::symlink_metadata(&tree) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => bail!(
                "clean engine authority {} is not a directory; refusing before metadata or store mutation",
                tree.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(missing_name);
            }
            Err(error) => {
                return Err(error).with_context(|| format!("inspect {}", tree.display()));
            }
        }
    }
    if !missing.is_empty() {
        bail!(
            "clean engine restart is missing required authority asset(s): {}; refusing to create empty replacements",
            missing.join(", ")
        );
    }

    OperationalDb::refuse_noncurrent_file_schema(data_dir.join("operational.db"))?;
    DurableEventLog::refuse_noncurrent_file_schema(data_dir.join("ledger_events.db"))?;
    SqliteNativeMemoryStore::refuse_noncurrent_file_schema(data_dir.join("memory.db"))?;
    IdempotencyStore::refuse_noncurrent_file_schema(data_dir.join("idempotency.db"))?;
    CasStore::refuse_noncurrent_file_schema(data_dir.join("cas.db"))?;
    Ok(())
}

fn validate_clean_engine_store_set(data_dir: &Path) -> Result<()> {
    drop(
        InFlightLedger::open_at(&data_dir.join("ledger_events.db"))
            .context("validate clean ledger_events.db")?,
    );
    drop(
        OperationalDb::open(data_dir.join("operational.db"))
            .context("validate clean operational.db")?,
    );
    drop(
        IdempotencyStore::open(data_dir.join("idempotency.db"))
            .context("validate clean idempotency.db")?,
    );
    drop(
        SqliteNativeMemoryStore::open(data_dir.join("memory.db"))
            .context("validate clean memory.db")?,
    );
    drop(
        SqliteWorkflowStore::open(data_dir.join("stage_cache.db"))
            .context("validate clean stage-cache/CAS store set")?,
    );
    Ok(())
}

fn validate_identity(identity: &DataDirIdentity, path: &Path) -> Result<()> {
    if identity.directory_id.is_empty() || identity.format_generation != FORMAT_GENERATION {
        bail!(
            "invalid Kata data-directory identity {}: expected non-empty directory_id and \
             format_generation={FORMAT_GENERATION}. Use a new empty data directory and \
             preserve this directory offline",
            path.display()
        );
    }
    Ok(())
}

/// Detect a clean directory produced by `kata-control restore` (no
/// `main-identity.json` yet, zero foreign entries, every authoritative store
/// at current schema, and `operational.db::control_plane_meta.restored_at_ms`
/// populated by `mint_restored_control_generation`).
fn is_clean_offline_restored_dir(data_dir: &Path) -> Result<bool> {
    let op_path = data_dir.join("operational.db");
    if !op_path.is_file() {
        return Ok(false);
    }
    for entry in std::fs::read_dir(data_dir).with_context(|| {
        format!(
            "inspecting candidate restored data directory {}",
            data_dir.display()
        )
    })? {
        let entry = entry.with_context(|| {
            format!(
                "reading candidate restored data-directory entry in {}",
                data_dir.display()
            )
        })?;
        let name = entry.file_name();
        if !ALLOWED_RESTORED_ENTRIES
            .iter()
            .any(|allowed| name == std::ffi::OsStr::new(allowed))
        {
            return Ok(false);
        }
    }
    preflight_clean_installed_engine(data_dir)?;
    let meta = OperationalDb::read_control_plane_meta_readonly(&op_path)
        .with_context(|| format!("query control_plane_meta in {}", op_path.display()))?;
    Ok(meta.is_some_and(|m| m.restored_at_ms.is_some()))
}

#[allow(
    clippy::unnecessary_debug_formatting,
    reason = "escape untrusted and non-UTF-8 residue names in the refusal diagnostic"
)]
fn refuse_identityless_residue(data_dir: &Path) -> Result<()> {
    for entry in std::fs::read_dir(data_dir).with_context(|| {
        format!(
            "inspecting identity-less data directory {}",
            data_dir.display()
        )
    })? {
        let entry = entry.with_context(|| {
            format!(
                "reading identity-less data-directory entry in {}",
                data_dir.display()
            )
        })?;
        let name = entry.file_name();
        if ALLOWED_PRE_BOOT_ENTRIES
            .iter()
            .any(|allowed| name == std::ffi::OsStr::new(allowed))
        {
            continue;
        }
        bail!(
            "Kata data directory {} has no clean-format main identity and contains preserved entry {:?}; refusing to reinterpret retired, interrupted, or foreign state. Use a new empty directory and preserve this one offline.",
            data_dir.display(),
            name
        );
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .with_context(|| format!("opening data directory {} for sync", path.display()))?
        .sync_all()
        .with_context(|| format!("syncing data directory {}", path.display()))
}

fn open_lock_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).read(true).write(true);
    owner_only(&mut options);
    no_follow(&mut options);
    nonblocking_cloexec(&mut options);
    let (file, created) = match options.open(path) {
        Ok(file) => (file, true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut existing = OpenOptions::new();
            existing.read(true).write(true);
            no_follow(&mut existing);
            nonblocking_cloexec(&mut existing);
            (
                existing.open(path).with_context(|| {
                    format!("opening existing main authority lock {}", path.display())
                })?,
                false,
            )
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("creating main authority lock {}", path.display()));
        }
    };
    if created {
        set_owner_only_file(&file, path)?;
    }
    validate_main_lock_file(&file, path)?;
    validate_main_lock_path(&file, path)?;
    Ok(file)
}

fn validate_main_lock_file(file: &File, path: &Path) -> Result<()> {
    let metadata = file
        .metadata()
        .with_context(|| format!("inspecting main authority lock {}", path.display()))?;
    if !metadata.is_file() {
        bail!(
            "main authority lock {} must be a regular file",
            path.display()
        );
    }
    if metadata.len() > MAX_MAIN_LOCK_METADATA_BYTES {
        bail!(
            "main authority lock {} exceeds the {}-byte safety bound",
            path.display(),
            MAX_MAIN_LOCK_METADATA_BYTES
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let expected_uid = nix::unistd::geteuid().as_raw();
        if metadata.uid() != expected_uid {
            bail!(
                "main authority lock {} is owned by uid {}, expected {}",
                path.display(),
                metadata.uid(),
                expected_uid
            );
        }
        if metadata.mode() & 0o7777 != 0o600 {
            bail!("main authority lock {} must have mode 0600", path.display());
        }
        if metadata.nlink() != 1 {
            bail!(
                "main authority lock {} must have exactly one link",
                path.display()
            );
        }
    }
    Ok(())
}

fn validate_main_lock_path(file: &File, path: &Path) -> Result<()> {
    let current = std::fs::symlink_metadata(path)
        .with_context(|| format!("rebinding main authority lock {}", path.display()))?;
    if current.file_type().is_symlink() || !current.is_file() {
        bail!(
            "main authority lock {} changed or is not a regular file",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        let opened = file
            .metadata()
            .with_context(|| format!("inspecting opened main authority lock {}", path.display()))?;
        if (opened.dev(), opened.ino()) != (current.dev(), current.ino()) {
            bail!(
                "main authority lock {} was replaced while being acquired",
                path.display()
            );
        }
    }
    validate_main_lock_file(file, path)
}

#[cfg(unix)]
fn set_owner_only_file(file: &File, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting owner-only main authority lock {}", path.display()))
}

#[cfg(not(unix))]
fn set_owner_only_file(_file: &File, _path: &Path) -> Result<()> {
    Ok(())
}

fn read_identity_bytes(path: &Path) -> Result<Vec<u8>> {
    read_bounded_file(
        path,
        AuthorityFilePolicy::owner_only(
            "immutable data-directory identity",
            MAX_DATA_DIRECTORY_IDENTITY_BYTES,
        ),
    )
}

fn is_not_found(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}

fn open_identity_for_create(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    owner_only(&mut options);
    no_follow(&mut options);
    options.open(path)
}

#[cfg(unix)]
fn owner_only(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.mode(0o600);
}

#[cfg(not(unix))]
fn owner_only(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn no_follow(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;
    options.custom_flags(libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn no_follow(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn nonblocking_cloexec(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt as _;

    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
}

#[cfg(not(unix))]
fn nonblocking_cloexec(_options: &mut OpenOptions) {}

fn verify_lock_contention(lock_path: &Path) -> Result<()> {
    let probe = open_lock_file(lock_path)
        .with_context(|| format!("opening lock-semantics probe {}", lock_path.display()))?;
    match Flock::lock(probe, FlockArg::LockExclusiveNonblock) {
        Err((_probe, Errno::EWOULDBLOCK)) => Ok(()),
        Ok(probe_lock) => {
            drop(probe_lock);
            bail!(
                "filesystem did not enforce independent contention for {}; refusing to run an authoritative control plane on unsupported lock semantics",
                lock_path.display()
            );
        }
        Err((_probe, errno)) => bail!(
            "could not verify lock semantics for {}: {errno}; move the Kata data directory to a local filesystem with working flock(2) semantics and retry",
            lock_path.display()
        ),
    }
}

fn authority_write_error(action: &str, path: &Path, error: std::io::Error) -> anyhow::Error {
    if error.raw_os_error() == Some(libc::ENOSPC) {
        anyhow::anyhow!(
            "{action} main lock metadata {} failed: no space left on device (ENOSPC); free space on the filesystem containing the Kata data directory and retry `kata-control serve`",
            path.display(),
        )
    } else {
        anyhow::Error::new(error).context(format!("{action} main lock metadata {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquire_initializes_clean_engine_and_rejects_concurrent_holder() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let lock = DataDirLock::acquire(&data_dir, Some("http://127.0.0.1:8400".into())).unwrap();
        assert_eq!(lock.identity().format_generation, FORMAT_GENERATION);
        assert!(data_dir.join("main-identity.json").is_file());
        assert!(data_dir.join("operational.db").is_file());
        assert!(data_dir.join("cas.db").is_file());
        assert!(data_dir.join("recovery-evidence").is_dir());

        let err = DataDirLock::acquire(&data_dir, None)
            .expect_err("second acquisition on same data_dir must contend on flock");
        assert!(
            format!("{err:#}").contains("already locked"),
            "unexpected contention error: {err:#}"
        );
        drop(lock);

        let reopened = DataDirLock::acquire(&data_dir, None).unwrap();
        assert_eq!(
            reopened.identity().directory_id,
            inspect_identity(&data_dir).unwrap().unwrap().directory_id
        );
    }

    #[test]
    fn acquire_refuses_identityless_foreign_residue_including_misplaced_control_keys() {
        let dir = tempfile::tempdir().unwrap();
        let dirty = dir.path().join("dirty");
        std::fs::create_dir(&dirty).unwrap();
        std::fs::write(dirty.join("stray.db"), b"foreign").unwrap();
        let err =
            DataDirLock::acquire(&dirty, None).expect_err("identityless residue must be refused");
        assert!(format!("{err:#}").contains("no clean-format main identity"));

        // ADR 0003 §2: Ed25519 keys belong in the separate identity_dir, never data_dir.
        let misplaced = dir.path().join("misplaced-keys");
        std::fs::create_dir(&misplaced).unwrap();
        std::fs::write(misplaced.join("control.ed25519.key"), "00".repeat(32)).unwrap();
        std::fs::write(misplaced.join("control.ed25519.pub"), "11".repeat(32)).unwrap();
        let err = DataDirLock::acquire(&misplaced, None)
            .expect_err("control keys placed in data_dir must be refused as foreign residue");
        assert!(format!("{err:#}").contains("no clean-format main identity"));
    }

    #[test]
    fn acquire_refuses_final_component_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = dir.path().join("alias");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = DataDirLock::acquire(&link, None).expect_err("symlink data_dir must refuse");
        assert!(format!("{err:#}").contains("is a symlink"));
    }
}
