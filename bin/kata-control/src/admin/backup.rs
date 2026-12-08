//! `kata-control backup` / `kata-control restore` — bounded database-snapshot
//! operations over the control plane's `<data_dir>` and `<identity_dir>/admission.db`
//! (with zero private keys ever copied, ADR 0003 §2 & `Restore.tla`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use kata_core::ConfigManager;
use kata_core::durable_assets::ConsistencyToken;
use kata_core::operational::OperationalDb;
use kata_core::store::backup::{
    BackupManifest, CaptureOutcome, backup_data_dir_with_consistency_token, manifest_completeness,
    preflight_restore_artifact,
};
use kata_core::store::restore_data_dir;
use kata_node_session::NodeRegistry;

use crate::data_dir_lock::OfflineRestoreLock;

/// Relative path inside a backup artifact holding the non-secret snapshot of
/// `<identity_dir>/admission.db` (NEVER any `.key` private key file).
pub const BACKUP_ADMISSION_DB_REL: &str = "identity/admission.db";

/// `kata-control backup --config <path> --out <dir> [--identity-dir <dir>]`.
pub fn run_backup_cmd(config: PathBuf, out: PathBuf, identity_dir: Option<PathBuf>) -> Result<()> {
    print!(
        "{}",
        backup_and_render(&config, &out, identity_dir.as_deref())?
    );
    Ok(())
}

/// Execute backup and return the rendered operator report.
pub fn backup_and_render(
    config: &Path,
    out: &Path,
    identity_dir_override: Option<&Path>,
) -> Result<String> {
    let mgr = ConfigManager::load(config)
        .with_context(|| format!("failed to load config at {}", config.display()))?;
    let cfg = mgr.snapshot();
    let data_dir = cfg.node.data_dir.canonicalize().with_context(|| {
        format!(
            "data_dir {} does not resolve to an existing backup source",
            cfg.node.data_dir.display()
        )
    })?;
    let identity_dir = match identity_dir_override {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => cfg.node.resolved_identity_dir(),
    };

    let outcome = backup_data_dir_with_consistency_token(&data_dir, out, Some(&mgr))
        .with_context(|| format!("backup of {} failed", data_dir.display()))?;

    // Snapshot `<identity_dir>/admission.db` separately if present (NEVER copies private keys).
    let admission_src = identity_dir.join("admission.db");
    let admission_captured = if admission_src.is_file() {
        kata_types::identity_dir::ensure_or_verify_identity_dir(&identity_dir).with_context(
            || {
                format!(
                    "verify control identity directory {} before snapshotting admission.db",
                    identity_dir.display()
                )
            },
        )?;
        let registry = NodeRegistry::open(&admission_src)
            .map_err(|err| anyhow::anyhow!("open {}: {err}", admission_src.display()))?;
        let dst = out.join(BACKUP_ADMISSION_DB_REL);
        registry
            .snapshot_to_path(&dst)
            .map_err(|err| anyhow::anyhow!("snapshot admission.db to {}: {err}", dst.display()))?;
        true
    } else {
        false
    };

    Ok(render_backup_report(
        &data_dir,
        &identity_dir,
        out,
        &outcome,
        admission_captured,
    ))
}

fn render_backup_report(
    data_dir: &Path,
    identity_dir: &Path,
    out: &Path,
    outcome: &CaptureOutcome,
    admission_captured: bool,
) -> String {
    use std::fmt::Write as _;

    let manifest = &outcome.manifest;
    let mut report = String::new();
    let _ = writeln!(report, "--- kata-control backup ---");
    let _ = writeln!(report, "data_dir = {}", data_dir.display());
    let _ = writeln!(report, "identity_dir = {}", identity_dir.display());
    let _ = writeln!(report, "artifact = {}", out.display());
    let _ = write!(
        report,
        "{}",
        manifest_completeness(manifest).explaining(
            outcome
                .omitted
                .iter()
                .map(|omitted| (omitted.name.as_str(), omitted.reason.clone()))
        )
    );
    let _ = writeln!(report, "databases captured = {}", manifest.databases.len());
    for db in &manifest.databases {
        let _ = writeln!(report, "  {db}");
    }
    let _ = writeln!(
        report,
        "admission registry captured = {}",
        if admission_captured {
            "yes (identity/admission.db; zero private keys copied)"
        } else {
            "no (absent)"
        }
    );
    let _ = write!(report, "{}", render_tree_section(manifest, "captured"));
    let _ = writeln!(
        report,
        "config bundled = {}",
        if manifest.config_included {
            "yes"
        } else {
            "no"
        }
    );
    let _ = writeln!(report, "capture order (referenced-first) =");
    for entry in outcome.consistency.entries() {
        let _ = writeln!(report, "  {} [{:?}]", entry.asset, entry.rank);
    }
    let _ = writeln!(
        report,
        "max capture skew = {} ms",
        outcome.consistency.max_skew_ms()
    );
    let _ = writeln!(report, "---------------------------");
    report
}

fn render_tree_section(manifest: &BackupManifest, verb: &str) -> String {
    use std::fmt::Write as _;

    let mut section = String::new();
    if manifest.trees.is_empty() && manifest.tree_roots.is_empty() {
        return section;
    }
    let _ = writeln!(section, "asset trees {verb} = {}", manifest.trees.len());
    for tree in &manifest.trees {
        let _ = writeln!(
            section,
            "  {} [{:?}] — {} object(s), {} byte(s), {}",
            tree.name,
            tree.root,
            tree.entry_count,
            tree.total_byte_len,
            if tree.entry_digest.is_some() {
                "per-object and index digests recorded"
            } else {
                "NO integrity evidence recorded"
            }
        );
    }
    section
}

/// Summary of the ADR 0003 §2 post-restore `admission.db` state.
enum RestoreAdmissionStatus {
    NoAdmissionDb,
    PendingGatewayMirrorAdoption {
        admission_seq: u64,
    },
    DroppedAdmittedKeysNoMirror {
        new_admission_seq: u64,
        dropped: usize,
    },
}

/// `kata-control restore --from <dir> --config <path> [--restore-config] [--identity-dir <dir>] [--no-gateway-mirror]`.
pub fn run_restore_cmd(
    from: PathBuf,
    config: PathBuf,
    restore_config: bool,
    identity_dir_override: Option<PathBuf>,
    no_gateway_mirror: bool,
) -> Result<()> {
    let mgr = ConfigManager::load(&config)
        .with_context(|| format!("failed to load config at {}", config.display()))?;
    let config_target = mgr.path().to_path_buf();
    let cfg = mgr.snapshot();
    let data_dir = &cfg.node.data_dir;
    let identity_dir = match identity_dir_override {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => cfg.node.resolved_identity_dir(),
    };
    let restore_config_to = restore_config.then_some(config_target);
    let report = restore_from_artifact_dir(
        &from,
        data_dir,
        &identity_dir,
        restore_config_to.as_deref(),
        no_gateway_mirror,
    )?;
    print!("{report}");
    Ok(())
}

/// Core offline restore pipeline shared by local `--from <dir>` and R2
/// `--from-r2` restores: preflight -> exclusive offline lock -> `restore_data_dir`
/// -> control generation bump + post-restore dispatch hold `W` -> `admission.db`
/// restore policy (ADR 0003 §2, §4, §10 & `Restore.tla`).
pub fn restore_from_artifact_dir(
    from: &Path,
    data_dir: &Path,
    identity_dir: &Path,
    restore_config_to: Option<&Path>,
    no_gateway_mirror: bool,
) -> Result<String> {
    preflight_restore_artifact(from, data_dir, restore_config_to)
        .with_context(|| format!("restore artifact preflight failed for {}", from.display()))?;

    let authority_lock = OfflineRestoreLock::acquire(data_dir).with_context(|| {
        format!(
            "restore cannot acquire exclusive control-plane authority for {}; stop kata-control before restoring",
            data_dir.display()
        )
    })?;

    let data_dir = authority_lock.data_dir();
    let manifest = restore_data_dir(from, data_dir, restore_config_to)
        .with_context(|| format!("restore into {} failed", data_dir.display()))?;
    std::fs::create_dir_all(data_dir.join("cas"))
        .with_context(|| format!("ensure restored cas dir in {}", data_dir.display()))?;
    std::fs::create_dir_all(data_dir.join("recovery-evidence")).with_context(|| {
        format!(
            "ensure restored recovery-evidence dir in {}",
            data_dir.display()
        )
    })?;

    // ADR 0003 §4 / `Restore.tla`: mint a fresh `control_generation` and arm
    // the restore dispatch hold `W` inside the restored `operational.db` so no
    // pre-restore worker can `Resume` across a restore boundary.
    let restored_control_gen = {
        let op_path = data_dir.join("operational.db");
        if op_path.is_file() {
            let op = OperationalDb::open(&op_path).with_context(|| {
                format!(
                    "open restored operational.db at {} to mint control_generation",
                    op_path.display()
                )
            })?;
            let now_ms = i64::try_from(kata_types::time::now_ms()).unwrap_or(i64::MAX);
            let meta = op
                .mint_restored_control_generation(now_ms)
                .context("mint restored control_generation in operational.db")?;
            drop(op);
            kata_core::store::sqlite_backed::checkpoint_and_sync_initialized_file(
                &op_path,
                "operational.db",
            )
            .context("checkpoint restored operational.db after minting control_generation")?;
            Some(meta.control_generation)
        } else {
            None
        }
    };

    // ADR 0003 §2 / `Restore.tla`: `<identity_dir>` is separate from `<data_dir>`
    // and survives a `<data_dir>` restore. If `<identity_dir>/admission.db`
    // already exists on disk, preserve it (never clobber post-backup revocations
    // with an older backup copy) and apply the restore policy in place. When
    // restoring into a fresh `<identity_dir>` that carries no `admission.db`,
    // stage the artifact copy into a `0600` temp file, apply the restore policy
    // and checkpoint/fsync it BEFORE atomically renaming into place (closing the
    // M0 F6 crash window).
    let artifact_admission = from.join(BACKUP_ADMISSION_DB_REL);
    let target_admission = identity_dir.join("admission.db");
    let admission_status = if target_admission.is_file() {
        kata_types::identity_dir::ensure_or_verify_identity_dir(identity_dir).with_context(
            || {
                format!(
                    "verify surviving identity directory {}",
                    identity_dir.display()
                )
            },
        )?;
        let status = apply_restore_admission_policy(&target_admission, no_gateway_mirror)?;
        kata_core::store::sqlite_backed::checkpoint_and_sync_initialized_file(
            &target_admission,
            "admission.db",
        )
        .context("checkpoint surviving admission.db after applying restore policy")?;
        status
    } else if artifact_admission.is_file() {
        kata_types::identity_dir::ensure_or_verify_identity_dir(identity_dir).with_context(
            || {
                format!(
                    "verify target identity directory {}",
                    identity_dir.display()
                )
            },
        )?;
        let tmp = identity_dir.join(format!(".admission.db.restore.{}.tmp", std::process::id()));
        std::fs::copy(&artifact_admission, &tmp).with_context(|| {
            format!(
                "stage restored admission.db {} -> {}",
                artifact_admission.display(),
                tmp.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("chmod 0600 {}", tmp.display()))?;
        }
        let status = match apply_restore_admission_policy(&tmp, no_gateway_mirror) {
            Ok(status) => status,
            Err(err) => {
                let _ = std::fs::remove_file(&tmp);
                let _ = std::fs::remove_file(format!("{}-wal", tmp.display()));
                let _ = std::fs::remove_file(format!("{}-shm", tmp.display()));
                return Err(err);
            }
        };
        kata_core::store::sqlite_backed::checkpoint_and_sync_initialized_file(
            &tmp,
            "staged admission.db",
        )
        .context("checkpoint staged admission.db before atomic install")?;
        let _ = std::fs::remove_file(format!("{}-wal", tmp.display()));
        let _ = std::fs::remove_file(format!("{}-shm", tmp.display()));
        // Remove any stale WAL/SHM sidecars before swapping in the clean snapshot.
        let _ = std::fs::remove_file(identity_dir.join("admission.db-wal"));
        let _ = std::fs::remove_file(identity_dir.join("admission.db-shm"));
        std::fs::rename(&tmp, &target_admission).with_context(|| {
            format!(
                "install restored admission.db {} -> {}",
                tmp.display(),
                target_admission.display()
            )
        })?;
        if let Ok(dir_handle) = std::fs::File::open(identity_dir) {
            let _ = dir_handle.sync_all();
        }
        status
    } else {
        RestoreAdmissionStatus::NoAdmissionDb
    };

    Ok(render_restore_report(
        from,
        data_dir,
        identity_dir,
        &manifest,
        restore_config_to,
        restored_control_gen,
        &admission_status,
    ))
}

fn apply_restore_admission_policy(
    admission_db_path: &Path,
    no_gateway_mirror: bool,
) -> Result<RestoreAdmissionStatus> {
    let registry = NodeRegistry::open(admission_db_path)
        .map_err(|err| anyhow::anyhow!("open restored {}: {err}", admission_db_path.display()))?;
    if no_gateway_mirror {
        let (new_admission_seq, dropped) = registry
            .drop_all_admitted_keys_for_no_mirror_restore()
            .map_err(|err| anyhow::anyhow!("drop admitted keys for no-mirror restore: {err}"))?;
        Ok(RestoreAdmissionStatus::DroppedAdmittedKeysNoMirror {
            new_admission_seq,
            dropped,
        })
    } else {
        registry
            .mark_restore_adoption_pending()
            .map_err(|err| anyhow::anyhow!("latch restore_adoption_pending: {err}"))?;
        let admission_seq = registry
            .admission_seq()
            .map_err(|err| anyhow::anyhow!("read admission_seq: {err}"))?;
        Ok(RestoreAdmissionStatus::PendingGatewayMirrorAdoption { admission_seq })
    }
}

fn render_restore_report(
    from: &Path,
    data_dir: &Path,
    identity_dir: &Path,
    manifest: &BackupManifest,
    restored_config: Option<&Path>,
    restored_control_gen: Option<u64>,
    admission_status: &RestoreAdmissionStatus,
) -> String {
    use std::fmt::Write as _;

    let mut report = String::new();
    let _ = writeln!(report, "--- kata-control restore ---");
    let _ = writeln!(report, "artifact = {}", from.display());
    let _ = writeln!(report, "data_dir = {}", data_dir.display());
    let _ = writeln!(report, "identity_dir = {}", identity_dir.display());
    let _ = write!(report, "{}", manifest_completeness(manifest));
    let verified = manifest
        .assets
        .iter()
        .filter(|asset| asset.digest.is_some())
        .count();
    let _ = writeln!(
        report,
        "artifact manifest version = {} (integrity-verified assets: {verified} of {})",
        manifest.version,
        manifest.databases.len() + usize::from(manifest.config_included)
    );
    if verified == 0 {
        let _ = writeln!(
            report,
            "  this artifact carries NO content digests; its bytes were restored unverified"
        );
    }
    if let Some(skew) = manifest
        .capture_order
        .as_ref()
        .map(ConsistencyToken::max_skew_ms)
    {
        let _ = writeln!(report, "max capture skew = {skew} ms");
    }
    let _ = writeln!(report, "databases restored = {}", manifest.databases.len());
    for db in &manifest.databases {
        let _ = writeln!(report, "  {db}");
    }
    if let Some(control_gen) = restored_control_gen {
        let _ = writeln!(
            report,
            "restored control_generation = {control_gen} (dispatch hold W armed on next boot)"
        );
    }
    match admission_status {
        RestoreAdmissionStatus::NoAdmissionDb => {
            let _ = writeln!(report, "admission registry = absent");
        }
        RestoreAdmissionStatus::PendingGatewayMirrorAdoption { admission_seq } => {
            let _ = writeln!(
                report,
                "admission registry = restore_adoption_pending (local seq={admission_seq}; \
                 next boot requires --gateway-url to adopt gateway revocations before admitting nodes)"
            );
        }
        RestoreAdmissionStatus::DroppedAdmittedKeysNoMirror {
            new_admission_seq,
            dropped,
        } => {
            let _ = writeln!(
                report,
                "admission registry = no-gateway-mirror (dropped {dropped} admitted key(s), \
                 preserved revocations, bumped admission_seq={new_admission_seq}; re-enroll nodes)"
            );
        }
    }
    let _ = write!(report, "{}", render_tree_section(manifest, "restored"));
    if let Some(restored_config) = restored_config {
        let _ = writeln!(report, "config restored to {}", restored_config.display());
    }
    let _ = writeln!(report, "----------------------------");
    let _ = writeln!(
        report,
        "offline restore complete (no source main-identity.json copied): first `kata-control serve` will mint a fresh runtime directory identity, reconcile the gateway admission mirror (unless --no-gateway-mirror was passed), and observe the restore dispatch hold W."
    );
    report
}
