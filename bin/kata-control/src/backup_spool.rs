//! Continuous local snapshot spool daemon loop & standalone off-host R2
//! shipping / restore commands for `kata-control` (ADR 0003 §10).
//!
//! Trust-boundary separation:
//! - `kata-control serve --backup-spool-dir <path>` runs ONLY the local
//!   periodic snapshot spool task (`spawn_backup_spool_loop`). It holds ZERO
//!   off-host R2 backup credentials.
//! - `kata-control backup ship-r2` runs as a separate host-owned shipper unit
//!   with its own credentials (`R2_ACCESS_KEY_ID`/`R2_SECRET_ACCESS_KEY` or
//!   `--r2-*-file`), uploading unshipped committed spool snapshots idempotently.
//! - `kata-control restore --from-r2` downloads and SHA-256-verifies every
//!   member file before invoking `kata-control`'s standard offline restore
//!   pipeline (generation bump + post-restore dispatch hold `W` + admission
//!   mirror policy).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use kata_content_plane::backup_ship::{
    DEFAULT_BACKUP_PRESIGN_TTL_SECS, R2BackupConfig, R2BackupShipper, ShipSpoolReport,
};
use kata_core::ConfigManager;
use kata_core::store::backup::{
    SPOOL_ADMISSION_DB_REL, SnapshotSpoolConfig, SpoolCaptureReport, capture_to_spool_with_extra,
};
use kata_node_session::NodeRegistry;
use kata_types::KataError;
use tokio::sync::watch;

use crate::admin::backup::restore_from_artifact_dir;

/// Handle owning the periodic backup spool task spawned by `kata-control serve`.
pub struct BackupSpoolHandle {
    shutdown_tx: watch::Sender<bool>,
    join: tokio::task::JoinHandle<()>,
}

impl BackupSpoolHandle {
    /// Signal graceful shutdown and wait until any in-flight blocking backup
    /// capture finishes cleanly before returning.
    ///
    /// Never calls `abort()` while a blocking capture may still be touching
    /// SQLite or `spool_dir` — `kata-control serve` relies on this drain to
    /// finish BEFORE dropping `authority_lock`. If an in-flight capture takes
    /// longer than `warn_after`, emits a warning and continues awaiting until
    /// the blocking worker exits cleanly.
    pub async fn shutdown(self, warn_after: Duration) {
        let _ = self.shutdown_tx.send(true);
        let mut join = self.join;
        tokio::select! {
            res = &mut join => {
                if let Err(err) = res {
                    tracing::error!(error = %err, "backup spool loop task panicked during shutdown");
                }
            }
            () = tokio::time::sleep(warn_after) => {
                tracing::warn!(
                    warn_after_ms = warn_after.as_millis(),
                    "backup spool capture still in flight during shutdown; waiting for blocking capture to drain cleanly before releasing authority lock"
                );
                if let Err(err) = join.await {
                    tracing::error!(error = %err, "backup spool loop task panicked during shutdown drain");
                }
            }
        }
    }
}

/// Capture one committed snapshot of `data_dir` + non-secret `admission.db`
/// into `spool_cfg.spool_dir` (zero private keys ever copied).
pub fn capture_control_snapshot_to_spool(
    data_dir: &Path,
    identity_dir: &Path,
    config: Option<&ConfigManager>,
    spool_cfg: &SnapshotSpoolConfig,
) -> Result<SpoolCaptureReport> {
    let identity_dir = identity_dir.to_path_buf();
    capture_to_spool_with_extra(data_dir, config, spool_cfg, move |staging_dir| {
        let admission_src = identity_dir.join("admission.db");
        if !admission_src.is_file() {
            return Ok(false);
        }
        kata_types::identity_dir::ensure_or_verify_identity_dir(&identity_dir).map_err(|err| {
            KataError::Storage(format!(
                "backup spool: verify control identity directory {}: {err}",
                identity_dir.display()
            ))
        })?;
        let registry = NodeRegistry::open(&admission_src).map_err(|err| {
            KataError::Storage(format!(
                "backup spool: open {}: {err}",
                admission_src.display()
            ))
        })?;
        let dst = staging_dir.join(SPOOL_ADMISSION_DB_REL);
        registry.snapshot_to_path(&dst).map_err(|err| {
            KataError::Storage(format!(
                "backup spool: snapshot admission.db to {}: {err}",
                dst.display()
            ))
        })?;
        Ok(true)
    })
    .with_context(|| {
        format!(
            "capture continuous backup spool snapshot of {} into {}",
            data_dir.display(),
            spool_cfg.spool_dir.display()
        )
    })
}

/// Validate `spool_cfg` and spawn the non-blocking periodic snapshot spool loop
/// for `kata-control serve`.
pub fn spawn_backup_spool_loop(
    data_dir: PathBuf,
    identity_dir: PathBuf,
    config_manager: Arc<ConfigManager>,
    spool_cfg: SnapshotSpoolConfig,
) -> Result<BackupSpoolHandle> {
    spool_cfg
        .validate()
        .context("invalid --backup-spool-* configuration")?;

    let interval = Duration::from_secs(spool_cfg.interval_secs);

    tracing::info!(
        spool_dir = %spool_cfg.spool_dir.display(),
        interval_secs = spool_cfg.interval_secs,
        retention_count = spool_cfg.retention_count,
        tier = ?spool_cfg.tier,
        "starting continuous local backup spool loop (zero off-host credentials)"
    );

    Ok(spawn_backup_spool_loop_with_capture(interval, move || {
        match capture_control_snapshot_to_spool(
            &data_dir,
            &identity_dir,
            Some(&config_manager),
            &spool_cfg,
        ) {
            Ok(report) => {
                tracing::info!(
                    snapshot_id = %report.snapshot_id,
                    databases = report.outcome.manifest.databases.len(),
                    trees = report.outcome.manifest.tree_roots.len(),
                    admission_included = report.admission_included,
                    swept_staging = report.swept_staging_dirs.len(),
                    pruned = report.pruned_snapshots.len(),
                    "backup spool snapshot committed"
                );
            }
            Err(err) => {
                tracing::error!(error = %err, "backup spool capture tick failed");
            }
        }
    }))
}

fn spawn_backup_spool_loop_with_capture<F>(interval: Duration, capture_fn: F) -> BackupSpoolHandle
where
    F: Fn() + Send + Sync + 'static,
{
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let capture_fn = Arc::new(capture_fn);

    let join = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            let should_capture = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        tracing::info!("backup spool loop stopping on shutdown signal");
                        false
                    } else {
                        continue;
                    }
                }
                _ = ticker.tick() => !*shutdown_rx.borrow(),
            };
            if !should_capture {
                break;
            }

            // Unconditionally await the blocking capture OUTSIDE `select!` so a
            // shutdown signal arriving mid-capture never detaches the OS thread
            // while it still touches SQLite or `spool_dir`.
            let capture = Arc::clone(&capture_fn);
            if let Err(err) = tokio::task::spawn_blocking(move || capture()).await {
                tracing::error!(error = %err, "backup spool capture worker panicked");
            }

            if *shutdown_rx.borrow() {
                tracing::info!("backup spool loop drained in-flight capture and stopping");
                break;
            }
        }
    });

    BackupSpoolHandle { shutdown_tx, join }
}

/// Options for `kata-control backup ship-r2`.
#[derive(Clone)]
pub struct ShipR2Opts {
    pub spool_dir: PathBuf,
    pub r2_endpoint: String,
    pub r2_bucket: String,
    pub r2_prefix: String,
    pub r2_region: String,
    pub r2_access_key_id: Option<String>,
    pub r2_access_key_id_file: Option<PathBuf>,
    pub r2_secret_access_key: Option<String>,
    pub r2_secret_access_key_file: Option<PathBuf>,
    pub retain_remote: Option<usize>,
    pub json: bool,
}

/// Options for `kata-control restore --from-r2`.
#[derive(Clone)]
pub struct RestoreFromR2Opts {
    pub snapshot_id: String,
    pub r2_endpoint: String,
    pub r2_bucket: String,
    pub r2_prefix: String,
    pub r2_region: String,
    pub r2_access_key_id: Option<String>,
    pub r2_access_key_id_file: Option<PathBuf>,
    pub r2_secret_access_key: Option<String>,
    pub r2_secret_access_key_file: Option<PathBuf>,
    pub target: Option<PathBuf>,
    pub config: Option<PathBuf>,
    pub restore_config: bool,
    pub identity_dir: Option<PathBuf>,
    pub no_gateway_mirror: bool,
}

/// Execute `kata-control backup ship-r2`.
pub async fn run_ship_r2_cmd(opts: ShipR2Opts) -> Result<()> {
    let cfg = build_r2_backup_config(
        opts.r2_endpoint,
        opts.r2_bucket,
        opts.r2_prefix,
        opts.r2_region,
        opts.r2_access_key_id.as_deref(),
        opts.r2_access_key_id_file.as_deref(),
        opts.r2_secret_access_key.as_deref(),
        opts.r2_secret_access_key_file.as_deref(),
    )?;
    let shipper = R2BackupShipper::new(cfg)
        .map_err(|err| anyhow::anyhow!("init R2 backup shipper: {err}"))?;
    let report = shipper
        .ship_spool(&opts.spool_dir, opts.retain_remote)
        .await
        .map_err(|err| anyhow::anyhow!("ship backup spool to R2: {err}"))?;

    if opts.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).context("serialize ShipSpoolReport")?
        );
    } else {
        print!("{}", render_ship_report(&opts.spool_dir, &report));
    }
    Ok(())
}

/// Execute `kata-control restore --from-r2`.
pub async fn run_restore_from_r2_cmd(opts: RestoreFromR2Opts) -> Result<()> {
    let (data_dir, identity_dir, restore_config_to) = match (&opts.config, &opts.target) {
        (Some(config_path), maybe_target) => {
            let mgr = ConfigManager::load(config_path)
                .with_context(|| format!("failed to load config at {}", config_path.display()))?;
            let config_target = mgr.path().to_path_buf();
            let cfg = mgr.snapshot();
            let cfg_data_dir = cfg.node.data_dir.clone();
            if let Some(target_dir) = maybe_target
                && target_dir != &cfg_data_dir
            {
                bail!(
                    "--target ({}) disagrees with --config node.data_dir ({})",
                    target_dir.display(),
                    cfg_data_dir.display()
                );
            }
            let id_dir = match opts.identity_dir {
                Some(dir) if !dir.as_os_str().is_empty() => dir,
                _ => cfg.node.resolved_identity_dir(),
            };
            (
                cfg_data_dir,
                id_dir,
                opts.restore_config.then_some(config_target),
            )
        }
        (None, Some(target_dir)) => {
            if opts.restore_config {
                bail!("--restore-config requires --config <path> naming the target config file");
            }
            let id_dir = match opts.identity_dir {
                Some(dir) if !dir.as_os_str().is_empty() => dir,
                _ => kata_types::identity_dir::default_sibling_identity_dir(target_dir),
            };
            (target_dir.clone(), id_dir, None)
        }
        (None, None) => {
            bail!("restore --from-r2 requires either --target <data_dir> or --config <kata.toml>");
        }
    };

    let cfg = build_r2_backup_config(
        opts.r2_endpoint,
        opts.r2_bucket,
        opts.r2_prefix,
        opts.r2_region,
        opts.r2_access_key_id.as_deref(),
        opts.r2_access_key_id_file.as_deref(),
        opts.r2_secret_access_key.as_deref(),
        opts.r2_secret_access_key_file.as_deref(),
    )?;
    let shipper = R2BackupShipper::new(cfg)
        .map_err(|err| anyhow::anyhow!("init R2 backup shipper: {err}"))?;

    let staging_dir = create_private_restore_stage()?;
    let result = async {
        let dl = shipper
            .download_and_verify_to_dir(&opts.snapshot_id, &staging_dir)
            .await
            .map_err(|err| {
                anyhow::anyhow!(
                    "download and verify R2 snapshot `{}` failed: {err}",
                    opts.snapshot_id
                )
            })?;
        let restore_report = restore_from_artifact_dir(
            &staging_dir,
            &data_dir,
            &identity_dir,
            restore_config_to.as_deref(),
            opts.no_gateway_mirror,
        )?;
        println!(
            "r2 snapshot verified = {} ({} file(s), {} byte(s), SHA-256 verified)",
            dl.snapshot_id, dl.verified_files, dl.verified_bytes
        );
        print!("{restore_report}");
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let _ = std::fs::remove_dir_all(&staging_dir);
    result
}

#[allow(clippy::too_many_arguments)]
fn build_r2_backup_config(
    endpoint: String,
    bucket: String,
    prefix: String,
    region: String,
    ak_inline: Option<&str>,
    ak_file: Option<&Path>,
    sk_inline: Option<&str>,
    sk_file: Option<&Path>,
) -> Result<R2BackupConfig> {
    let access_key_id = resolve_credential_value(
        "R2_ACCESS_KEY_ID",
        "--r2-access-key-id-file",
        ak_inline,
        ak_file,
    )?;
    let secret_access_key = resolve_credential_value(
        "R2_SECRET_ACCESS_KEY",
        "--r2-secret-access-key-file",
        sk_inline,
        sk_file,
    )?;
    Ok(R2BackupConfig {
        endpoint,
        bucket,
        prefix,
        region,
        access_key_id,
        secret_access_key,
        presign_ttl_secs: DEFAULT_BACKUP_PRESIGN_TTL_SECS,
    })
}

fn resolve_credential_value(
    env_name: &str,
    file_flag: &str,
    inline: Option<&str>,
    file_path: Option<&Path>,
) -> Result<String> {
    if let Some(path) = file_path {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("inspect {file_flag} {}", path.display()))?;
        if !meta.is_file() {
            bail!("{file_flag} {} must be a regular file", path.display());
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read {file_flag} {}", path.display()))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("{file_flag} {} is empty", path.display());
        }
        return Ok(trimmed.to_owned());
    }
    if let Some(val) = inline.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(val.to_owned());
    }
    bail!(
        "missing R2 backup credential: set `{env_name}` in the environment or pass `{file_flag} <path>`"
    )
}

fn create_private_restore_stage() -> Result<PathBuf> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    let id = ulid::Ulid::new();
    let dir = base.join(format!("kata-control-r2-restore-{pid}-{id}"));
    std::fs::create_dir(&dir)
        .with_context(|| format!("create private R2 restore stage {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 0700 {}", dir.display()))?;
    }
    Ok(dir)
}

fn render_ship_report(spool_dir: &Path, report: &ShipSpoolReport) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(out, "--- kata-control backup ship-r2 ---");
    let _ = writeln!(out, "spool_dir = {}", spool_dir.display());
    let _ = writeln!(out, "shipped = {}", report.shipped.len());
    for s in &report.shipped {
        let _ = writeln!(
            out,
            "  {} ({} file(s), {} byte(s), already_shipped={})",
            s.snapshot_id, s.uploaded_files, s.total_bytes, s.already_shipped
        );
    }
    let _ = writeln!(
        out,
        "skipped_already_shipped = {}",
        report.skipped_already_shipped.len()
    );
    let _ = writeln!(out, "pruned_remote = {}", report.pruned_remote.len());
    let _ = writeln!(out, "-----------------------------------");
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_drains_in_flight_blocking_capture_before_returning() {
        let started = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::new(AtomicBool::new(false));
        let completed = Arc::new(AtomicBool::new(false));

        let s = Arc::clone(&started);
        let f = Arc::clone(&in_flight);
        let c = Arc::clone(&completed);
        let handle = spawn_backup_spool_loop_with_capture(Duration::from_secs(60), move || {
            f.store(true, Ordering::SeqCst);
            s.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(250));
            f.store(false, Ordering::SeqCst);
            c.store(true, Ordering::SeqCst);
        });

        let wait_start = Instant::now();
        while !started.load(Ordering::SeqCst) {
            assert!(
                wait_start.elapsed() < Duration::from_secs(2),
                "blocking capture never started"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(in_flight.load(Ordering::SeqCst));

        // Use a warn_after shorter than the 250ms blocking capture to prove
        // shutdown logs a warning and STILL drains to completion without aborting.
        handle.shutdown(Duration::from_millis(40)).await;

        assert!(
            completed.load(Ordering::SeqCst),
            "shutdown returned before in-flight blocking capture completed"
        );
        assert!(
            !in_flight.load(Ordering::SeqCst),
            "blocking capture thread was still in flight after shutdown returned"
        );
    }
}
