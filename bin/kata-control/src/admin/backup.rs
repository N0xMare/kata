//! `kata-control backup` / `kata-control restore` — bounded database-snapshot
//! operations over the control plane's `<data_dir>`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use kata_core::ConfigManager;
use kata_core::durable_assets::ConsistencyToken;
use kata_core::store::backup::{
    BackupManifest, CaptureOutcome, backup_data_dir_with_consistency_token, manifest_completeness,
    preflight_restore_artifact,
};
use kata_core::store::restore_data_dir;

use crate::data_dir_lock::OfflineRestoreLock;

/// `kata-control backup --config <path> --out <dir>`.
pub fn run_backup_cmd(config: PathBuf, out: PathBuf) -> Result<()> {
    print!("{}", backup_and_render(&config, &out)?);
    Ok(())
}

/// Execute backup and return the rendered operator report.
pub fn backup_and_render(config: &Path, out: &Path) -> Result<String> {
    let mgr = ConfigManager::load(config)
        .with_context(|| format!("failed to load config at {}", config.display()))?;
    let cfg = mgr.snapshot();
    let data_dir = cfg.node.data_dir.canonicalize().with_context(|| {
        format!(
            "data_dir {} does not resolve to an existing backup source",
            cfg.node.data_dir.display()
        )
    })?;

    let outcome = backup_data_dir_with_consistency_token(&data_dir, out, Some(&mgr))
        .with_context(|| format!("backup of {} failed", data_dir.display()))?;

    Ok(render_backup_report(&data_dir, out, &outcome))
}

fn render_backup_report(data_dir: &Path, out: &Path, outcome: &CaptureOutcome) -> String {
    use std::fmt::Write as _;

    let manifest = &outcome.manifest;
    let mut report = String::new();
    let _ = writeln!(report, "--- kata-control backup ---");
    let _ = writeln!(report, "data_dir = {}", data_dir.display());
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

/// `kata-control restore --from <dir> --config <path> [--restore-config]`.
pub fn run_restore_cmd(from: PathBuf, config: PathBuf, restore_config: bool) -> Result<()> {
    let mgr = ConfigManager::load(&config)
        .with_context(|| format!("failed to load config at {}", config.display()))?;
    let config_target = mgr.path().to_path_buf();
    let cfg = mgr.snapshot();
    let data_dir = &cfg.node.data_dir;

    preflight_restore_artifact(
        &from,
        data_dir,
        restore_config.then_some(config_target.as_path()),
    )
    .with_context(|| format!("restore artifact preflight failed for {}", from.display()))?;

    let authority_lock = OfflineRestoreLock::acquire(data_dir).with_context(|| {
        format!(
            "restore cannot acquire exclusive control-plane authority for {}; stop kata-control before restoring",
            data_dir.display()
        )
    })?;

    let data_dir = authority_lock.data_dir();
    let restore_config_to = restore_config.then_some(config_target);
    let manifest = restore_data_dir(&from, data_dir, restore_config_to.as_deref())
        .with_context(|| format!("restore into {} failed", data_dir.display()))?;

    print!(
        "{}",
        render_restore_report(&from, data_dir, &manifest, restore_config_to.as_deref())
    );
    Ok(())
}

fn render_restore_report(
    from: &Path,
    data_dir: &Path,
    manifest: &BackupManifest,
    restored_config: Option<&Path>,
) -> String {
    use std::fmt::Write as _;

    let mut report = String::new();
    let _ = writeln!(report, "--- kata-control restore ---");
    let _ = writeln!(report, "artifact = {}", from.display());
    let _ = writeln!(report, "data_dir = {}", data_dir.display());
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
    let _ = write!(report, "{}", render_tree_section(manifest, "restored"));
    if let Some(restored_config) = restored_config {
        let _ = writeln!(report, "config restored to {}", restored_config.display());
    }
    let _ = writeln!(report, "----------------------------");
    let _ = writeln!(
        report,
        "offline extraction only: no runtime identity was published and omitted authority stores were not seeded; this target is not bootable by kata-control."
    );
    report
}
