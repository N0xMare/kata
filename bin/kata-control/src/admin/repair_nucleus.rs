//! `kata-control repair-nucleus` — rebuilds drifted execution latest-state
//! projections from the authoritative transition chain under exclusive
//! `<data_dir>/main.lock` authority.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use kata_core::OperationalDb;
use kata_core::operational::ExecutionLifecycleView;
use kata_core::operational::projection::NucleusMismatch;

use crate::admin::upgrade::resolve_data_dir;
use crate::data_dir_lock::DataDirLock;

/// `kata-control repair-nucleus [--data-dir <dir> | --config <path>] [--apply]`.
pub fn run_repair_nucleus_cmd(
    data_dir: Option<PathBuf>,
    config: Option<PathBuf>,
    apply: bool,
) -> Result<()> {
    let data_dir = resolve_data_dir(data_dir, config)?;
    let nucleus_path = data_dir.join("operational.db");
    if !nucleus_path.exists() {
        bail!(
            "no operational nucleus at {}; there is nothing to repair",
            nucleus_path.display()
        );
    }

    let authority_lock = DataDirLock::acquire(&data_dir, None).with_context(|| {
        format!(
            "repair-nucleus cannot acquire exclusive control-plane authority for {}; stop kata-control before repairing the nucleus",
            data_dir.display()
        )
    })?;
    let data_dir = authority_lock.data_dir().to_path_buf();
    repair_bound_nucleus(&data_dir, apply)
}

fn repair_bound_nucleus(data_dir: &Path, apply: bool) -> Result<()> {
    let nucleus_path = data_dir.join("operational.db");
    let db = Arc::new(
        OperationalDb::open(&nucleus_path)
            .with_context(|| format!("open operational nucleus at {}", nucleus_path.display()))?,
    );
    let view = ExecutionLifecycleView::new(Arc::clone(&db));
    let candidates = view
        .integrity_candidate_ids()
        .context("scan operational nucleus integrity candidates")?;

    println!(
        "--- kata-control repair-nucleus ({}) ---",
        mode_label(apply)
    );
    println!("data_dir       = {}", data_dir.display());
    println!("operational.db = {}", nucleus_path.display());
    println!("integrity candidates = {}", candidates.len());

    let mut repairable = Vec::new();
    let mut unrepairable = Vec::new();
    for execution_id in candidates {
        let Some(mismatch) = db
            .classify_nucleus_mismatch(execution_id)
            .with_context(|| format!("classify nucleus integrity for execution {execution_id}"))?
        else {
            continue;
        };
        println!(
            "  {} {execution_id} [{}]: {}",
            if mismatch.class.is_repairable_by_projection_rebuild() {
                "REPAIRABLE  "
            } else {
                "UNREPAIRABLE"
            },
            mismatch.class.as_str(),
            mismatch.detail
        );
        if mismatch.class.is_repairable_by_projection_rebuild() {
            repairable.push(execution_id);
        } else {
            unrepairable.push((execution_id, mismatch.class));
        }
    }

    let watermark_ok = db
        .verify_global_watermark()
        .context("read operational nucleus global watermark")?;
    if !watermark_ok {
        println!(
            "  UNREPAIRABLE (global) [{}]: projection_watermark.applied_through_seq and \
             transition_sequence.value must both equal max(transitions.seq)",
            NucleusMismatch::Watermark.as_str()
        );
    }

    if repairable.is_empty() && unrepairable.is_empty() && watermark_ok {
        println!("status = coherent; nothing to repair.");
        println!("----------------------------------------");
        return Ok(());
    }

    if !apply {
        println!("no changes made (report only).");
        if !repairable.is_empty() {
            println!(
                "apply with: kata-control repair-nucleus --apply --data-dir {}",
                data_dir.display()
            );
        }
        print_unrepairable_recourse(&unrepairable, watermark_ok);
        println!("----------------------------------------");
        return Ok(());
    }

    for execution_id in &repairable {
        db.rebuild_projection(*execution_id)
            .with_context(|| format!("rebuild projection for execution {execution_id}"))?;
        match db
            .classify_nucleus_mismatch(*execution_id)
            .with_context(|| format!("re-verify nucleus integrity for execution {execution_id}"))?
        {
            None => println!("  repaired {execution_id}"),
            Some(remaining) => bail!(
                "repair-nucleus rebuilt the projection for execution {execution_id} but the \
                 nucleus still disagrees [{}]: {}. {}",
                remaining.class.as_str(),
                remaining.detail,
                remaining.class.recourse()
            ),
        }
    }
    println!("repaired = {}", repairable.len());
    print_unrepairable_recourse(&unrepairable, watermark_ok);
    if unrepairable.is_empty() && watermark_ok {
        println!("status = repaired; re-open the control plane (`kata-control serve --config …`).");
        println!("----------------------------------------");
        return Ok(());
    }
    println!("----------------------------------------");
    bail!(
        "repair-nucleus could not make the nucleus coherent: {} mismatch(es) are not repairable \
         by a projection rebuild. Preserve this directory offline for authority investigation, \
         or restore a verified current-format backup into a separate offline target.",
        unrepairable.len() + usize::from(!watermark_ok)
    );
}

fn print_unrepairable_recourse(unrepairable: &[(ulid::Ulid, NucleusMismatch)], watermark_ok: bool) {
    let mut classes: Vec<NucleusMismatch> = unrepairable.iter().map(|(_, class)| *class).collect();
    if !watermark_ok {
        classes.push(NucleusMismatch::Watermark);
    }
    classes.sort_by_key(|class| class.as_str());
    classes.dedup();
    for class in classes {
        println!("recourse [{}] = {}", class.as_str(), class.recourse());
    }
}

fn mode_label(apply: bool) -> &'static str {
    if apply { "apply" } else { "report" }
}
