//! Structured-output validation, `#validate-M` / `#iter-N#validate-M` retry
//! naming, `PanelWalk` failure retries (ADR 0008 offline node loss + transient
//! provider backoff + agent fallback panel), and `produces_files` output closure
//! checking.

use kata_program_ir::execution_program::{ExecutionProgramStage, OutputClosureReport};
use kata_types::agent_run::validate_agent_run_output_content;
use kata_types::effect::ProviderFailureClass;
use smol_str::SmolStr;

use crate::stepper::state::PanelWalkState;

/// Automatic re-runs on the same agent for `ProviderFailureClass::Transient`.
pub const TRANSIENT_PROVIDER_RERUNS: u32 = 2;

/// Automatic immediate re-runs for an offline non-agent shell capsule lost on a
/// disconnected/expired node (`LostWithoutExternalEffect`, ADR 0008).
pub const OFFLINE_NODE_LOSS_RERUNS: u32 = 2;

/// Backoff delays (ms) before each transient provider re-run (`[30s, 120s]`).
pub const TRANSIENT_PROVIDER_RERUN_BACKOFF_MS: [u64; TRANSIENT_PROVIDER_RERUNS as usize] =
    [30_000, 120_000];

/// Where one failed attempt moves a stage's retry chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainStep {
    /// Re-run the same agent after `delay_ms` for transient provider failure.
    TransientRerun { rerun_index: u32, delay_ms: u64 },
    /// Immediately re-dispatch an offline shell capsule after node loss.
    OfflineNodeLossRerun { rerun_index: u32 },
    /// Advance to the next eligible member of `agent_panel`.
    PanelFallback { next_member: usize },
    /// Retry budget / fallback panel is exhausted.
    Spent,
}

/// Pure `PanelWalk` transition matching `crates/workflow/src/runner/dispatch/validation_retry.rs`.
pub fn panel_walk_after_failure(
    walk: &mut PanelWalkState,
    panel: &[SmolStr],
    class: Option<ProviderFailureClass>,
    offline_node_loss: bool,
) -> ChainStep {
    if offline_node_loss && walk.offline_loss_reruns < OFFLINE_NODE_LOSS_RERUNS {
        let idx = walk.offline_loss_reruns;
        walk.offline_loss_reruns += 1;
        return ChainStep::OfflineNodeLossRerun { rerun_index: idx };
    }
    if class == Some(ProviderFailureClass::Transient)
        && walk.transient_reruns < TRANSIENT_PROVIDER_RERUNS
    {
        let idx = walk.transient_reruns;
        walk.transient_reruns += 1;
        let delay_ms = usize::try_from(idx)
            .ok()
            .and_then(|i| TRANSIENT_PROVIDER_RERUN_BACKOFF_MS.get(i))
            .copied()
            .unwrap_or(0);
        return ChainStep::TransientRerun {
            rerun_index: idx,
            delay_ms,
        };
    }
    if class == Some(ProviderFailureClass::Refused)
        && let Some(label) = panel.get(walk.member)
        && !walk.refused_labels.contains(label)
    {
        walk.refused_labels.push(label.clone());
    }
    match (walk.member + 1..panel.len()).find(|&next| !walk.refused_labels.contains(&panel[next])) {
        Some(next) => {
            walk.member = next;
            ChainStep::PanelFallback { next_member: next }
        }
        None => ChainStep::Spent,
    }
}

/// Resolve the active agent label for a stage at its current [`PanelWalkState`].
#[must_use]
pub fn effective_agent_label(stage: &ExecutionProgramStage, walk: &PanelWalkState) -> SmolStr {
    if !stage.op.agent_panel.is_empty() {
        let idx = walk.member.min(stage.op.agent_panel.len() - 1);
        return stage.op.agent_panel[idx].clone();
    }
    stage
        .op
        .agent_label
        .clone()
        .unwrap_or_else(|| stage.op.agent.clone())
}

/// Format the synthetic runtime stage name for a structured-output validation
/// retry: `<base>#validate-<attempt>` for iteration 0 and
/// `<base>#iter-<iteration>#validate-<attempt>` for loop iterations `>= 1`.
#[must_use]
pub fn validate_retry_stage_name(base: &SmolStr, iteration: u32, attempt: u32) -> SmolStr {
    if iteration == 0 {
        SmolStr::new(format!("{base}#validate-{attempt}"))
    } else {
        SmolStr::new(format!("{base}#iter-{iteration}#validate-{attempt}"))
    }
}

/// Format the exhaustion failure message when `PanelWalk` is spent.
#[must_use]
pub fn format_failure_exhaustion_reason(
    walk: &PanelWalkState,
    class: Option<ProviderFailureClass>,
    raw_error: &str,
) -> String {
    if class == Some(ProviderFailureClass::Transient)
        && walk.transient_reruns >= TRANSIENT_PROVIDER_RERUNS
    {
        format!(
            "stage failed after {TRANSIENT_PROVIDER_RERUNS} re-run(s) of a transient model \
             provider failure: {raw_error}"
        )
    } else if walk.offline_loss_reruns >= OFFLINE_NODE_LOSS_RERUNS {
        format!(
            "stage failed after {OFFLINE_NODE_LOSS_RERUNS} automatic re-dispatch(es) of an \
             offline node loss: {raw_error}"
        )
    } else {
        raw_error.to_owned()
    }
}

/// Validate a stage's output envelope against `policies.output_schema` (via
/// [`validate_agent_run_output_content`]) and declared `outputs` keys.
///
/// Returns the envelope augmented with `"parsed"` on success, or a deterministic
/// validation error message on failure.
pub fn validate_and_augment_stage_output(
    stage: &ExecutionProgramStage,
    envelope: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    if stage.policies.output_schema.is_none() && stage.outputs.is_empty() {
        return Ok(envelope.clone());
    }

    let content_str = if let Some(c) = envelope.get("content").and_then(serde_json::Value::as_str) {
        c.to_owned()
    } else if let Some(parsed) = envelope.get("parsed") {
        serde_json::to_string(parsed).map_err(|e| format!("serialize parsed envelope: {e}"))?
    } else {
        return Err(format!(
            "stage \"{}\" declared structured outputs but completion envelope carries no `content` string",
            stage.stage_id.0
        ));
    };

    let parsed = if let Some(ref schema) = stage.policies.output_schema {
        validate_agent_run_output_content(&content_str, schema)?
    } else {
        let val: serde_json::Value = serde_json::from_str(content_str.trim()).map_err(|err| {
            format!(
                "stage \"{}\" output is not valid JSON: {err}",
                stage.stage_id.0
            )
        })?;
        val
    };

    if !stage.outputs.is_empty() {
        let Some(obj) = parsed.as_object() else {
            return Err(format!(
                "stage \"{}\" declared structured outputs {:?} but parsed output is not a JSON object",
                stage.stage_id.0,
                stage
                    .outputs
                    .iter()
                    .map(|o| o.name.as_str())
                    .collect::<Vec<_>>()
            ));
        };
        for out in &stage.outputs {
            if !obj.contains_key(out.name.as_str()) {
                return Err(format!(
                    "stage \"{}\" output missing declared required field \"{}\"",
                    stage.stage_id.0, out.name
                ));
            }
        }
    }

    let mut augmented = envelope.clone();
    if let Some(obj) = augmented.as_object_mut() {
        obj.insert("parsed".to_owned(), parsed);
    }
    Ok(augmented)
}

/// Check observed changed files against `stage.produces_files` when declared.
#[must_use]
pub fn check_stage_output_closure(
    stage: &ExecutionProgramStage,
    observed: &[SmolStr],
) -> Option<OutputClosureReport> {
    if !stage.declares_output_closure() {
        return None;
    }
    Some(stage.check_observed_output_closure(observed))
}
