//! Fuel-bounded `minijinja` template rendering and rendered-size enforcement
//! for the sans-IO DAG stepper.
//!
//! Delegates directly to [`kata_program_ir::template`] and
//! [`ExecutionProgram::outputs_in_dependency_closure`] so native Linux and
//! `wasm32-wasip1` render byte-identically under identical fuel and byte caps.

use std::collections::BTreeMap;

use kata_program_ir::execution_program::{
    ExecutionProgram, ExecutionProgramStage, ExecutionPromptRendering,
};
use kata_program_ir::loops::{RolloverContext, render_review_context};
use kata_program_ir::template::{
    DEFAULT_VALIDATE_FEEDBACK_TEMPLATE, TEMPLATE_DEFAULT_FUEL, params_namespace,
    refuse_rendered_over_bound, render_prompt_with_runtime_context_and_fuel,
    render_validate_feedback_fragment_with_fuel,
};
use kata_types::workflow::StageId;
use smol_str::SmolStr;

use crate::stepper::state::{DagSnapshot, TemplateContextData};

/// True iff `template` appears to reference the lazy `workspace.*` namespace.
#[must_use]
pub fn template_references_workspace(template: &str) -> bool {
    template.contains("workspace.")
        || template.contains("workspace[")
        || template.contains("workspace|")
        || template.contains("workspace ")
}

/// True iff `template` appears to reference the lazy `target.*` namespace.
#[must_use]
pub fn template_references_target(template: &str) -> bool {
    template.contains("target.")
        || template.contains("target[")
        || template.contains("target|")
        || template.contains("target ")
}

/// Build the `human_requests` template namespace from resolved input waits and
/// program defaults.
#[must_use]
pub fn build_human_requests_context(
    program: &ExecutionProgram,
    snapshot: &DagSnapshot,
) -> Option<serde_json::Value> {
    if program.human_request_queue.requests.is_empty() {
        return None;
    }
    let mut map = serde_json::Map::new();
    for req in &program.human_request_queue.requests {
        let entry = if let Some(wait) = snapshot.input_waits.get(&req.id)
            && let Some(ref record) = wait.resolved
        {
            serde_json::json!({
                "id": req.id,
                "question": req.question,
                "answer": record.answer,
                "answer_source": record.source.as_str(),
                "default_assumption": req.default_assumption,
                "resolved": true,
            })
        } else {
            serde_json::json!({
                "id": req.id,
                "question": req.question,
                "answer": req.default_assumption,
                "answer_source": "default",
                "default_assumption": req.default_assumption,
                "resolved": false,
            })
        };
        map.insert(req.id.to_string(), entry);
    }
    Some(serde_json::Value::Object(map))
}

/// Build the `external_inputs` template namespace from delivered side-channel items
/// and declared channel defaults.
#[must_use]
pub fn build_external_inputs_context(
    program: &ExecutionProgram,
    snapshot: &DagSnapshot,
) -> Option<serde_json::Value> {
    if program.external_input_channels.channels.is_empty() && snapshot.external_inputs.is_empty() {
        return None;
    }
    let mut map = serde_json::Map::new();
    for ch in &program.external_input_channels.channels {
        let items = snapshot
            .external_inputs
            .get(&ch.id)
            .cloned()
            .unwrap_or_default();
        let latest = items.last().cloned().unwrap_or_else(|| {
            ch.default_value
                .as_ref()
                .map_or(serde_json::Value::Null, |v| {
                    serde_json::Value::String(v.clone())
                })
        });
        map.insert(
            ch.expose_as.to_string(),
            serde_json::json!({
                "id": ch.id,
                "items": items,
                "latest": latest,
            }),
        );
    }
    for (channel_id, items) in &snapshot.external_inputs {
        if !map.contains_key(channel_id.as_str()) {
            let latest = items.last().cloned().unwrap_or(serde_json::Value::Null);
            map.insert(
                channel_id.to_string(),
                serde_json::json!({
                    "id": channel_id,
                    "items": items,
                    "latest": latest,
                }),
            );
        }
    }
    Some(serde_json::Value::Object(map))
}

/// Build the `memory` template namespace from resolved `memory_selectors` and
/// `memory_snapshots`.
#[must_use]
pub fn build_memory_context(
    program: &ExecutionProgram,
    snapshot: &DagSnapshot,
) -> Option<serde_json::Value> {
    if program.memory_selectors.selectors.is_empty() && snapshot.memory_snapshots.is_empty() {
        return None;
    }
    let mut map = serde_json::Map::new();
    for (key, val) in &snapshot.memory_snapshots {
        map.insert(key.to_string(), val.clone());
    }
    Some(serde_json::Value::Object(map))
}

/// Optional review-loop rendering parameters for iteration `>= 1` or loop gates.
pub struct ReviewRenderInput<'a> {
    pub iteration: u32,
    pub latest_worker_output: Option<&'a serde_json::Value>,
    pub latest_feedback: Option<&'a str>,
    pub rollover: Option<&'a RolloverContext>,
}

/// Render a stage's prompt or shell command deterministically, narrowing
/// `stages.*` strictly to [`ExecutionProgram::outputs_in_dependency_closure`]
/// and enforcing [`refuse_rendered_over_bound`].
pub fn render_stage_payload(
    program: &ExecutionProgram,
    stage: &ExecutionProgramStage,
    snapshot: &DagSnapshot,
    review: Option<&ReviewRenderInput<'_>>,
    template_ctx: Option<&TemplateContextData>,
    is_shell: bool,
) -> Result<String, String> {
    let rendered = match stage.op.prompt_rendering {
        ExecutionPromptRendering::Literal => stage.op.prompt_template.clone(),
        ExecutionPromptRendering::Template => {
            let scoped_outputs: BTreeMap<SmolStr, serde_json::Value> =
                program.outputs_in_dependency_closure(&stage.stage_id, &snapshot.outputs);

            let review_val = review.map(|r| {
                render_review_context(
                    r.iteration,
                    r.latest_worker_output,
                    r.latest_feedback,
                    r.rollover,
                )
            });

            let human_val = build_human_requests_context(program, snapshot);
            let ext_val = build_external_inputs_context(program, snapshot);
            let mem_val = build_memory_context(program, snapshot);
            let params_val = (!program.params.is_empty())
                .then(|| params_namespace(&program.params, &snapshot.invocation_params));

            let workspace_val = template_ctx
                .and_then(|c| c.workspace.as_ref())
                .map(minijinja::Value::from_serialize);
            let target_val = template_ctx
                .and_then(|c| c.target.as_ref())
                .map(minijinja::Value::from_serialize);

            render_prompt_with_runtime_context_and_fuel(
                stage.stage_id.0.as_str(),
                &stage.op.prompt_template,
                &scoped_outputs,
                review_val.as_ref(),
                human_val.as_ref(),
                ext_val.as_ref(),
                mem_val.as_ref(),
                params_val.as_ref(),
                workspace_val,
                target_val,
                Some(TEMPLATE_DEFAULT_FUEL),
            )
            .map_err(|err| err.to_string())?
        }
    };

    // Append operator approval guidance to agent prompts ONLY — NEVER concatenate
    // free-form prose into `sh -c` shell commands (prevents both exit-127 breakage
    // on Markdown separators and shell command injection).
    let rendered = if !is_shell
        && let Some(guidance) = snapshot
            .stages
            .get(&stage.stage_id.0)
            .and_then(|st| st.approval_guidance.as_ref())
    {
        format!("{rendered}\n\n---\n\nOperator approval guidance:\n{guidance}")
    } else {
        rendered
    };

    refuse_rendered_over_bound(stage.stage_id.0.as_str(), &rendered, is_shell)
        .map_err(|err| err.to_string())?;
    Ok(rendered)
}

/// Build the error-augmented retry prompt for structured-output validation
/// retries, enforcing both minijinja fuel and [`refuse_rendered_over_bound`].
pub fn build_validation_retry_prompt(
    stage_id: &StageId,
    original_prompt: &str,
    feedback_template: Option<&str>,
    validation_error: &str,
    is_shell: bool,
) -> Result<String, String> {
    let tmpl = feedback_template.unwrap_or(DEFAULT_VALIDATE_FEEDBACK_TEMPLATE);
    let fragment = render_validate_feedback_fragment_with_fuel(
        tmpl,
        validation_error,
        Some(TEMPLATE_DEFAULT_FUEL),
    )
    .map_err(|err| err.to_string())?;
    let combined = format!("{original_prompt}{fragment}");
    refuse_rendered_over_bound(stage_id.0.as_str(), &combined, is_shell)
        .map_err(|err| err.to_string())?;
    Ok(combined)
}
