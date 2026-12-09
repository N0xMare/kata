//! Runtime prompt and command template rendering.
//!
//! A [`StageDefinition`](kata_types::workflow::StageDefinition) carries
//! `prompt_template: String`. Prior-stage outputs are threaded through
//! minijinja so a template can reference them — a reviewer stage reads its
//! upstream's output like this:
//!
//! ```text
//! Review the following draft. Suggest concrete fixes.
//!
//! {{ stages.draft.content }}
//! ```
//!
//! This module owns the runtime `minijinja` renderers (with `fuel` metering),
//! the `shquote` and `untrusted` filters, the `params_namespace` builder,
//! `WORKSPACE_READ_KEYS`, and the rendered-size bound refusal
//! ([`refuse_rendered_over_bound`]). Check-time template analysis
//! (`check_prompt_template`, which uses `minijinja`'s `unstable_machinery` AST
//! walk) stays in `kata-program`.

use std::collections::BTreeMap;

use kata_types::error::{KataError, KataResult};
use kata_types::params::{InvocationParam, WorkflowParamSpec};
use minijinja::{Environment, ErrorKind, UndefinedBehavior, Value};
use smol_str::SmolStr;

/// Render a prompt template with the given prior-stage outputs as
/// context.
///
/// * `stage_name` — used only for error messages so a failing render
///   can be attributed back to the stage definition.
/// * `template` — the raw `prompt_template` string from the stage
///   definition. May or may not contain minijinja syntax; a plain
///   string renders to itself.
/// * `prior_outputs` — the runner's accumulated `BTreeMap<stage name,
///   output JSON>` at the moment this stage becomes ready for
///   dispatch. Exposed to the template as the top-level `stages`
///   variable.
///
/// # Errors
///
/// Returns `KataError::Validation` if the template has a syntax error
/// or references an undefined stage / field. Strict undefined mode is
/// load-bearing: if a reviewer stage references
/// `{{ stages.draft.content }}` but the draft stage never completed or
/// was mis-named in the edge list, we want a loud compile-time-style
/// failure, not a silently-rendered empty string sent to the agent.
pub fn render_prompt(
    stage_name: &str,
    template: &str,
    prior_outputs: &BTreeMap<SmolStr, serde_json::Value>,
) -> KataResult<String> {
    render_prompt_with_review(stage_name, template, prior_outputs, None)
}

/// Render a prompt template with both the standard `stages` context
/// and an optional `review` context. The latter is populated by the
/// review-loop runtime on iteration N >= 1, exposing:
///
/// * `{{ review.iteration }}` — current iteration (0 on first pass).
/// * `{{ review.previous_output }}` — the prior iteration's worker
///   envelope (its parsed `content` / `parsed` fields).
/// * `{{ review.feedback }}` — the prior iteration's reviewer
///   `feedback` string.
///
/// Iteration-0 dispatches pass `review_ctx: None` — the `review.*`
/// namespace is undefined, and templates that reference it must
/// guard with `{% if review.iteration > 0 %}` (strict-undefined
/// behavior otherwise trips on first pass).
pub fn render_prompt_with_review(
    stage_name: &str,
    template: &str,
    prior_outputs: &BTreeMap<SmolStr, serde_json::Value>,
    review_ctx: Option<&serde_json::Value>,
) -> KataResult<String> {
    render_prompt_with_runtime_context(
        stage_name,
        template,
        prior_outputs,
        review_ctx,
        None,
        None,
        None,
        None,
        None,
        None,
    )
}

/// Default minijinja instruction fuel limit for a single template render.
///
/// Generous for legitimate workflow prompts and loop bodies while bounding
/// pathological templates (e.g. nested `range(...)` loops) before they can
/// burn unbounded CPU inside a render call.
pub const TEMPLATE_DEFAULT_FUEL: u64 = 100_000;

/// Render a prompt template with standard stage outputs, optional review-loop
/// state, optional human-request answer/default context, optional external
/// side-channel input context, optional native-memory context, the optional
/// invocation-params namespace, the optional provider-recorded workspace read
/// plane, and the optional frozen-target namespace.
///
/// `params` is the `params.*` namespace the runner builds from the execution's
/// admitted invocation (`WorkflowRunner::with_invocation_params`). `None` leaves
/// the namespace undefined, so a template that reads `params.*` fails this strict
/// render rather than rendering a guess.
///
/// `workspace` exposes the typed READ-plane `workspace.*` namespace:
/// `{{ workspace.head }}` / `head_sha`, `{{ workspace.tree_id }}`,
/// `{{ workspace.changed_files }}` / `{{ workspace.diff }}` (the recorded head's
/// diff from the execution's base commit) and `{{ workspace.query("<revset>") }}`
/// — all RECORDED state (see `kata_workflow::workspace_reads`). The caller passes
/// the namespace OBJECT as a minijinja value (`Value::from_object` over the
/// runtime's `WorkspaceReads`), so this module renders it without reading the
/// provider behind it.
/// It is `None` for non-isolated runs; the namespace stays undefined, and
/// prompts that don't reference it render unchanged (strict-undefined only
/// trips on actual `workspace.*` access). It is registered as a live minijinja
/// GLOBAL (not a serialized context value) so `query()` can be evaluated lazily
/// against the workspace's recorded `.jj` view at render time.
///
/// `target` exposes the execution's frozen target as `target.*`, the runtime's
/// `TargetReads` object passed the same way, also as a live GLOBAL so
/// `changed_files` / `diff` are read through the provider only when the
/// template reads them. `None` (a run with no frozen target) leaves the
/// namespace undefined.
#[allow(clippy::too_many_arguments)]
pub fn render_prompt_with_runtime_context(
    stage_name: &str,
    template: &str,
    prior_outputs: &BTreeMap<SmolStr, serde_json::Value>,
    review_ctx: Option<&serde_json::Value>,
    human_requests_ctx: Option<&serde_json::Value>,
    external_inputs_ctx: Option<&serde_json::Value>,
    memory_ctx: Option<&serde_json::Value>,
    params: Option<&serde_json::Value>,
    workspace: Option<Value>,
    target: Option<Value>,
) -> KataResult<String> {
    render_prompt_with_runtime_context_and_fuel(
        stage_name,
        template,
        prior_outputs,
        review_ctx,
        human_requests_ctx,
        external_inputs_ctx,
        memory_ctx,
        params,
        workspace,
        target,
        Some(TEMPLATE_DEFAULT_FUEL),
    )
}

/// Same as [`render_prompt_with_runtime_context`], with an explicit minijinja
/// fuel cap (`None` disables fuel metering).
#[allow(clippy::too_many_arguments)]
pub fn render_prompt_with_runtime_context_and_fuel(
    stage_name: &str,
    template: &str,
    prior_outputs: &BTreeMap<SmolStr, serde_json::Value>,
    review_ctx: Option<&serde_json::Value>,
    human_requests_ctx: Option<&serde_json::Value>,
    external_inputs_ctx: Option<&serde_json::Value>,
    memory_ctx: Option<&serde_json::Value>,
    params: Option<&serde_json::Value>,
    workspace: Option<Value>,
    target: Option<Value>,
    fuel: Option<u64>,
) -> KataResult<String> {
    let mut env = Environment::new();
    env.set_undefined_behavior(UndefinedBehavior::Strict);
    env.set_fuel(fuel);
    env.add_filter("shquote", shquote);
    env.add_filter("untrusted", untrusted);

    // minijinja owns its template registry by name; each render call
    // uses a unique stage name so concurrent runs don't collide on the
    // shared Environment. We hand ownership of the template source to
    // the environment via `add_template_owned` so the caller's
    // `template: &str` doesn't need to outlive the render.
    env.add_template_owned(stage_name.to_string(), template.to_string())
        .map_err(|e| {
            KataError::Validation(format!(
                "workflow: template syntax error in stage \"{stage_name}\": {e}"
            ))
        })?;

    // Build the top-level `stages` map. minijinja consumes serde_json
    // values directly, so we wrap the outputs as an Object once and
    // pass it in. The BTreeMap iteration is deterministic, so
    // identical inputs produce identical context JSON on every render.
    let stages_obj: serde_json::Map<String, serde_json::Value> = prior_outputs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    let stages_value = serde_json::Value::Object(stages_obj);

    let mut ctx = serde_json::Map::new();
    ctx.insert("stages".to_string(), stages_value);
    // The `review` namespace lands into the render context only when
    // the caller supplies it (iteration 1+ of a review loop).
    if let Some(review) = review_ctx {
        ctx.insert("review".to_string(), review.clone());
    }
    if let Some(human_requests) = human_requests_ctx {
        ctx.insert("human_requests".to_string(), human_requests.clone());
    }
    if let Some(external_inputs) = external_inputs_ctx {
        ctx.insert("external_inputs".to_string(), external_inputs.clone());
    }
    if let Some(memory) = memory_ctx {
        ctx.insert("memory".to_string(), memory.clone());
    }
    if let Some(params) = params {
        ctx.insert("params".to_string(), params.clone());
    }
    // The `workspace` namespace lands only when the
    // caller supplies the provider-recorded read plane (worktree-isolated runs).
    // Absent it, `workspace.*` is undefined-but-OK unless a prompt references it.
    // Registered as a live GLOBAL (rather than a serialized context entry) so the
    // `query()` builtin stays callable — round-tripping the object through the
    // render context's serde form would flatten away its methods.
    if let Some(workspace) = workspace {
        env.add_global("workspace", workspace);
    }
    if let Some(target) = target {
        env.add_global("target", target);
    }

    let tmpl = env.get_template(stage_name).map_err(|e| {
        KataError::Internal(format!(
            "workflow: template registry lookup failed for \"{stage_name}\": {e}"
        ))
    })?;

    tmpl.render(serde_json::Value::Object(ctx)).map_err(|e| {
        KataError::Validation(format!(
            "workflow: template render failed for stage \"{stage_name}\": {e}"
        ))
    })
}

/// The most bytes a shell stage's rendered command may hold: one less than
/// Linux's per-argument limit (`MAX_ARG_STRLEN`, 32 pages of 4 KiB, counting
/// the terminating NUL). The command is `sh -c`'s one argument, and `execve`
/// refuses a longer one with `E2BIG` inside the container — after the capsule
/// was minted and made durable.
pub const MAX_RENDERED_COMMAND_BYTES: usize = 128 * 1024 - 1;

/// The most bytes an agent stage's rendered prompt may hold. The prompt
/// becomes a durable CAS blob the capsule names; a mebibyte is several times a
/// prompt carrying a whole `target.diff`, a PR body and the changed-file list.
pub const MAX_RENDERED_PROMPT_BYTES: usize = 1024 * 1024;

/// Refuse a rendered prompt or command past its bound —
/// `rendered_prompt_over_bound`. `shell` selects [`MAX_RENDERED_COMMAND_BYTES`]
/// (a shell stage's command), otherwise [`MAX_RENDERED_PROMPT_BYTES`].
///
/// This is the one bound on what a render writes durably: a rendered command is
/// the capsule's argv and part of its identity, a rendered prompt a durable blob.
/// It runs on every dispatch's render, `Literal` stages included, and again on
/// an agent's validation-retry prompt once its feedback is appended
/// (`EffectCoerceRetryPolicy::build_retry_prompt`), before the text is published
/// anywhere.
///
/// # Errors
///
/// `KataError::Validation` naming the stage, the size and the bound.
pub fn refuse_rendered_over_bound(stage_name: &str, rendered: &str, shell: bool) -> KataResult<()> {
    let (bound, what) = if shell {
        (MAX_RENDERED_COMMAND_BYTES, "command")
    } else {
        (MAX_RENDERED_PROMPT_BYTES, "prompt")
    };
    if rendered.len() <= bound {
        return Ok(());
    }
    Err(KataError::Validation(format!(
        "workflow: stage \"{stage_name}\" renders a {}-byte {what}, past the {bound}-byte \
         bound on a rendered {what} (rendered_prompt_over_bound); render less into it — a \
         `target.diff` or a large stage output is better read from `/work` than inlined",
        rendered.len()
    )))
}

/// Default feedback-prompt template for schema-
/// validation auto-retry. Used when `StageDefinition.validate_feedback_template`
/// is `None`. Rendered through minijinja with `{{ error }}` bound to
/// the validation error string and appended to the original prompt.
pub const DEFAULT_VALIDATE_FEEDBACK_TEMPLATE: &str = "\n\n---\n\nYour previous response did not parse correctly:\n\n    {{ error }}\n\nPlease return ONLY valid JSON matching the contract.";

/// Render the feedback-template fragment with explicit minijinja fuel.
///
/// Fuel exhaustion returns `Err(KataError::Validation)` so a pathological
/// `validate_feedback_template` cannot burn CPU silently; ordinary template
/// typos fall back to deterministic raw-error formatting so a stage does not
/// lose its retry budget on a syntax typo.
pub fn render_validate_feedback_fragment_with_fuel(
    feedback_template: &str,
    error: &str,
    fuel: Option<u64>,
) -> KataResult<String> {
    let env = {
        let mut env = minijinja::Environment::new();
        env.set_undefined_behavior(minijinja::UndefinedBehavior::Strict);
        env.set_fuel(Some(fuel.unwrap_or(TEMPLATE_DEFAULT_FUEL)));
        env
    };
    match env.render_str(feedback_template, minijinja::context! { error => error }) {
        Ok(rendered) => Ok(rendered),
        Err(err) if err.kind() == ErrorKind::OutOfFuel => Err(KataError::Validation(format!(
            "workflow: validate_feedback_template exhausted minijinja fuel: {err}"
        ))),
        Err(_) => Ok(format!("\n\n---\n\nValidation error: {error}")),
    }
}

/// Render the feedback prompt. Returns the error-augmented
/// prompt (the original `prompt` with the rendered feedback
/// appended). Falls back to a deterministic concatenation if
/// minijinja rendering fails (the user-supplied template might have
/// a typo; we don't want a typo to silently lose the retry budget).
pub fn render_validate_feedback_prompt(
    original_prompt: &str,
    feedback_template: &str,
    error: &str,
) -> String {
    let rendered = render_validate_feedback_fragment_with_fuel(feedback_template, error, None)
        .unwrap_or_else(|_| format!("\n\n---\n\nValidation error: {error}"));
    format!("{original_prompt}{rendered}")
}

/// The `shquote` filter: `value` as ONE POSIX single-quoted shell word.
///
/// The word is `'` + the text with every `'` spelled `'\''` + `'`. Inside single
/// quotes a POSIX shell interprets nothing — no `$`, backtick, backslash, glob or
/// newline — so `sh` hands the command exactly the original text as one argument.
/// A string renders its own text; a number or boolean renders its display form.
///
/// Refused at render: an undefined or `none` value. Quoting it would hand the shell
/// the word `none` (or nothing) in place of a value nobody supplied.
///
/// Not refused here: a NUL byte. It passes through; in a shell stage's `run=` the
/// rendered command is then refused at capsule assembly (`Capsule::new`), because
/// no `execve` argument can carry one.
pub fn shquote(value: &Value) -> Result<String, minijinja::Error> {
    if value.is_undefined() || value.is_none() {
        return Err(minijinja::Error::new(
            ErrorKind::InvalidOperation,
            "shquote: the value is undefined or none, and there is no text to quote",
        ));
    }
    let text = value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned);
    Ok(format!("'{}'", text.replace('\'', r"'\''")))
}

/// The marker [`untrusted`] starts every line of its value with.
const UNTRUSTED_LINE_MARKER: &str = "> ";

/// Every character [`untrusted`] reads as the end of a line: Unicode's
/// mandatory breaks (UAX #14: LF, CR, VT, FF, NEL, LS, PS) and the three
/// separators Python's `str.splitlines` adds (FS, GS, RS): a reader of the
/// prompt may take any of them for a line break.
const LINE_BOUNDARIES: [char; 10] = [
    '\n', '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}', '\u{2029}',
];

/// The `untrusted` filter: `value` with every line started by `> `.
///
/// The text gets `> ` in front, and every [`LINE_BOUNDARIES`] character in it
/// (`\r\n` counted as one) is written as `\n` followed by `> `. So the result
/// holds no line boundary but `\n`, and every line of it starts with `> `: a
/// value rendered at the start of a line begins no line of the prompt with
/// its own text. A pack frames third-party text this way, and every line that
/// does not start with `> ` — the frame's end line, a note — is the pack's.
/// The text is otherwise unchanged, so a reader takes `> ` off each line to
/// read it. A string renders its own text; a number or boolean its display
/// form.
///
/// Refused at render: an undefined or `none` value, as for [`shquote`].
pub fn untrusted(value: &Value) -> Result<String, minijinja::Error> {
    if value.is_undefined() || value.is_none() {
        return Err(minijinja::Error::new(
            ErrorKind::InvalidOperation,
            "untrusted: the value is undefined or none, and there is no text to mark",
        ));
    }
    let text = value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned);
    let mut marked = String::with_capacity(text.len() + UNTRUSTED_LINE_MARKER.len());
    marked.push_str(UNTRUSTED_LINE_MARKER);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if !LINE_BOUNDARIES.contains(&c) {
            marked.push(c);
            continue;
        }
        if c == '\r' && chars.peek() == Some(&'\n') {
            chars.next();
        }
        marked.push('\n');
        marked.push_str(UNTRUSTED_LINE_MARKER);
    }
    Ok(marked)
}

/// The `params.*` namespace a dispatch-time render reads, built from the program's
/// declared params and the execution's admitted invocation rows.
///
/// Each NON-secret declared param maps to its admitted row's value. A declared
/// optional param with no default that the invocation did not supply maps to
/// `none`, so `{% if params.focus %}` renders under strict-undefined. A secret
/// param is left out: `kata check` refuses every template that could read one,
/// and leaving it out makes a read that slipped past the check fail the strict
/// render instead of writing the secret into a durable, identity-hashed command.
/// A required param with no row (an invocation that never passed admission) is
/// left out too, so a read of it fails the strict render.
#[must_use]
pub fn params_namespace(
    specs: &[WorkflowParamSpec],
    rows: &[InvocationParam],
) -> serde_json::Value {
    let namespace: serde_json::Map<String, serde_json::Value> = specs
        .iter()
        .filter(|spec| !spec.secret)
        .filter_map(|spec| {
            let row = rows.iter().find(|row| row.name == spec.name);
            match (row, spec.required) {
                (Some(row), _) => Some((spec.name.to_string(), row.value.clone())),
                (None, false) => Some((spec.name.to_string(), serde_json::Value::Null)),
                (None, true) => None,
            }
        })
        .collect();
    serde_json::Value::Object(namespace)
}

/// Field names enumerated by `{{ workspace }}` / `workspace|items` — every name
/// the runtime's `workspace` object (`workspace_reads::WorkspaceReads`) answers
/// from `get_value`.
pub const WORKSPACE_READ_KEYS: &[&str] = &["head", "diff", "tree_id", "changed_files", "head_sha"];

#[cfg(test)]
mod runtime_tests {
    use super::*;

    #[test]
    fn the_params_namespace_holds_admitted_values_and_never_a_secret() {
        let spec = |name: &str, required: bool, secret: bool| WorkflowParamSpec {
            name: SmolStr::new(name),
            schema: serde_json::json!({"type": "string"}),
            required,
            default: None,
            secret,
            doc: None,
        };
        let row = |name: &str, value: &str| InvocationParam {
            name: SmolStr::new(name),
            value: serde_json::json!(value),
        };
        let namespace = params_namespace(
            &[
                spec("note", true, false),
                spec("focus", false, false),
                spec("token", true, true),
                spec("unadmitted", true, false),
            ],
            &[row("note", "hello"), row("token", "SECRET")],
        );
        assert_eq!(
            namespace,
            serde_json::json!({"note": "hello", "focus": null}),
            "the secret and the unadmitted required param are absent"
        );
        let render = |template: &str| {
            render_prompt_with_runtime_context(
                "s",
                template,
                &BTreeMap::new(),
                None,
                None,
                None,
                None,
                Some(&namespace),
                None,
                None,
            )
        };
        assert_eq!(
            render("{{ params.note }}{% if params.focus %}!{% endif %}").unwrap(),
            "hello"
        );
        for template in ["{{ params.token }}", "{{ params.unadmitted }}"] {
            assert!(
                render(template).is_err(),
                "{template} fails the strict render"
            );
        }
    }

    #[test]
    fn a_render_past_its_bound_is_refused() {
        for (shell, bound) in [
            (true, MAX_RENDERED_COMMAND_BYTES),
            (false, MAX_RENDERED_PROMPT_BYTES),
        ] {
            refuse_rendered_over_bound("s", &"x".repeat(bound), shell)
                .unwrap_or_else(|err| panic!("{bound} bytes fit: {err}"));
            let err = refuse_rendered_over_bound("s", &"x".repeat(bound + 1), shell)
                .expect_err("one byte past the bound is refused")
                .to_string();
            assert!(
                err.contains("rendered_prompt_over_bound")
                    && err.contains(&format!("{}-byte", bound + 1)),
                "{err}"
            );
        }
        assert_eq!(
            MAX_RENDERED_COMMAND_BYTES, 131_071,
            "MAX_ARG_STRLEN less its NUL"
        );
    }

    #[test]
    fn shquote_and_untrusted_filters_render_and_refuse_none() {
        let mut prior = BTreeMap::new();
        prior.insert(
            SmolStr::new("s"),
            serde_json::json!({"text": "a'b\r\nc", "none": null}),
        );
        assert_eq!(
            render_prompt("t", "{{ stages.s.text | shquote }}", &prior).unwrap(),
            "'a'\\''b\r\nc'"
        );
        assert_eq!(
            render_prompt("t", "{{ stages.s.text | untrusted }}", &prior).unwrap(),
            "> a'b\n> c"
        );
        assert!(render_prompt("t", "{{ stages.s.none | shquote }}", &prior).is_err());
        assert!(render_prompt("t", "{{ stages.s.none | untrusted }}", &prior).is_err());
    }
}
