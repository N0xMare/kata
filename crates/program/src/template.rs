//! Prompt template rendering.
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
//! The context exposed to the template is one top-level variable:
//!
//! * `stages` — a map keyed by upstream stage name. Each value is the
//!   full output JSON that stage produced (the same payload that lands
//!   in `WorkflowRunner::run`'s returned map). The convention for the
//!   text content is `{{ stages.<name>.content }}` because the
//!   agent turn wraps agent responses as
//!   `{"content": "...", "stage": "...", "token_usage": {...}}`.
//! * `human_requests` — present when checked human-request evidence is relevant
//!   to the stage. It contains `items`, `by_id`, and count fields; each item has
//!   `effective_answer` set to the operator answer when present, otherwise the
//!   declared default assumption.
//! * `params` — the execution's resolved invocation params
//!   (`workflow(params={..})`), keyed by name: the supplied value or the declared
//!   default, `none` for an optional param with no default that was not supplied.
//!   A secret param is never in the namespace, and `kata check` refuses any
//!   template that could read one (see [`check_prompt_template`]).
//!
//! * `target` — the execution's frozen target (`worktree_isolated` runs):
//!   `{{ target.head }}`, `{{ target.pr.title }}`, `{{ target.diff }}`, … — see
//!   [`crate::target_namespace`]. `kata check` refuses a `target` read in a workflow
//!   that is not `worktree_isolated`, a key the namespace does not answer, and,
//!   in a shell stage's `run=`, an untrusted key not quoted where the shell
//!   reads the quote as one word (`template_untrusted_in_run`).
//!
//! The `shquote` filter renders its value as ONE POSIX single-quoted shell word
//! (`{{ params.task | shquote }}`), so text an operator supplied reaches a shell
//! stage's `run=` as data, never as shell syntax.
//!
//! The `untrusted` filter starts every line of its value with `> `
//! (`{{ target.pr.body | untrusted }}`), so text a third party chose can begin
//! no line of a prompt: a pack that frames it can say which lines are kata's.
//!
//! Templates with no `{{ }}` / `{% %}` syntax render unchanged.
//!
//! ## Error mode
//!
//! Any minijinja render error (undefined variable in strict mode,
//! syntax error, etc.) surfaces as `KataError::Validation` with the
//! stage name and the underlying message. The runner treats this as a
//! fatal stage submission error — the failed stage never dispatches
//! and the workflow reports it via the normal stuck/failure path.

use std::sync::Arc;

pub use kata_program_ir::template::*;
use kata_types::error::{KataError, KataResult};
use kata_types::params::WorkflowParamSpec;
use minijinja::value::{Enumerator, Object};
use minijinja::{Environment, State, UndefinedBehavior, Value};

/// The runtime template namespaces the dispatch-time render populates
/// ([`render_prompt_with_runtime_context`]). At CHECK time none of them hold real
/// data yet, so [`check_prompt_template`] registers a permissive [`CheckProbe`]
/// for each: any attribute access, index, or method call (e.g.
/// `workspace.query("…")`) resolves to another probe instead of erroring. That
/// isolates the dry render to the INPUT-INDEPENDENT template-typo class — syntax
/// errors, unknown filters, unknown functions/tests — which is exactly what
/// `kata check` can soundly diagnose before any stage has produced output.
/// Dangling references against LIVE data stay the job of the strict
/// dispatch-time render and the load-time output-reference check.
const CHECK_RENDER_NAMESPACES: &[&str] = &[
    "stages",
    "review",
    "human_requests",
    "external_inputs",
    "memory",
    "params",
    "workspace",
    "target",
];

/// Permissive stand-in registered for every runtime namespace during the
/// check-time dry render. See [`CHECK_RENDER_NAMESPACES`]. Every access — field,
/// index, method call, or direct call — returns another probe, and the probe
/// renders as an empty string (check-time output is discarded; only render
/// ERRORS matter).
#[derive(Debug)]
struct CheckProbe;

impl Object for CheckProbe {
    fn get_value(self: &Arc<Self>, _key: &Value) -> Option<Value> {
        Some(Value::from_object(CheckProbe))
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Empty
    }

    fn call(
        self: &Arc<Self>,
        _state: &State<'_, '_>,
        _args: &[Value],
    ) -> Result<Value, minijinja::Error> {
        Ok(Value::from_object(CheckProbe))
    }

    fn call_method(
        self: &Arc<Self>,
        _state: &State<'_, '_>,
        _method: &str,
        _args: &[Value],
    ) -> Result<Value, minijinja::Error> {
        Ok(Value::from_object(CheckProbe))
    }

    fn render(self: &Arc<Self>, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Ok(())
    }
}

/// Dry-render a stage's prompt template at CHECK time so a minijinja
/// SYNTAX typo (`{% for %}` typo, malformed `{{ }}`, unknown filter/function)
/// FAILS at `kata check` instead of blowing up at runtime AFTER upstream stages
/// have already burned budget. The grammar/output-reference checker catches
/// dangling data references but structurally cannot catch template-syntax typos;
/// this closes that whole class.
///
/// It reuses the same minijinja engine as the dispatch-time render
/// ([`render_prompt_with_runtime_context`]) but with two check-time-specific
/// choices: `UndefinedBehavior::Chainable` (not `Strict`) and a permissive
/// [`CheckProbe`] for every runtime namespace, so a legitimately data-dependent
/// reference — which has no value yet at check time — does NOT masquerade as a
/// template error. Only input-independent template typos surface here; dangling
/// references against live data remain the strict dispatch-time render's job.
///
/// It also refuses, by name, a `workspace.*` read the namespace does not answer
/// ([`refuse_unknown_workspace_reads`]), a `params.*` read the program's declared
/// `params` cannot answer or that could reach a secret param
/// ([`refuse_param_reads`]), a `target` read the stage's [`TargetScope`] does not
/// allow ([`refuse_target_reads`]), and — in a shell stage's `run=` — an untrusted
/// `target` read not quoted where the shell reads the quote as one word
/// ([`refuse_untrusted_target_in_run`]).
///
/// # Errors
///
/// Returns `KataError::Validation` if the template has a syntax error or an
/// input-independent render error (unknown filter/function/test), attributed to
/// `stage_name`.
pub(crate) fn check_prompt_template(
    stage_name: &str,
    template: &str,
    scope: &TemplateScope<'_>,
) -> KataResult<()> {
    let mut env = Environment::new();
    env.set_undefined_behavior(UndefinedBehavior::Chainable);
    env.set_fuel(Some(TEMPLATE_DEFAULT_FUEL));
    env.add_filter("shquote", shquote);
    env.add_filter("untrusted", untrusted);
    // add_template_owned parses the source: `{% for %}` typos and malformed
    // `{{ }}` fail HERE, before any render.
    env.add_template_owned(stage_name.to_string(), template.to_string())
        .map_err(|e| {
            KataError::Validation(format!(
                "workflow: prompt template syntax error in stage \"{stage_name}\": {e}"
            ))
        })?;
    for namespace in CHECK_RENDER_NAMESPACES {
        env.add_global(*namespace, Value::from_object(CheckProbe));
    }
    let tmpl = env.get_template(stage_name).map_err(|e| {
        KataError::Internal(format!(
            "workflow: template registry lookup failed for \"{stage_name}\": {e}"
        ))
    })?;
    refuse_unknown_workspace_reads(stage_name, &tmpl)?;
    refuse_param_reads(stage_name, &tmpl, scope.params)?;
    refuse_target_reads(stage_name, &tmpl, scope.target)?;
    if scope.target == TargetScope::Command {
        refuse_untrusted_target_in_run(stage_name, template)?;
    }
    // Rendering (not just parsing) is what surfaces an unknown filter/function —
    // those resolve lazily. The permissive probes keep data-dependent references
    // from tripping strict-undefined, so only genuine typos remain.
    tmpl.render(minijinja::context! {}).map_err(|e| {
        KataError::Validation(format!(
            "workflow: prompt template check failed for stage \"{stage_name}\": {e}"
        ))
    })?;
    Ok(())
}

/// What one stage's template may read, for [`check_prompt_template`].
pub(crate) struct TemplateScope<'a> {
    /// The program's declared params.
    pub(crate) params: &'a [WorkflowParamSpec],
    /// How the stage may read `target`.
    pub(crate) target: TargetScope,
}

/// How a stage's template may read the `target` namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TargetScope {
    /// The program is not `worktree_isolated`: no target is frozen for it, so
    /// every `target` read is refused (`target_requires_isolated_workspace`).
    Absent,
    /// A prompt a model or an effect reads: every key.
    Prompt,
    /// A shell stage's `run=`: every key, and an untrusted one only quoted where
    /// the shell reads the quote as one word (`template_untrusted_in_run`).
    Command,
}

/// Refuse a `target` read the namespace cannot answer.
///
/// Refused set, over the template's top-level `target` references as
/// minijinja's nested undeclared-variable walk reports them (every branch and
/// loop body, taken or not):
///
/// 1. under [`TargetScope::Absent`], ANY reference to `target` — bare, an
///    attribute, a subscript — `target_requires_isolated_workspace`: the program
///    freezes no target, so the strict render could only fail;
/// 2. otherwise `target.<name>` where `<name>` is not one of
///    [`crate::target_namespace::TARGET_KEYS`], and `target.compare.<name>` /
///    `target.pr.<name>` where `<name>` is not one of that map's keys —
///    `target_unknown_in_template`.
///
/// NOT seen by (2): a subscript or alias read; one naming no key fails the
/// strict dispatch-time render. A template that assigns its own `target` is not
/// the namespace.
fn refuse_target_reads(
    stage_name: &str,
    tmpl: &minijinja::Template,
    scope: TargetScope,
) -> KataResult<()> {
    use crate::target_namespace::{TARGET_COMPARE_KEYS, TARGET_KEYS, TARGET_PR_KEYS};
    let references: Vec<String> = tmpl
        .undeclared_variables(true)
        .into_iter()
        .filter(|name| name == "target" || name.starts_with("target."))
        .collect();
    if references.is_empty() {
        return Ok(());
    }
    if scope == TargetScope::Absent {
        return Err(KataError::Validation(format!(
            "workflow: stage \"{stage_name}\" reads {} (target_requires_isolated_workspace): \
             only a `worktree_isolated` workflow freezes a target to read; declare \
             `worktree_isolated = True`",
            references
                .iter()
                .map(|name| format!("`{name}`"))
                .collect::<Vec<_>>()
                .join(", "),
        )));
    }
    let mut unknown = std::collections::BTreeSet::new();
    for reference in &references {
        let mut chain = reference.split('.').skip(1);
        let Some(key) = chain.next() else { continue };
        if !TARGET_KEYS.contains(&key) {
            unknown.insert(format!("`target.{key}`"));
            continue;
        }
        let nested = match key {
            "compare" => TARGET_COMPARE_KEYS,
            "pr" => TARGET_PR_KEYS,
            _ => continue,
        };
        if let Some(field) = chain.next()
            && !nested.contains(&field)
        {
            unknown.insert(format!("`target.{key}.{field}`"));
        }
    }
    if unknown.is_empty() {
        return Ok(());
    }
    Err(KataError::Validation(format!(
        "workflow: stage \"{stage_name}\" reads {} (target_unknown_in_template), which the \
         target namespace does not answer; it answers {}, `compare.{{{}}}` and `pr.{{{}}}`",
        unknown.into_iter().collect::<Vec<_>>().join(", "),
        TARGET_KEYS
            .iter()
            .map(|name| format!("`{name}`"))
            .collect::<Vec<_>>()
            .join(", "),
        TARGET_COMPARE_KEYS.join(","),
        TARGET_PR_KEYS.join(","),
    )))
}

/// Refuse a shell stage's `run=` whose untrusted `target` read the shell could
/// read as syntax — `template_untrusted_in_run`, naming each read. The refused
/// set is [`crate::target_namespace::untrusted_reads_in_command`]'s: a read outside a
/// trailing `| shquote`, and a shquoted read emitted where its `'…'` is not one
/// shell word. A third party (the PR author, the forge, whoever named a branch)
/// chooses that text.
fn refuse_untrusted_target_in_run(stage_name: &str, template: &str) -> KataResult<()> {
    let reads = crate::target_namespace::untrusted_reads_in_command(template).map_err(|e| {
        KataError::Validation(format!(
            "workflow: prompt template syntax error in stage \"{stage_name}\": {e}"
        ))
    })?;
    if reads.is_empty() {
        return Ok(());
    }
    let spelled = |reads: std::collections::BTreeSet<String>| {
        reads
            .into_iter()
            .map(|name| format!("`{name}`"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut problems = Vec::new();
    if !reads.bare.is_empty() {
        problems.push(format!(
            "reads {} outside a trailing `| shquote` — end the output expression with it \
             (`{{{{ target.pr.title | shquote }}}}`); bare, a `run=` may read only {}",
            spelled(reads.bare),
            crate::target_namespace::TARGET_SHELL_SAFE_READS
                .iter()
                .map(|name| format!("`target.{name}`"))
                .collect::<Vec<_>>()
                .join(", "),
        ));
    }
    if !reads.misquoted.is_empty() {
        problems.push(format!(
            "quotes {} where the quoted word is not one shell word — inside `\"…\"`, `'…'`, a \
             backtick, `${{…}}`, a comment, a heredoc body, after `\\` or `$`, or in a macro, \
             set or filter block; emit it in the command text or inside `$( … )`",
            spelled(reads.misquoted),
        ));
    }
    Err(KataError::Validation(format!(
        "workflow: stage \"{stage_name}\"'s `run=` {} (template_untrusted_in_run): a third party \
         chooses that text, so in a shell command it must be one quoted word",
        problems.join("; and "),
    )))
}

/// Method names the runtime's `workspace` object answers from `call_method`.
pub(crate) const WORKSPACE_METHODS: &[&str] = &["query"];

/// Refuse a prompt that reads a `workspace.<name>` the namespace does not answer —
/// a name outside [`WORKSPACE_READ_KEYS`] and
/// [`WORKSPACE_METHODS`] — naming it and the names it
/// does answer. The check-time dry render cannot see this on its own: it binds
/// `workspace` to a permissive probe that answers every name.
///
/// Refused set: every attribute chain `workspace.<name>` (and anything below it)
/// rooted at the template's top-level `workspace`, as minijinja's nested
/// undeclared-variable walk reports it — that walk visits every branch and loop
/// body, taken or not. NOT seen here: a subscript (`workspace["x"]`), an alias
/// (`{% set w = workspace %}{{ w.x }}`), or a `workspace` the template itself
/// assigns. A plain read in the first two shapes fails the strict dispatch-time
/// render instead, because the namespace has no such field; one that tolerates an
/// undefined value (`| default(..)`, `is defined`) renders its fallback. The third
/// is not the namespace.
fn refuse_unknown_workspace_reads(stage_name: &str, tmpl: &minijinja::Template) -> KataResult<()> {
    let unknown: std::collections::BTreeSet<String> = tmpl
        .undeclared_variables(true)
        .iter()
        .filter_map(|name| name.strip_prefix("workspace."))
        .map(|chain| chain.split('.').next().unwrap_or(chain))
        .filter(|name| !WORKSPACE_READ_KEYS.contains(name) && !WORKSPACE_METHODS.contains(name))
        .map(|name| format!("`workspace.{name}`"))
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    Err(KataError::Validation(format!(
        "workflow: stage \"{stage_name}\" reads {}, which the workspace namespace does not \
         answer; it answers {} and the method {}",
        unknown.into_iter().collect::<Vec<_>>().join(", "),
        WORKSPACE_READ_KEYS
            .iter()
            .map(|name| format!("`{name}`"))
            .collect::<Vec<_>>()
            .join(", "),
        WORKSPACE_METHODS
            .iter()
            .map(|name| format!("`{name}()`"))
            .collect::<Vec<_>>()
            .join(", "),
    )))
}

/// Refuse a prompt whose `params.*` reads the program's declared `params` cannot
/// answer, or that could render a secret param.
///
/// Refused set, over the template's top-level `params` references as minijinja's
/// nested undeclared-variable walk reports them (every branch and loop body, taken
/// or not, and filter/function arguments):
///
/// 1. `params.<name>` (and anything below it) where `<name>` is not a declared
///    param — `param_unknown_in_template`. A workflow that declares no params
///    therefore refuses every `params.<name>`.
/// 2. `params.<name>` where `<name>` is a `secret = True` param —
///    `param_secret_in_template`. A rendered prompt or command is durable and
///    folded into the stage's identity, so a secret rendered into one is a secret
///    written to disk.
/// 3. Any other reference to `params` — the bare namespace, a subscript
///    (`params["x"]`), an alias (`{% set p = params %}`), a loop over it — in a
///    workflow that declares a secret param — `param_secret_in_template`. The walk
///    cannot see which key such a reference reaches, so it is refused whenever one
///    of the keys is a secret.
///
/// NOT refused here: a shape-3 reference in a workflow with no secret param. A
/// subscript naming an undeclared key then fails the strict dispatch-time render.
/// A template that assigns its own `params` is not the namespace.
fn refuse_param_reads(
    stage_name: &str,
    tmpl: &minijinja::Template,
    params: &[WorkflowParamSpec],
) -> KataResult<()> {
    let has_secret = params.iter().any(|spec| spec.secret);
    let mut unknown = std::collections::BTreeSet::new();
    let mut secret = std::collections::BTreeSet::new();
    for reference in tmpl.undeclared_variables(true) {
        let name = if reference == "params" {
            None
        } else if let Some(chain) = reference.strip_prefix("params.") {
            Some(chain.split('.').next().unwrap_or(chain).to_owned())
        } else {
            continue;
        };
        match name {
            None if has_secret => {
                secret.insert("`params` as a whole, by subscript or by alias".to_owned());
            }
            None => {}
            Some(name) => match params.iter().find(|spec| spec.name == name) {
                None => {
                    unknown.insert(format!("`params.{name}`"));
                }
                Some(spec) if spec.secret => {
                    secret.insert(format!("`params.{name}`"));
                }
                Some(_) => {}
            },
        }
    }
    if !secret.is_empty() {
        return Err(KataError::Validation(format!(
            "workflow: stage \"{stage_name}\" reads {} (param_secret_in_template): a \
             rendered prompt or command is durable and part of the stage's identity, so a \
             secret param may not be rendered into one; drop `secret = True` if the value is \
             not a secret",
            secret.into_iter().collect::<Vec<_>>().join(", "),
        )));
    }
    if !unknown.is_empty() {
        let declared = params
            .iter()
            .filter(|spec| !spec.secret)
            .map(|spec| format!("`{}`", spec.name))
            .collect::<Vec<_>>();
        return Err(KataError::Validation(format!(
            "workflow: stage \"{stage_name}\" reads {} (param_unknown_in_template), which \
             this workflow's `params=` does not declare; it declares {}",
            unknown.into_iter().collect::<Vec<_>>().join(", "),
            if declared.is_empty() {
                "no readable params".to_owned()
            } else {
                declared.join(", ")
            },
        )));
    }
    Ok(())
}

#[cfg(test)]
mod check_tests {
    use std::collections::BTreeMap;

    use kata_types::params::InvocationParam;
    use smol_str::SmolStr;

    use super::*;

    /// A prompt's scope in a workflow that declares no params.
    const PROMPT: TemplateScope<'static> = TemplateScope {
        params: &[],
        target: TargetScope::Prompt,
    };

    /// GREEN: data-dependent references (no value at check time) and method calls
    /// like `workspace.query(..)` must NOT be flagged — only input-independent
    /// typos are. Mirrors the real in-repo template corpus.
    #[test]
    fn valid_templates_with_undefined_refs_pass_check() {
        for tpl in [
            "plain text, no jinja at all",
            "draft: {{ stages.draft.content }}",
            "nested: {{ stages.plan.parsed.goal }} / {{ stages.plan.parsed.acceptance }}",
            "{% if review.iteration > 0 %}prev feedback: {{ review.feedback }}{% endif %}",
            "changed: {{ workspace.changed_files }} status: {{ workspace.head_sha }}",
            "revset: {{ workspace.query(\"@\") }}",
            "mem: {{ memory.memory_context.objects }} steer: {{ external_inputs.steering.items }}",
        ] {
            check_prompt_template("s", tpl, &PROMPT)
                .unwrap_or_else(|e| panic!("valid template {tpl:?} must pass check: {e}"));
        }
    }

    /// RED→GREEN: a malformed `{{ }}` expression is rejected at check.
    #[test]
    fn malformed_expression_fails_check() {
        let err = check_prompt_template("s", "hi {{ stages.draft.content ", &PROMPT).unwrap_err();
        assert!(matches!(err, KataError::Validation(_)), "got {err:?}");
        assert!(err.to_string().contains("stage \"s\""));
    }

    /// RED→GREEN: a `{% %}` control-tag typo (`endfr` for `endfor`) is rejected
    /// at check — the grammar/output-ref checker structurally cannot catch this.
    #[test]
    fn control_tag_typo_fails_check() {
        let err = check_prompt_template("s", "{% for x in stages %}{{ x }}{% endfr %}", &PROMPT)
            .unwrap_err();
        assert!(matches!(err, KataError::Validation(_)), "got {err:?}");
        assert!(err.to_string().contains("syntax error"));
    }

    /// RED→GREEN: an unknown filter resolves only at render time, so this proves
    /// the dry render (not just the parse) is load-bearing.
    #[test]
    fn unknown_filter_fails_check() {
        let err =
            check_prompt_template("s", "{{ stages.draft.content | no_such_filter }}", &PROMPT)
                .unwrap_err();
        assert!(
            matches!(err, KataError::Validation(_)),
            "unknown filter must fail check, got {err:?}"
        );
    }

    /// Enforcement-by-default: a Template-rendered stage with a minijinja typo is
    /// rejected by the canonical compile/check path, not only by the helper — and
    /// the same workflow with a valid template compiles clean.
    #[test]
    fn stage_template_syntax_typo_fails_at_compile_check() {
        let bad = r#"
s = stage(id = "s", prompt = "oops {% for x in stages %}{{ x }}{% endfr %}", agent = "worker")
workflow("bad-template", root = s)
"#;
        let err = crate::execution_program::compile_starlark_execution_program(
            bad,
            "bad-template.star",
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(err, KataError::Validation(_)),
            "syntax typo must fail check, got {err:?}"
        );

        let good = r#"
s = stage(id = "s", prompt = "ok {% if review.iteration > 0 %}{{ review.feedback }}{% endif %}", agent = "worker")
workflow("good-template", root = s)
"#;
        crate::execution_program::compile_starlark_execution_program(
            good,
            "good-template.star",
            &[],
        )
        .expect("valid template compiles clean through check");
    }

    /// A `workspace.<name>` the namespace does not answer is refused at check,
    /// naming it — in an output, a test, a sub-attribute, and a branch the dry
    /// render never takes.
    ///
    /// **Watched red:** with the `refuse_unknown_workspace_reads` call removed from
    /// `check_prompt_template`, every leg passes check.
    #[test]
    fn an_unknown_workspace_read_fails_check_naming_it() {
        for (tpl, name) in [
            ("{{ workspace.dirty }}", "workspace.dirty"),
            ("{% if workspace.dirty %}x{% endif %}", "workspace.dirty"),
            ("{{ workspace.status }}", "workspace.status"),
            (
                "{% if review.iteration > 0 %}{{ workspace.status.x }}{% endif %}",
                "workspace.status",
            ),
            ("{{ workspace.head_shaa }}", "workspace.head_shaa"),
        ] {
            let err = check_prompt_template("s", tpl, &PROMPT)
                .expect_err(&format!("{tpl:?} must fail check"))
                .to_string();
            assert!(
                err.contains(&format!("`{name}`")) && err.contains("`changed_files`"),
                "{tpl:?}: the refusal must name {name} and the names the namespace answers: \
                 {err}"
            );
        }
        // NON-VACUITY: every name the namespace answers passes, as does another
        // namespace's field that shares a refused spelling.
        for tpl in [
            "{{ workspace.changed_files }} {{ workspace.diff }} {{ workspace.head }}",
            "{{ workspace.head_sha }} {{ workspace.tree_id }} {{ workspace.query(\"@\") }}",
            "{% for key in workspace %}{{ key }}{% endfor %}",
            "{{ stages.dirty.content }} {{ stages.x.status }}",
        ] {
            check_prompt_template("s", tpl, &PROMPT)
                .unwrap_or_else(|e| panic!("{tpl:?} must pass check: {e}"));
        }
    }

    /// The dispatch-time `params` namespace holds each admitted non-secret value,
    /// `none` for an unsupplied optional param, and neither a secret nor a required
    /// param the rows lack — so a read of either fails the strict render.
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

    /// A rendered command is refused one byte past the per-argument limit and a
    /// rendered prompt one byte past its mebibyte, naming the code; each passes
    /// at its bound exactly.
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

    /// The refusal rides the canonical compile path, not only the helper.
    #[test]
    fn an_unknown_workspace_read_fails_at_compile_check() {
        let bad = r#"
s = stage(id = "s", prompt = "dirty: {{ workspace.dirty }}", agent = "worker")
workflow("unknown-read", root = s, worktree_isolated = True)
"#;
        let err = crate::execution_program::compile_starlark_execution_program(
            bad,
            "unknown-read.star",
            &[],
        )
        .unwrap_err();
        assert!(
            matches!(&err, KataError::Validation(message) if message.contains("`workspace.dirty`")),
            "got {err:?}"
        );
    }
}
