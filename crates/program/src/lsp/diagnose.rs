//! Diagnostics: a compile refusal mapped onto the span the compiler names, or a
//! checked program's verifier diagnostics plus the budget and posture lints.
//!
//! # Where a refusal's span comes from
//!
//! * A SYNTAX error is located structurally: the buffer is parsed with the
//!   parser and dialect the evaluator uses (`AstModule::parse`,
//!   `Dialect::Standard`), whose error carries its span. A buffer that parses
//!   is then compiled; one that does not would fail the compile identically.
//! * Every other refusal reaches this module as the compiler's rendered
//!   message, and is located by the two shapes the compiler renders a location
//!   in: the collect-all DSL report's `<basename>:LINE:COL: ✗ ..` lines
//!   (`dsl::diagnostics::render_report`, from the call site's `SourceSpan`), and
//!   starlark-rust 0.13's ` --> <file>:LINE:COL` snippet with its caret line
//!   (the workspace pins starlark to that minor). An error raised inside a
//!   `load(..)`ed module is placed on the innermost traceback frame in the
//!   document. A refusal that names no location in the document is placed on a
//!   quoted name it carries that the document spells as a string literal (a
//!   stage id), else on the first line.

use std::path::{Path, PathBuf};

use kata_types::agent::BackendType;
use kata_types::bound::{Bound, BoundKind};
use kata_types::budget::BudgetPolicy;
use kata_types::execution_class::{Computation, Network, Workspace};
use kata_types::execution_contract::ShellCaptureMode;
use kata_types::source::SourceSpan;
use starlark::syntax::{AstModule, Dialect};

use super::text::LineIndex;
use super::{DIAGNOSTIC_SOURCE, Diagnostic, DiagnosticSeverity, Range};
use crate::execution_program::{ExecutionProgramStage, VerifierSeverity};
use crate::preflight::{
    WorkflowCompiledArtifact, build_starlark_workflow_compiled_artifact_with_facts,
};

/// The filename an unsaved buffer compiles under.
const UNTITLED: &str = "untitled.star";

pub(super) fn diagnostics(path: Option<&Path>, text: &str, roots: &[PathBuf]) -> Vec<Diagnostic> {
    let filename = path.map_or_else(|| UNTITLED.to_owned(), |p| p.display().to_string());
    let basename = path
        .and_then(Path::file_name)
        .map_or_else(|| UNTITLED.to_owned(), |n| n.to_string_lossy().into_owned());
    let doc = Document {
        text,
        index: LineIndex::new(text),
        filename: &filename,
        basename: &basename,
    };
    if let Err(err) = AstModule::parse(&filename, text.to_owned(), &Dialect::Standard) {
        let range = err.span().map_or_else(
            || doc.index.trimmed_line_range(0),
            |span| {
                let resolved = span.resolve_span();
                Range {
                    start: doc
                        .index
                        .position(resolved.begin.line, resolved.begin.column),
                    end: doc.index.position(resolved.end.line, resolved.end.column),
                }
            },
        );
        return vec![error(
            range,
            "syntax_error",
            err.without_diagnostic().to_string(),
        )];
    }
    // Node-less, as `kata check` without `--against`: the node's facts are
    // judged at admission, not here.
    match build_starlark_workflow_compiled_artifact_with_facts(text, &filename, roots, None) {
        Ok(artifact) => checked_diagnostics(&doc, &artifact),
        Err(err) => refusal_diagnostics(&doc, &err.to_string()),
    }
}

struct Document<'a> {
    text: &'a str,
    index: LineIndex<'a>,
    /// The name the buffer was compiled under (its path).
    filename: &'a str,
    /// The name a `SourceSpan` spells it by.
    basename: &'a str,
}

fn error(range: Range, code: &str, message: String) -> Diagnostic {
    diagnostic(range, DiagnosticSeverity::Error, code, message)
}

fn diagnostic(
    range: Range,
    severity: DiagnosticSeverity,
    code: &str,
    message: String,
) -> Diagnostic {
    Diagnostic {
        range,
        severity,
        code: code.to_owned(),
        source: DIAGNOSTIC_SOURCE,
        message,
    }
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

fn refusal_diagnostics(doc: &Document<'_>, message: &str) -> Vec<Diagnostic> {
    let lines: Vec<&str> = message.lines().collect();
    let mut out = dsl_report_diagnostics(doc, &lines);
    out.extend(snippet_diagnostics(doc, &lines));
    if out.is_empty() {
        let range =
            quoted_name_range(doc, message).unwrap_or_else(|| doc.index.trimmed_line_range(0));
        out.push(error(range, "compile_error", message.to_owned()));
    }
    out
}

/// The collect-all report's `  <basename>:LINE:COL: ✗ <message>` lines, each
/// with the `accepted <func>() keywords: ..` menu of its builtin appended.
fn dsl_report_diagnostics(doc: &Document<'_>, lines: &[&str]) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for line in lines {
        let Some(rest) = line
            .trim_start()
            .strip_prefix(doc.basename)
            .and_then(|r| r.strip_prefix(':'))
        else {
            continue;
        };
        let Some((line_no, col, tail)) = line_col(rest) else {
            continue;
        };
        let Some(text) = tail.strip_prefix(": ✗ ") else {
            continue;
        };
        let mut message = text.to_owned();
        if let Some(func) = text.split("()").next()
            && text.contains("unknown keyword")
        {
            let menu = format!("accepted {func}() keywords:");
            if let Some(accepted) = lines.iter().find(|l| l.starts_with(&menu)) {
                message.push('\n');
                message.push_str(accepted);
            }
        }
        out.push(error(
            doc.index.word_range(line_no, col),
            "dsl_definition_error",
            message,
        ));
    }
    out
}

/// starlark-rust's rendered snippets: `error: <headline>` then
/// ` --> <file>:LINE:COL`, the source line, and a caret line under the span.
fn snippet_diagnostics(doc: &Document<'_>, lines: &[&str]) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let Some(location) = line.trim_start().strip_prefix("--> ") else {
            continue;
        };
        let headline = headline_before(lines, at);
        if let Some((line_no, col, _)) = location
            .strip_prefix(doc.filename)
            .and_then(|r| r.strip_prefix(':'))
            .and_then(line_col)
        {
            let range = match caret_width(&lines[at + 1..]) {
                Some(width) => doc.index.range_on_line(line_no, col, width),
                None => doc.index.word_range(line_no, col),
            };
            out.push(error(range, "compile_error", headline));
            continue;
        }
        // Raised inside a loaded module: the innermost frame in the document.
        let frame = format!("* {}:", doc.filename);
        let in_document = lines[..at]
            .iter()
            .rev()
            .filter_map(|l| l.trim_start().strip_prefix(&frame))
            .find_map(|r| r.split(',').next()?.parse::<usize>().ok());
        let range = in_document.map_or_else(
            || doc.index.trimmed_line_range(0),
            |line_no| doc.index.trimmed_line_range(line_no.saturating_sub(1)),
        );
        out.push(error(
            range,
            "compile_error",
            format!("{headline}\n(raised at {location})"),
        ));
    }
    out
}

/// `LINE:COL<tail>` (1-based) as 0-based `(line, col, tail)`.
fn line_col(text: &str) -> Option<(usize, usize, &str)> {
    let (line, rest) = text.split_once(':')?;
    let digits = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let (col, tail) = rest.split_at(digits);
    Some((
        line.parse::<usize>().ok()?.checked_sub(1)?,
        col.parse::<usize>().ok()?.checked_sub(1)?,
        tail,
    ))
}

/// The `error: ..` headline (possibly multi-line) a ` --> ` line closes.
fn headline_before(lines: &[&str], at: usize) -> String {
    let start = lines[..at]
        .iter()
        .rposition(|l| l.contains("error: "))
        .unwrap_or(at);
    let mut headline: Vec<&str> = lines[start..at].to_vec();
    if let Some(first) = headline.first_mut() {
        // `error: <headline>` on its own line, or after the compiler's
        // `.. error in <file>: ` prefix on the first line of the message.
        if let Some(tail) = first.strip_prefix("error: ") {
            *first = tail;
        } else if let Some((_, tail)) = first.split_once(": error: ") {
            *first = tail;
        }
    }
    let joined = headline.join("\n");
    if joined.is_empty() {
        "compile error".to_owned()
    } else {
        joined
    }
}

/// The caret count under a single-line span (`  |     ^^^^`), read from the
/// first gutter line of only spaces and carets after the ` --> ` line.
fn caret_width(after: &[&str]) -> Option<usize> {
    after.iter().take(4).find_map(|line| {
        let (_, marks) = line.split_once('|')?;
        let marks = marks.trim();
        (!marks.is_empty() && marks.chars().all(|c| c == '^')).then(|| marks.chars().count())
    })
}

/// The range of the first `` `name` `` or `"name"` a refusal quotes that the
/// document spells as a string literal.
fn quoted_name_range(doc: &Document<'_>, message: &str) -> Option<Range> {
    message
        .split(['`', '"'])
        .skip(1)
        .step_by(2)
        .filter(|name| !name.is_empty() && name.len() <= 128 && !name.contains('\n'))
        .find_map(|name| literal_range(doc, name))
}

/// The range of the string literal `"value"` (or `'value'`) in the document,
/// preferring one written as an `id = ..` keyword.
fn literal_range(doc: &Document<'_>, value: &str) -> Option<Range> {
    let mut first = None;
    for quote in ['"', '\''] {
        let literal = format!("{quote}{value}{quote}");
        for (at, _) in doc.text.match_indices(&literal) {
            let range = Range {
                start: doc.index.position_of_offset(at),
                end: doc.index.position_of_offset(at + literal.len()),
            };
            let before = doc.text[..at].trim_end();
            if before
                .strip_suffix('=')
                .is_some_and(|b| b.trim_end().ends_with("id"))
            {
                return Some(range);
            }
            first = first.or(Some(range));
        }
    }
    first
}

// ---------------------------------------------------------------------------
// A checked program: verifier diagnostics and lints
// ---------------------------------------------------------------------------

fn checked_diagnostics(doc: &Document<'_>, artifact: &WorkflowCompiledArtifact) -> Vec<Diagnostic> {
    let program = &artifact.execution_program;
    let mut out = Vec::new();
    for found in &program.verifier.diagnostics {
        let stage = found.stage.as_ref().and_then(|id| program.stages.get(id));
        let range = found
            .span
            .as_ref()
            .and_then(|span| span_range(doc, span))
            .or_else(|| stage.map(|s| stage_range(doc, s)))
            .unwrap_or_else(|| doc.index.trimmed_line_range(0));
        let severity = match found.severity {
            VerifierSeverity::Error => DiagnosticSeverity::Error,
            VerifierSeverity::Warning => DiagnosticSeverity::Warning,
            VerifierSeverity::Info => DiagnosticSeverity::Information,
        };
        out.push(diagnostic(
            range,
            severity,
            &found.code,
            found.message.clone(),
        ));
    }
    for stage in program.stages.values() {
        for (severity, code, message) in stage_lints(artifact, stage) {
            out.push(diagnostic(stage_range(doc, stage), severity, code, message));
        }
    }
    out
}

/// What a checked stage is, for the lints: read off its hashed execution class
/// and the backend its op resolved to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StageKind {
    /// A process stage a model drives.
    Agent,
    /// A process stage running a shell command.
    Shell,
    /// Anything the main resolves itself, or a workspace effect.
    Other,
}

fn stage_kind(stage: &ExecutionProgramStage) -> StageKind {
    if stage.execution_class.computation != Computation::ProcessAction {
        return StageKind::Other;
    }
    let backend = stage.op.agent.as_str();
    if backend == BackendType::Shell.label() {
        StageKind::Shell
    } else if backend == BackendType::WorkspaceEffect.label() {
        StageKind::Other
    } else {
        StageKind::Agent
    }
}

type Lint = (DiagnosticSeverity, &'static str, String);

/// The budget and posture lints of one checked stage.
fn stage_lints(artifact: &WorkflowCompiledArtifact, stage: &ExecutionProgramStage) -> Vec<Lint> {
    let id = stage.stage_id.0.as_str();
    let mut lints = Vec::new();
    let kind = stage_kind(stage);
    if kind == StageKind::Agent {
        let covered = bound_kinds_covering(artifact, stage);
        if covered.is_empty() {
            lints.push((
                DiagnosticSeverity::Warning,
                "agent_stage_unbounded",
                format!(
                    "agent stage `{id}` has no walk-away bound: no token_bound(..), cost_bound(..) \
                     or time_bound(..) covers it and no cost_budget is set. Add \
                     `bounds = [token_bound(..), cost_bound(..), time_bound(..)]` to workflow(..) \
                     or to the loop(..) that runs it."
                ),
            ));
        } else if !covered.contains(&BoundKind::Tokens) && !covered.contains(&BoundKind::Cost) {
            lints.push((
                DiagnosticSeverity::Hint,
                "agent_stage_spend_unbounded",
                format!(
                    "agent stage `{id}` is bounded by time alone: add token_bound(..) or \
                     cost_bound(..) to cap what it may spend."
                ),
            ));
        }
    }
    if kind == StageKind::Shell {
        let network = stage.execution_class.network;
        if network != Network::Offline {
            lints.push((
                DiagnosticSeverity::Warning,
                "shell_stage_network_egress",
                format!(
                    "shell stage `{id}` runs with `{}` network: it reaches the node's \
                     `[node] egress_allow` allowlist. Keep it `sandbox_profile(net = \"offline\")` \
                     unless the command needs the network, and keep that allowlist to the hosts \
                     it fetches from.",
                    network.label()
                ),
            ));
        }
        if stage.reads.is_empty() {
            lints.push((
                DiagnosticSeverity::Hint,
                "shell_stage_whole_tree_reads",
                format!(
                    "shell stage `{id}` reads the whole tree: declare `reads = [\"<glob>\", ..]` \
                     so its cache key covers only what it reads."
                ),
            ));
        }
        if stage.policies.shell_capture.is_none()
            && (!stage.outputs.is_empty() || stage.policies.output_schema.is_some())
            && hand_builds_json(&stage.op.prompt_template)
        {
            let modes = crate::quoted_labels(
                ShellCaptureMode::variants()
                    .iter()
                    .map(ShellCaptureMode::as_tag),
            );
            lints.push((
                DiagnosticSeverity::Hint,
                "shell_stage_hand_built_json",
                format!(
                    "shell stage `{id}` hand-builds its JSON output with printf/tr/echo: use \
                     shell_capture_stage(..), or `capture = ..` ({modes}), so kata captures \
                     stdout, stderr and the exit code as structured output itself."
                ),
            ));
        }
    }
    if kind != StageKind::Other
        && matches!(
            stage.execution_class.workspace,
            Workspace::DeclaredOutputs | Workspace::MutableCandidate
        )
        && !artifact.worktree_isolated
    {
        lints.push((
            DiagnosticSeverity::Warning,
            "writable_stage_not_worktree_isolated",
            format!(
                "stage `{id}` writes the workspace but the workflow is not worktree-isolated: add \
                 `worktree_isolated = True` to workflow(..) so its writes land in an isolated \
                 candidate worktree."
            ),
        ));
    }
    lints
}

/// The bound kinds that cover `stage`: the workflow's `bounds`, the bounds of
/// every review loop it is the body or gate of, and a set `cost_budget`
/// (stage or workflow) as a cost bound.
fn bound_kinds_covering(
    artifact: &WorkflowCompiledArtifact,
    stage: &ExecutionProgramStage,
) -> Vec<BoundKind> {
    let program = &artifact.execution_program;
    let id = stage.stage_id.0.as_str();
    let mut kinds: Vec<BoundKind> = program.bounds.iter().map(Bound::kind).collect();
    kinds.extend(
        program
            .review_loops
            .iter()
            .filter(|l| l.worker_stage == id || l.reviewer_stage == id)
            .flat_map(|l| l.bounds.iter().map(Bound::kind)),
    );
    if stage.policies.cost_budget != BudgetPolicy::Unlimited
        || program.workflow_budget != BudgetPolicy::Unlimited
    {
        kinds.push(BoundKind::Cost);
    }
    kinds
}

/// Whether a shell script assembles JSON by hand: a JSON brace beside
/// `printf`, `tr` or `echo`.
fn hand_builds_json(script: &str) -> bool {
    let builds = ["printf", "tr ", "echo "]
        .iter()
        .any(|tool| script.contains(tool));
    builds && script.contains('{')
}

/// The range of a stage: its authored call site when that is in the document,
/// else its id literal, else the first line.
fn stage_range(doc: &Document<'_>, stage: &ExecutionProgramStage) -> Range {
    stage
        .authored_span
        .as_ref()
        .and_then(|span| span_range(doc, span))
        .or_else(|| literal_range(doc, stage.stage_id.0.as_str()))
        .unwrap_or_else(|| doc.index.trimmed_line_range(0))
}

/// A `SourceSpan` in the document (its basename is the document's).
fn span_range(doc: &Document<'_>, span: &SourceSpan) -> Option<Range> {
    if span.file != doc.basename {
        return None;
    }
    let line = usize::try_from(span.line).ok()?.checked_sub(1)?;
    let col = usize::try_from(span.column).ok()?.checked_sub(1)?;
    (line < doc.index.line_count()).then(|| doc.index.word_range(line, col))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_col_reads_one_based_coordinates() {
        assert_eq!(line_col("2:5: ✗ x"), Some((1, 4, ": ✗ x")));
        assert_eq!(line_col("12:1"), Some((11, 0, "")));
        assert_eq!(line_col("0:1"), None);
        assert_eq!(line_col("x:1"), None);
    }

    #[test]
    fn caret_width_reads_only_a_caret_gutter_line() {
        assert_eq!(caret_width(&["  |", "2 | y = z", "  |     ^^^"]), Some(3));
        assert_eq!(caret_width(&["  |", "2 | ^ = z"]), None);
    }
}
