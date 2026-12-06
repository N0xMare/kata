//! Confined one-shot evaluation child for submitted Starlark [`SourceBundle`]s
//! and minijinja templates (ADR 0003 §1 & A3, ADR 0005 Layer 1B).
//!
//! Each evaluation spawns a fresh re-execution of the parent binary under
//! [`EVAL_CHILD_ARGS`] with an empty environment, only descriptors 0–2,
//! `PR_SET_PDEATHSIG(SIGKILL)`, `RLIMIT_AS`, `RLIMIT_CPU`, `RLIMIT_CORE = 0`,
//! `PR_SET_DUMPABLE = 0`, and a strict `sandbox_seccomp` allowlist before any
//! untrusted bytes are read. The child compiles one bundle or renders one
//! template and exits; it is never reused.

mod child;
mod supervisor;
mod syscall_filter;
mod wire;

use std::ffi::OsString;
use std::path::PathBuf;

pub use supervisor::{
    check_source_bundle_confined, compile_source_bundle_confined, render_template_confined,
    render_template_confined_with_host, render_validate_feedback_confined,
};
pub use wire::{
    EvalChildLimits, FRAME_CAP, MAX_TEMPLATE_HOST_CALLS, ParentHostReply, TargetTemplateSnapshot,
    TemplateHostCall, WorkspaceTemplateSnapshot,
};

/// Sentinel argv passed when re-executing the parent binary as a confined
/// evaluation child. Formatted as a libtest `--exact` invocation so both
/// production binaries (calling [`run_if_eval_child`] first in `main`) and
/// integration test binaries (declaring [`eval_child_entry!`]) dispatch into
/// the exact same child path.
pub const EVAL_CHILD_ARGS: [&str; 5] = [
    "--exact",
    "kata_confined_eval_child",
    "--nocapture",
    "--test-threads=1",
    "kata-confined-eval-child",
];

/// Executable and sentinel arguments used to launch a confined evaluation child.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvalChildProgram {
    pub path: PathBuf,
    pub args: Vec<OsString>,
}

impl EvalChildProgram {
    /// This process's own executable (`/proc/self/exe` on Linux) with
    /// [`EVAL_CHILD_ARGS`].
    #[must_use]
    pub fn this_executable() -> Self {
        Self {
            path: PathBuf::from("/proc/self/exe"),
            args: EVAL_CHILD_ARGS.iter().map(OsString::from).collect(),
        }
    }
}

/// Dispatch into the confined evaluation child if this process was launched
/// with [`EVAL_CHILD_ARGS`]. Must be called at the very start of `main()` in
/// every binary that supervises confined evaluations.
///
/// Never returns when this process IS the evaluation child.
pub fn run_if_eval_child() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.len() == EVAL_CHILD_ARGS.len()
        && args
            .iter()
            .zip(EVAL_CHILD_ARGS.iter())
            .all(|(actual, expected)| actual == *expected)
    {
        std::process::exit(child::run());
    }
}

/// Entrypoint invoked by [`eval_child_entry!`] inside test binaries.
#[doc(hidden)]
pub fn run_test_entry_if_eval_child() {
    run_if_eval_child();
}

/// Register the confined evaluation child entrypoint inside an integration or
/// unit test binary so `EvalChildProgram::this_executable()` can re-exec it.
#[macro_export]
macro_rules! eval_child_entry {
    () => {
        #[test]
        fn kata_confined_eval_child() {
            $crate::run_test_entry_if_eval_child();
        }
    };
}

#[cfg(test)]
eval_child_entry!();

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use kata_types::bundle::SourceBundle;
    use kata_types::primitives::ContentHash;

    use super::*;

    #[test]
    fn confined_child_compiles_source_bundle_with_load_and_subworkflow() {
        let mut files = BTreeMap::new();
        files.insert(
            "helpers/common.star".to_owned(),
            "def msg(x):\n    return \"hello \" + x\n".to_owned(),
        );
        files.insert(
            "subworkflows/child.star".to_owned(),
            "load(\"helpers/common.star\", \"msg\")\n\
             c = stage(id = \"c\", prompt = msg(\"child\"))\n\
             workflow(\"child\", root = [c])\n"
                .to_owned(),
        );
        files.insert(
            "parent.star".to_owned(),
            "load(\"helpers/common.star\", \"msg\")\n\
             a = stage(id = \"a\", prompt = msg(\"parent\"))\n\
             b = subworkflow(id = \"b\", pack = \"child\")\n\
             workflow(\"parent\", root = [sequence(a, b)])\n"
                .to_owned(),
        );
        let mut subworkflows = BTreeMap::new();
        subworkflows.insert("child".to_owned(), "subworkflows/child.star".to_owned());

        let bundle = SourceBundle::new("parent.star".to_owned(), files, subworkflows, None)
            .expect("valid bundle");
        let direct =
            kata_program::execution_program::compile_source_bundle_with_facts(&bundle, None)
                .expect("direct compile");

        let confined = compile_source_bundle_confined(
            &EvalChildProgram::this_executable(),
            EvalChildLimits::default(),
            &bundle,
            None,
        )
        .expect("confined compile");

        assert_eq!(confined.program_hash, direct.program_hash);
        assert_eq!(confined.workflow_name, "parent");
    }

    #[test]
    fn confined_child_refuses_expected_program_hash_mismatch() {
        let mut files = BTreeMap::new();
        files.insert(
            "demo.star".to_owned(),
            "s = stage(id = \"s\", prompt = \"hi\")\nworkflow(\"demo\", root = [s])\n".to_owned(),
        );
        let bundle = SourceBundle::new(
            "demo.star".to_owned(),
            files,
            BTreeMap::new(),
            Some(ContentHash::new([0xEE; 32])),
        )
        .expect("valid bundle");

        let err = compile_source_bundle_confined(
            &EvalChildProgram::this_executable(),
            EvalChildLimits::default(),
            &bundle,
            None,
        )
        .expect_err("hash mismatch must refuse");
        assert!(
            err.to_string().contains("bundle_program_hash_mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn confined_child_renders_template_and_bounds_fuel() {
        let mut outputs = BTreeMap::new();
        outputs.insert(
            smol_str::SmolStr::new("draft"),
            serde_json::json!({ "content": "ok" }),
        );
        let rendered = render_template_confined(
            &EvalChildProgram::this_executable(),
            EvalChildLimits::default(),
            "review",
            "Review: {{ stages.draft.content }}",
            &outputs,
            None,
            None,
            None,
            None,
            None,
            Some(10_000),
        )
        .expect("confined render");
        assert_eq!(rendered, "Review: ok");

        let err = render_template_confined(
            &EvalChildProgram::this_executable(),
            EvalChildLimits::default(),
            "runaway",
            "{% for i in range(10000) %}{% for j in range(100) %}x{% endfor %}{% endfor %}",
            &BTreeMap::new(),
            None,
            None,
            None,
            None,
            None,
            Some(1_000),
        )
        .expect_err("fuel limit must refuse");
        assert!(
            err.to_string().to_lowercase().contains("fuel"),
            "expected fuel error, got: {err}"
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn confined_child_seccomp_kills_forbidden_socket_syscall_with_sigsys() {
        let err = supervisor::run_one_shot(
            &EvalChildProgram::this_executable(),
            EvalChildLimits::default(),
            &wire::EvalChildRequest::ProbeForbiddenSyscall,
        )
        .expect_err("forbidden socket syscall must kill confined child");
        let msg = err.to_string();
        assert!(
            msg.contains("signal 31"),
            "expected SIGSYS (signal 31) termination, got: {msg}"
        );
    }

    #[test]
    fn confined_child_checks_source_bundle_and_matches_direct_preflight() {
        let mut files = BTreeMap::new();
        files.insert(
            "demo.star".to_owned(),
            "s = stage(id = \"s\", prompt = \"hello\")\nworkflow(\"demo\", root = [s])\n"
                .to_owned(),
        );
        let bundle = SourceBundle::new("demo.star".to_owned(), files, BTreeMap::new(), None)
            .expect("bundle");
        let direct =
            kata_program::preflight::build_workflow_compiled_artifact_from_bundle_with_facts(
                &bundle, None,
            )
            .expect("direct check");
        let confined = check_source_bundle_confined(
            &EvalChildProgram::this_executable(),
            EvalChildLimits::default(),
            &bundle,
            None,
        )
        .expect("confined check");
        assert_eq!(
            confined.execution_program.program_hash,
            direct.execution_program.program_hash
        );
        assert_eq!(confined.stage_names, direct.stage_names);
    }

    #[test]
    fn confined_child_template_services_workspace_query_and_memoizes_target_reads() {
        let mut target_changes_calls = 0usize;
        let mut target_diff_calls = 0usize;
        let mut workspace_queries = Vec::new();
        let workspace = WorkspaceTemplateSnapshot {
            head: "abc123".to_owned(),
            tree_id: "tree99".to_owned(),
            changed_files: vec![smol_str::SmolStr::new("src/lib.rs")],
            diff: serde_json::json!([{ "path": "src/lib.rs", "kind": "modified" }]),
            has_provider: true,
        };
        let target = TargetTemplateSnapshot {
            spec: "branch:feat".to_owned(),
            kind: "branch".to_owned(),
            head: Some("def456".to_owned()),
            branch: Some("feat".to_owned()),
            compare: Some(serde_json::json!({
                "name": "main",
                "commit": "000111",
                "merge_base": "000111"
            })),
            pr: None,
            has_range: true,
        };
        let rendered = render_template_confined_with_host(
            &EvalChildProgram::this_executable(),
            EvalChildLimits::default(),
            "review",
            "h={{ workspace.head }} q={{ workspace.query('::@', 5)[0].id }} \
             f={{ target.changed_files[0].path }} ft={{ target.changed_files_truncated }} \
             d={{ target.diff }} dt={{ target.diff_truncated }}",
            &BTreeMap::new(),
            None,
            None,
            None,
            None,
            None,
            Some(workspace),
            Some(target),
            None,
            |call| match call {
                TemplateHostCall::WorkspaceQuery { revset, limit } => {
                    workspace_queries.push((revset, limit));
                    ParentHostReply::Value(serde_json::json!([{ "id": "commit-1" }]))
                }
                TemplateHostCall::TargetChanges => {
                    target_changes_calls += 1;
                    ParentHostReply::Value(serde_json::json!({
                        "changed_files": [{ "path": "a.rs", "kind": "added" }],
                        "truncated": false
                    }))
                }
                TemplateHostCall::TargetDiff => {
                    target_diff_calls += 1;
                    ParentHostReply::Value(serde_json::json!({
                        "text": "+hi",
                        "truncated": false
                    }))
                }
            },
        )
        .expect("confined render with host calls");
        assert_eq!(
            rendered,
            "h=abc123 q=commit-1 f=a.rs ft=false d=+hi dt=false"
        );
        assert_eq!(workspace_queries, vec![("::@".to_owned(), Some(5))]);
        assert_eq!(target_changes_calls, 1, "TargetChanges must be memoized");
        assert_eq!(target_diff_calls, 1, "TargetDiff must be memoized");
    }

    #[test]
    fn confined_child_refuses_template_exceeding_host_call_limit() {
        let workspace = WorkspaceTemplateSnapshot {
            head: "abc".to_owned(),
            tree_id: "tree".to_owned(),
            changed_files: Vec::new(),
            diff: serde_json::json!([]),
            has_provider: true,
        };
        let err = render_template_confined_with_host(
            &EvalChildProgram::this_executable(),
            EvalChildLimits::default(),
            "spam",
            "{% for i in range(20) %}{{ workspace.query('@') }}{% endfor %}",
            &BTreeMap::new(),
            None,
            None,
            None,
            None,
            None,
            Some(workspace),
            None,
            None,
            |_| ParentHostReply::Value(serde_json::json!([])),
        )
        .expect_err("excessive host queries must be refused");
        assert!(
            err.to_string()
                .contains("template_host_call_limit_exceeded"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn confined_child_renders_validate_feedback_and_bounds_fuel() {
        let fragment = render_validate_feedback_confined(
            &EvalChildProgram::this_executable(),
            EvalChildLimits::default(),
            "\nFIX: {{ error }}",
            "missing field",
            None,
        )
        .expect("confined validate feedback");
        assert_eq!(fragment, "\nFIX: missing field");

        let err = render_validate_feedback_confined(
            &EvalChildProgram::this_executable(),
            EvalChildLimits::default(),
            "{% for i in range(10000) %}{% for j in range(100) %}x{% endfor %}{% endfor %}",
            "err",
            Some(1_000),
        )
        .expect_err("runaway feedback template must exhaust fuel");
        assert!(
            err.to_string().to_lowercase().contains("fuel"),
            "expected fuel error, got: {err}"
        );
    }
}
