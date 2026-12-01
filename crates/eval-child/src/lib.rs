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

pub use supervisor::{compile_source_bundle_confined, render_template_confined};
pub use wire::{EvalChildLimits, FRAME_CAP};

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
}
