//! Checked orchestration program projection.
//!
//! This module is the canonical orchestration IR described
//! in `docs/architecture/0001-replacement-architecture.md`. It lowers the normalized
//! [`WorkflowDefinition`](kata_types::workflow::WorkflowDefinition) plus
//! invocation-plan preview into a serializable, hashable program that
//! inspect/preflight surfaces can show before runtime dispatch. The runner
//! retains the submit-time program as its dispatch preflight carrier, executable
//! stage contract, and checked dependency graph; the orchestrator remains the
//! live state tracker.
//!
//! Pure lowered IR types and operations live in
//! [`kata_program_ir::execution_program`] and are re-exported here; authoring,
//! compilation, lowering, output-reference checking, subworkflow binding, and
//! verification live in sibling submodules:
//! * [`compile`] — compilation entry points (Starlark files/source, checked
//!   parts, and the programmatic API agent-run format).
//! * [`lowering`] — normalized parts → [`ExecutionProgram`] assembly.
//! * [`output_ref`] — load-time structured-output reference resolution.
//! * [`verify`] — verifier diagnostics.
//!
//! `mod.rs` re-exports every publicly reachable item so external consumer paths
//! (`kata_program::execution_program::*`) resolve unchanged.

mod compile;
mod execution_class;
mod hashing;
mod lowering;
mod output_ref;
mod subworkflow_binding;
mod verify;

pub use compile::*;
pub use execution_class::*;
pub(crate) use kata_program_ir::execution_program::operation_lowering;
pub use kata_program_ir::execution_program::operation_lowering::*;
pub use kata_program_ir::execution_program::output_closure::*;
pub use kata_program_ir::execution_program::preflight::*;
pub(crate) use kata_program_ir::execution_program::types;
pub use kata_program_ir::execution_program::types::*;
pub use kata_program_ir::execution_program::{
    MAX_SUBWORKFLOW_DEPTH, WORK_HEAD_COORDINATE_AMBIGUOUS, expansion,
    expansion_member_work_coordinate, expansion_settle_head, expansion_work_head_coordinate,
    input_wait, rederive_program_hash, select, work_head_coordinate,
};
pub(crate) use subworkflow_binding::SubworkflowBinder;

// Submodule-internal helpers (hashing derivations, lowering assembly, the
// output-reference checker, the verifier). Named (non-glob) re-exports funnel
// the cross-submodule ones into the module namespace so siblings resolve them
// via `use super::*`, kept inside the execution_program subtree rather than
// widened onto the crate surface. (`stage_dependency_ids` stays `pub(crate)` in
// `lowering` — it is used only within that submodule, so it needs no re-export.)
pub(in crate::execution_program) use hashing::{
    hash_program_material, prompt_template_hash, stage_contract_hash, workflow_class_identity,
};
pub(in crate::execution_program) use lowering::lower_checked_parts_to_execution_program;
pub(in crate::execution_program) use output_ref::check_output_references;
// The flat-namespace reference extractor is reused by the workflow test
// harness to guard against prompts referencing runtime-only namespaces it does
// not model.
pub(crate) use output_ref::extract_head_references;
pub(in crate::execution_program) use verify::verify_program;

#[cfg(test)]
#[path = "execution_program_tests.rs"]
mod tests;
