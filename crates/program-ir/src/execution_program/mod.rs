//! Checked orchestration program IR.
//!
//! Pure, WASM-clean data structures and lowered-IR operations extracted from
//! `kata-program`. Authoring, Starlark compilation, lowering, output-reference
//! checking, subworkflow binding, and verification live in `kata-program`,
//! which re-exports every item from this module so downstream consumer paths
//! resolve unchanged.

mod bound_children;
pub mod execution_class;
pub mod expansion;
pub mod hashing;
pub mod input_wait;
pub mod operation_lowering;
pub mod output_closure;
pub mod preflight;
pub mod select;
pub mod types;
mod work_head;

pub use bound_children::MAX_SUBWORKFLOW_DEPTH;
pub use execution_class::*;
pub use hashing::rederive_program_hash;
pub use operation_lowering::*;
pub use output_closure::*;
pub use preflight::*;
pub use types::*;
pub use work_head::{
    WORK_HEAD_COORDINATE_AMBIGUOUS, expansion_member_work_coordinate, expansion_settle_head,
    expansion_work_head_coordinate, work_head_coordinate,
};

pub(in crate::execution_program) use hashing::{prompt_template_hash, stage_contract_hash};
