//! Re-exports of [`kata_program_ir::execution_program::execution_class`] plus
//! the Starlark-backed execution-class derivation tests pinned by the
//! protected-property ledger.

pub use kata_program_ir::execution_program::execution_class::*;

#[cfg(test)]
#[path = "execution_class_tests.rs"]
mod tests;
