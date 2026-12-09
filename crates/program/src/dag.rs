//! DAG construction, cycle detection, and topological ordering.
//!
//! Pure implementation lives in [`kata_program_ir::dag`]; re-exported here so
//! downstream consumer paths (`kata_program::dag::*`) resolve unchanged.

pub use kata_program_ir::dag::*;
