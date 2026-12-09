//! `kata-program-ir` — pure, WASM-clean lowered execution-program IR.
//!
//! Holds the lowered, serializable, content-hashed [`execution_program`] IR,
//! its deterministic hashing and hash re-derivation, typed operation lowering,
//! branch selection, bounded expansion / input-wait records, `/work` head
//! coordinate resolution, pre-dispatch preflight guards, output-closure checks,
//! invocation-plan preview types, pure capsule rules, deterministic DAG
//! topological sorting, review-loop helpers, and runtime `minijinja` template
//! rendering with fuel metering.
//!
//! Strictly free of Starlark authoring, filesystem/library resolution,
//! `allocative`, `dashmap`, `regex`, `anyhow`, `tracing`, `sha2`, `build.rs`,
//! and `unsafe` code so it compiles identically for native Linux and
//! `wasm32-wasip1`.

#![forbid(unsafe_code)]

pub mod capsule_rules;
pub mod dag;
pub mod execution_program;
pub mod invocation_plan;
pub mod loops;
pub mod template;
