//! Shared sans-IO control-plane core (ADR 0009 Part 2).
//!
//! Compiles identically to native Linux (`x86_64-unknown-linux-gnu`) and
//! `wasm32-wasip1` with zero `unsafe`, zero ambient wall-clock reads, zero
//! ambient RNG, zero environment reads, and zero network or filesystem I/O.
//! Every command passes explicit `now_ms`, `now_boottime_ns`, and `rng_hex`
//! through [`protocol::dispatch`].

#![forbid(unsafe_code)]

pub mod auth;
pub mod capsule;
pub mod cron;
pub mod dag;
pub mod escrow;
pub mod node;
pub mod placement;
pub mod protocol;
pub mod schema;
pub mod stepper;
pub mod tunnel;

pub use kata_program_ir;
pub use protocol::{ControlCoreCommand, ControlCoreResponse, dispatch};
