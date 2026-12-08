//! The bounds a capsule carries and the node ceilings they are checked against.

use serde::{Deserialize, Serialize};

/// The captured-output ceiling a capsule budget carries.
///
/// 64 MiB. A `CapsuleId`-committed constant, not an env-overridable knob: an
/// environment variable must never be able to rotate a `CapsuleId`, so this
/// ceiling is one the capsule assembler and the worker both read out of this
/// crate rather than out of process state.
///
/// It is the default for a capsule's `output_bytes` budget (a stage's own
/// `output_bytes=` replaces it), and the budget is enforced COMBINED over stdout
/// and stderr: the worker hands it to the provider as
/// `kata_provider_protocol::CaptureSpec::limit_bytes`, and the provider kills a
/// capsule whose spooled capture exceeds it and reports `capture_exceeded`.
pub const CAPSULE_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;

/// The RESULT-TREE byte ceiling a capsule budget carries.
///
/// 64 MiB, the same order as [`CAPSULE_OUTPUT_BYTES`] and a SEPARATE constant
/// because the two bound different things: `output_bytes` bounds the captured
/// STREAM (stdout/stderr), this bounds the total size of the `/out` tree the worker
/// publishes and main adopts as the occurrence's result. A stage that writes
/// nothing to its terminal and 4 GiB to `/out` is inside one bound and outside the
/// other.
pub const CAPSULE_RESULT_BYTES: u64 = 64 * 1024 * 1024;

/// The RESULT-TREE entry ceiling a capsule budget carries.
///
/// TWO result bounds and not one, which is a decision rather than an oversight: a
/// byte ceiling alone admits ten million empty files, and an entry ceiling alone
/// admits one file of any size. Each of those is a distinct cost on the adopting
/// side — the entry count is a per-member `get_verified` and a per-member
/// `artifacts` reachability walk, the byte count is one read — so neither bound
/// implies the other and a single field would have to be a claim wider than its
/// mechanism for one of them.
pub const CAPSULE_RESULT_ENTRIES: u32 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleBudgets {
    pub wall_time_ms: u64,
    /// The COMBINED capture bound — `stdout`+`stderr` TOGETHER. Enforced by the
    /// provider against its spool (provider protocol v6's
    /// [`kata_provider_protocol::CaptureSpec::limit_bytes`]): a stage whose two
    /// spool files pass it is KILLED and reported `capture_exceeded`. Folded
    /// into the capsule id, so a pack that promises a bigger capture runs a
    /// different capsule.
    pub output_bytes: u64,
    pub memory_bytes: u64,
    pub process_count: u32,
    /// Total bytes the published RESULT TREE may carry. See
    /// [`CAPSULE_RESULT_BYTES`].
    pub result_bytes: u64,
    /// Entries the published RESULT TREE may carry. See
    /// [`CAPSULE_RESULT_ENTRIES`].
    pub result_entries: u32,
    /// Total bytes the `/work` DELTA — what the stage changed, added or removed
    /// relative to its input tree — may carry. CARRIED since contract v7 and
    /// hashed; enforced at delta publish (worker) and again at adoption (main).
    /// See [`CAPSULE_WORK_DELTA_BYTES`].
    #[serde(default = "default_work_delta_bytes")]
    pub work_delta_bytes: u64,
    /// Entry count of the `/work` delta, carried, hashed and enforced the same
    /// way. See [`CAPSULE_WORK_DELTA_ENTRIES`].
    #[serde(default = "default_work_delta_entries")]
    pub work_delta_entries: u32,
}

/// The `/work`-delta byte ceiling a capsule budget carries — contract v7. 64
/// MiB, the same order as [`CAPSULE_RESULT_BYTES`]: a delta is output data and
/// scales like one.
pub const CAPSULE_WORK_DELTA_BYTES: u64 = 64 * 1024 * 1024;

/// The `/work`-delta ENTRY ceiling — contract v7. 10_000, the
/// [`CAPSULE_RESULT_ENTRIES`] order: entries are the per-member cost, not the
/// bytes.
pub const CAPSULE_WORK_DELTA_ENTRIES: u32 = 10_000;

/// The highest `output_bytes=` an author may give one stage on this node —
/// `[node] output_bytes_ceiling` in `kata.toml`, 1 GiB default. A stage is the
/// authoring grain; the ceiling is the operator's answer to it.
pub const NODE_OUTPUT_BYTES_CEILING: u64 = 1 << 30;

/// `[node] work_delta_bytes_ceiling` — 1 GiB.
pub const NODE_WORK_DELTA_BYTES_CEILING: u64 = 1 << 30;

/// `[node] work_delta_entries_ceiling` — 100_000.
pub const NODE_WORK_DELTA_ENTRIES_CEILING: u32 = 100_000;

// `[node] capsule_memory_bytes_ceiling` and
// `[node] capsule_process_count_ceiling` have NO constant of this kind: a
// node either declares the bound or it declares none, and kata never
// invents one — the `Option` fields in `NodeBudgetCeilings` carry that
// verbatim.

pub(super) fn default_work_delta_bytes() -> u64 {
    CAPSULE_WORK_DELTA_BYTES
}

pub(super) fn default_work_delta_entries() -> u32 {
    CAPSULE_WORK_DELTA_ENTRIES
}
