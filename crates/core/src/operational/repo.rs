//! The typed [`OperationalDb`] transaction surface — real, atomic
//! implementations against the operational tables.
//!
//! # Invariant
//!
//! Each method commits a coherent set of authoritative facts in ONE writer
//! transaction: a fact plus the immutable transition that records it plus the
//! projection fold. A caller never sees a raw `Connection`; the only way to
//! write is through these methods.
//!
//! # Failure mode
//!
//! Every method routes through [`OperationalDb::in_writer_txn`], so a mid-method
//! failure (including the test-armed pre-commit fault) rolls the whole
//! transaction back: no partial fact, and — because the transition sequence is
//! reserved inside the transaction — no sequence hole.
//!
//! # Enforcement
//!
//! Re-presenting an existing durable fact never silently drops or overwrites it:
//! every upsert is CONVERGE-OR-REFUSE. An identical re-presentation is an
//! idempotent typed outcome ([`SubmitOutcome::AlreadySubmitted`],
//! [`InstallOutcome::AlreadyInstalled`], [`ClaimOutcome::AlreadyRecorded`],
//! [`EventAcceptance::IdempotentAck`]); a DIFFERENT value for the same identity is
//! a typed refusal.

#[cfg(doc)]
use super::{ClaimOutcome, EventAcceptance, InstallOutcome, OperationalDb, SubmitOutcome};

mod attempts;
mod cas_roots;
mod dispatch;
mod events;
mod executions;
mod placement;
mod schedules;
mod transitions;
mod undispatched;

pub use attempts::APPROVAL_GATE_ALREADY_LIVE;
pub(super) use attempts::next_attempt_ordinal;
pub use cas_roots::StoredCasRoot;
pub(super) use cas_roots::{release_cas_root, upsert_cas_root};
// Doc-only: `operational`'s own docs name this refusal by its `repo::` path.
#[cfg(doc)]
pub(super) use dispatch::refuse_start_after_terminal_intent_in_tx;
pub(super) use dispatch::{
    ClaimedDispatch, ClaimedDispatchDecision, dispatch_claimed_attempt_in_tx,
};
pub(super) use events::{
    advance_inbox_watermark, dedupe_accepted_event, inbox_watermark, promote_event_slot,
    stored_event_digest,
};
pub use executions::{
    ExecutionPauseOutcome, ExecutionPauseRow, ExecutionResumeOutcome, ExecutionSubmissionPrincipal,
};
pub(super) use executions::{dynamic_child_in_tx, latch_terminal_intent_in_tx, read_lifecycle};
pub(super) use placement::{normalize_placement, require_placement_for_state};
pub use transitions::StartOverdue;
pub(super) use transitions::{main_side_payload, record_main_side_transition_in_tx};

#[cfg(test)]
mod start_overdue_plan_tests;
