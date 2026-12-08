//! Placement and per-state field requirements every attempt writer enforces.

use kata_types::error::{KataError, KataResult};
use ulid::Ulid;

#[cfg(doc)]
use crate::operational::OperationalDb;
use crate::operational::{
    AttemptCustody, AttemptExecutor, AttemptLifecycle, CHARGE_BEARING_ATTEMPT_STATES,
    COMPLETION_BEARING_ATTEMPT_STATES, TERMINAL_CHARGE_REQUIRED, UNATTRIBUTED_WORKER,
    WORKER_ATTRIBUTED_ATTEMPT_STATES,
};

/// A placement, normalized: an all-whitespace or empty worker id is NOT a worker,
/// and is stored as `NULL` rather than as a string that reads like an attribution.
/// The RESERVED [`UNATTRIBUTED_WORKER`] name is refused outright.
///
/// The alternative — storing `""` — would satisfy every NOT-NULL-shaped check
/// while producing `Dispatched { worker_id: "" }` on the wire, which is the
/// fabricated wire fact the delivery mapping refuses to invent. Collapsing it to
/// `None` here means the refusal fires at the WRITER, where the caller that has
/// the real value is still on the stack.
///
/// # Invariant
///
/// THE SINGLE CHOKEPOINT FOR EVERY VALUE THAT REACHES `attempts.worker_id`. Four
/// live doors funnel their placement through
/// this one function ([`OperationalDb::claim_attempt`],
/// [`OperationalDb::record_main_side_transition`],
/// [`OperationalDb::dispatch_claimed_attempt`], [`OperationalDb::dispatch_attempt`]),
/// enforcing placement identity on every current writer, not only at admission.
///
/// It screens STORED values as well as CALLER-SUPPLIED ones.
/// [`OperationalDb::record_main_side_transition`] binds the column to the placement
/// the commit LEAVES, which for a transition carrying no placement is the STORED
/// column read back; written back un-normalized, a sentinel row would propagate
/// through advance after advance and reach the wire as
/// `Completed { worker_id: "unknown" }`. A funnel that only screens the argument is
/// not a funnel for the column, so the read-back passes through here too and meets
/// the same refusal.
///
/// # Why the reserved name is an Err and the empty string is a `None`
///
/// They are different mistakes. `""` is a caller that has no placement and said so
/// badly, and the plane has a correct representation for "no placement" — so it is
/// normalized, and a state that REQUIRES a worker then trips
/// [`require_placement_for_state`] with the more specific diagnosis. The reserved
/// name is a caller that has a placement which is not allowed to exist; collapsing
/// it to `None` would hide an operator-fixable configuration mistake behind a
/// "worker-attributed state with no placement" message that names neither the value
/// nor the fix. See [`UNATTRIBUTED_WORKER`] for why the name is reserved at
/// all — the routing asks a LEXICAL question that is unanswerable while the string
/// can also be a real worker's name.
///
/// # A schema CHECK is the deferred hardening, not the enforcement
///
/// `attempts.worker_id TEXT` carries no CHECK, and adding one would need a schema
/// version. The chokepoint is where the refusal can NAME the value and the fix, so
/// it is where the rule lives; a CHECK would be a redundant backstop against a
/// writer that hand-rolls SQL, and is worth taking when a version is next allocated.
pub(in crate::operational) fn normalize_placement(
    worker_id: Option<&str>,
) -> KataResult<Option<String>> {
    let placement = worker_id.map(str::trim).filter(|worker| !worker.is_empty());
    if placement.is_some_and(kata_types::identity::worker_name_is_reserved) {
        return Err(KataError::Validation(format!(
            "operational.db refuses the placement `{UNATTRIBUTED_WORKER}`: that name is \
             RESERVED and no worker may have it. It is the spelling of \"no worker\", so \
             storing it as a placement produces `Completed {{ worker_id: \"{UNATTRIBUTED_WORKER}\" }}` on \
             the wire — a fabricated attribution indistinguishable from a real one, for work no \
             worker ever ran. The fix depends on where it came from: a worker configured with \
             that name (rename its `worker_id` in the worker config), a caller with no \
             placement (pass none for work no worker holds), or a stored `attempts.worker_id` \
             (no kata writer stores it, so the row was edited outside kata)."
        )));
    }
    Ok(placement.map(str::to_string))
}

/// Refuse an attempt whose recorded lifecycle state NAMES a worker but whose
/// durable row would hold none.
///
/// # Invariant
///
/// PLACEMENT IS RECORDED BY THE TRANSACTION THAT ASSERTS IT. A `dispatched` /
/// `running` / `completed` transition with no placement produces an unbuildable
/// delivery envelope — safe, but useless, because by the time the delivery plane
/// refuses the fact is gone. The check lives here so the incoherent pair is
/// unwritable rather than merely undeliverable.
///
/// # EXECUTOR-CONDITIONAL
///
/// The rule above is the WORKER attempt's, unchanged, plus one refusal: a worker attempt
/// may not enter a main-resolved wait (`awaiting_timer` / `awaiting_input`), which no
/// worker path can resolve. A MAIN attempt's rule is different in kind, not degree: it
/// names NO worker at all, so any placement is refused, and it may enter `completed`
/// WITHOUT one — its completion is a committed fact, not a worker's report. What it may
/// never enter is a HELD state (`dispatched`, `running`, `resumed`, `stalled`), which
/// asserts an executor holds it under a lease.
pub(in crate::operational) fn require_placement_for_state(
    attempt_id: Ulid,
    executor: AttemptExecutor,
    state: &str,
    worker_id: Option<&str>,
) -> KataResult<()> {
    let lifecycle = AttemptLifecycle::from_state(state);
    match executor {
        AttemptExecutor::Worker => {
            if lifecycle.is_some_and(AttemptLifecycle::is_main_resolved_wait) {
                return Err(KataError::Validation(format!(
                    "operational.db refuses to record WORKER attempt {attempt_id} in `{state}`: \
                     that is a main-resolved wait, which only an `executor = 'main'` attempt \
                     enters"
                )));
            }
            if worker_id.is_some() || !WORKER_ATTRIBUTED_ATTEMPT_STATES.contains(&state) {
                return Ok(());
            }
            Err(KataError::Validation(format!(
                "operational.db refuses to record attempt {attempt_id} in the worker-attributed \
                 state `{state}` with no placement: the state asserts a worker holds the \
                 attempt, so the row must say WHICH worker. Supply the placement, or record a \
                 state that does not name one."
            )))
        }
        AttemptExecutor::Main => {
            if let Some(worker) = worker_id {
                return Err(KataError::Validation(format!(
                    "operational.db refuses to place MAIN attempt {attempt_id} on worker \
                     `{worker}`: a main-resolved attempt is resolved in the main and no worker \
                     ever holds it"
                )));
            }
            if lifecycle.is_some_and(|state| state.custody() == AttemptCustody::Held) {
                return Err(KataError::Validation(format!(
                    "operational.db refuses to record MAIN attempt {attempt_id} in `{state}`: \
                     that state asserts an executor holds the attempt under a lease, and no \
                     executor ever holds a main-resolved one"
                )));
            }
            Ok(())
        }
    }
}

/// Refuse a CLAIM into a state that asserts a dispatch this door cannot
/// authorize.
///
/// # Invariant
///
/// A CLAIM ESTABLISHES AN ATTEMPT; A DISPATCH ESTABLISHES A DELIVERY, and only a
/// transaction that issues the durable command may record a state that says one
/// happened. [`OperationalDb::claim_attempt`] takes no command argument and its
/// own contract is "No command", so a claim straight into
/// `dispatched` / `running` / `completed` would record a worker-attributed
/// transition with no dispatch authority behind it.
///
/// # Why this is not a new rule
///
/// [`OperationalDb::dispatch_claimed_attempt`] already states it — "a `dispatched`
/// TRANSITION AND ITS COMMAND ARE ONE TRANSACTION" — and taking the command as a
/// REQUIRED argument made a commandless dispatch unwritable *from that door*. This
/// is the same rule applied to the claim door.
///
/// # Ordering, and why it is last
///
/// After [`normalize_placement`] and [`require_placement_for_state`], so a claim
/// that ALSO names the reserved worker or names no worker at all still reports
/// those more specific diagnoses. The three questions are independent — which
/// worker, whether one is named, and whether a dispatch happened — and answering
/// the newest one first would hide the two that name an operator-fixable value.
pub(super) fn refuse_a_claim_that_asserts_a_dispatch(
    attempt_id: Ulid,
    state: &str,
) -> KataResult<()> {
    if !WORKER_ATTRIBUTED_ATTEMPT_STATES.contains(&state) {
        return Ok(());
    }
    Err(KataError::Validation(format!(
        "operational.db refuses to CLAIM attempt {attempt_id} in the worker-attributed state \
         `{state}`: that state asserts a worker holds the attempt because a dispatch placed it \
         there, and a claim issues no dispatch command — so the row would carry a dispatch \
         nothing authorized. Claim at a state that \
         asserts no dispatch (`pending`), then dispatch through `dispatch_claimed_attempt`; or \
         claim and dispatch together through `dispatch_attempt`. Both take the command as a \
         required argument."
    )))
}

/// Refuse an attempt whose recorded lifecycle state asserts the work FINISHED but
/// whose transition would carry no output.
///
/// # Invariant
///
/// THE OUTPUT IS RECORDED BY THE TRANSACTION THAT ASSERTS COMPLETION. The
/// symmetric twin of [`require_placement_for_state`], and it exists for the same
/// reason: `WorkflowRunner::apply_event` returns `Err` outright on a `Completed`
/// event with no output. A completion recorded without one is not a lossy record but an UNFOLDABLE one,
/// and unlike the placement there is no column a later reader could fall back to
/// — `attempts` holds no output at all. The check lives here so the incoherent
/// pair is unwritable rather than merely unfoldable a resume later.
///
/// It is checked AFTER the placement rule so a bare advance into `completed` on
/// an unplaced attempt still reports the placement refusal, which is the more
/// specific diagnosis and the one that guard's own test names.
pub(super) fn require_output_for_state(
    attempt_id: Ulid,
    state: &str,
    output: Option<&serde_json::Value>,
) -> KataResult<()> {
    if output.is_some() || !COMPLETION_BEARING_ATTEMPT_STATES.contains(&state) {
        return Ok(());
    }
    Err(KataError::Validation(format!(
        "operational.db refuses to record attempt {attempt_id} in the completion state `{state}` \
         with no output: the runner's fold returns Err on a Completed frame that carries none, so \
         the transition must say WHAT the attempt produced. Use `complete_attempt`, or record a \
         state that does not assert the work finished."
    )))
}

/// Refuse a FAILURE-CLASS terminal ([`CHARGE_BEARING_ATTEMPT_STATES`]) of an attempt
/// whose dispatch is recorded when it carries no `terminal_charge` —
/// [`TERMINAL_CHARGE_REQUIRED`].
///
/// The refused set, exactly: `failed`, `cancelled` or `orphaned`, on an attempt whose
/// row records a dispatch (`dispatched_at_ms`), with no charge or an EMPTY one (`{}`,
/// [`kata_types::metering::TerminalCharge::is_empty`] — no usage and no child summary,
/// which every cost reader would sum as a known `0`). A main-resolved attempt records
/// no dispatch (the `attempts` CHECK), nor does a claim settled before its dispatch or
/// a rejected approval gate, so none of those owes one; a charge-bearing transition
/// whose charge states a fact is never refused.
pub(super) fn require_charge_for_state(
    attempt_id: Ulid,
    state: &str,
    dispatched: bool,
    charge: Option<&kata_types::metering::TerminalCharge>,
) -> KataResult<()> {
    let states_a_charge = charge.is_some_and(|charge| !charge.is_empty());
    if states_a_charge || !dispatched || !CHARGE_BEARING_ATTEMPT_STATES.contains(&state) {
        return Ok(());
    }
    Err(KataError::Validation(format!(
        "{TERMINAL_CHARGE_REQUIRED}: operational.db refuses to record attempt {attempt_id} \
         `{state}` with no terminal charge (or an empty one): its dispatch is recorded, so its \
         process may have run and its agent turn may have been issued, and the terminal must \
         state what that spent — the reported usage, `Unavailable` when it is unknown, or the \
         authoritative 0 of a process that provably billed nothing."
    )))
}
