//! Deterministic workflow- and stage-scoped cost/token/time budget enforcement
//! and walk-away halt logic for the sans-IO DAG stepper.
//!
//! Mirrors `crates/workflow/src/runner/budget.rs` and `crates/types/src/bound.rs`
//! using [`kata_program_ir::loops::envelope_unmetered_cost`] and
//! [`kata_types::metering`], failing closed whenever cost or token metering is
//! unavailable under a hard ceiling.

use kata_program_ir::execution_program::ExecutionProgram;
use kata_program_ir::loops::envelope_unmetered_cost;
use kata_types::bound::Bound;
use kata_types::budget::BudgetPolicy;
use kata_types::metering::{
    METERING_UNAVAILABLE_REASON_PREFIX, TOKEN_METERING_UNAVAILABLE_REASON_PREFIX,
    envelope_cost_micro_usd, envelope_tokens,
};
use kata_types::workflow::StageId;
use smol_str::SmolStr;

use crate::stepper::state::{BudgetRuntimeState, StepEffect};

/// Budget crossing scope (`workflow` or `stage:<id>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BudgetScope {
    Workflow,
    Stage(StageId),
}

impl BudgetScope {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Workflow => "workflow".to_owned(),
            Self::Stage(id) => format!("stage:{}", id.0.as_str()),
        }
    }
}

/// Walk-away halt triggered by a `BudgetPolicy::Halt`, a workflow [`Bound`], or
/// fail-closed unavailable metering under a hard ceiling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalkAwayTrip {
    pub synthetic_stage: SmolStr,
    pub bound_kind: String,
    pub reason: String,
}

/// Record one stage charge envelope into `state`, check per-stage and workflow
/// `BudgetPolicy` (emitting debounced `RecordBudgetWarn` effects for `Warn`
/// policies), and check workflow `bounds` (`Cost`, `Tokens`, `Time`).
///
/// Per-stage policy takes priority over workflow policy; unknown cost or tokens
/// fail closed under any hard cost/token policy or bound.
pub fn record_stage_charge(
    program: &ExecutionProgram,
    state: &mut BudgetRuntimeState,
    base_stage_id: &StageId,
    runtime_stage: &str,
    charge_envelope: &serde_json::Value,
    execution_started_at_ms: Option<u64>,
    now_ms: u64,
) -> (Vec<StepEffect>, Option<WalkAwayTrip>) {
    let mut effects = Vec::new();

    let stage_cost = envelope_cost_micro_usd(charge_envelope);
    let unmetered_cost = envelope_unmetered_cost(runtime_stage, charge_envelope);
    let tokens_obs = envelope_tokens(runtime_stage, charge_envelope);

    state.workflow_micro_usd = state.workflow_micro_usd.saturating_add(stage_cost);
    state.workflow_tokens = state.workflow_tokens.saturating_add(tokens_obs.known);
    if state.cost_unknown_stage.is_none()
        && let Some(ref u) = unmetered_cost
    {
        state.cost_unknown_stage = Some(u.stage.clone());
    }
    if state.tokens_unknown_stage.is_none()
        && let Some(ref u) = tokens_obs.unknown
    {
        state.tokens_unknown_stage = Some(u.stage.clone());
    }

    let stage_running = {
        let entry = state
            .stage_micro_usd
            .entry(base_stage_id.0.clone())
            .or_insert(0);
        *entry = entry.saturating_add(stage_cost);
        *entry
    };

    let stage_policy = program
        .stages
        .get(base_stage_id)
        .map_or(BudgetPolicy::Unlimited, |s| s.policies.cost_budget);
    let workflow_policy = program.workflow_budget;

    // 1. Per-stage cost budget (takes precedence over workflow policy).
    if let Some(limit) = stage_policy.limit_micro_usd() {
        if stage_policy.is_halt()
            && let Some(ref u) = unmetered_cost
        {
            let trip = WalkAwayTrip {
                synthetic_stage: SmolStr::new(format!("{runtime_stage}#metering-halt")),
                bound_kind: "metering".to_owned(),
                reason: format!(
                    "{METERING_UNAVAILABLE_REASON_PREFIX}: stage {:?} has hard cost_budget but \
                     recorded unavailable cost (backend={}, model={})",
                    u.stage, u.backend, u.model
                ),
            };
            effects.push(StepEffect::RecordWalkAwayHalt {
                synthetic_stage: trip.synthetic_stage.clone(),
                bound_kind: trip.bound_kind.clone(),
                reason: trip.reason.clone(),
            });
            return (effects, Some(trip));
        }
        if stage_running > limit {
            let scope = BudgetScope::Stage(base_stage_id.clone());
            if stage_policy.is_halt() {
                let trip = WalkAwayTrip {
                    synthetic_stage: SmolStr::new(format!("{runtime_stage}#budget-halt")),
                    bound_kind: "stage_cost_budget".to_owned(),
                    reason: format!(
                        "budget_exceeded: {} reached {stage_running} micro-USD \
                         (limit: {limit} micro-USD); failed at stage {:?}",
                        scope.label(),
                        base_stage_id.0.as_str()
                    ),
                };
                effects.push(StepEffect::RecordWalkAwayHalt {
                    synthetic_stage: trip.synthetic_stage.clone(),
                    bound_kind: trip.bound_kind.clone(),
                    reason: trip.reason.clone(),
                });
                return (effects, Some(trip));
            }
            if state.stage_warn_emitted.insert(base_stage_id.0.clone()) {
                effects.push(StepEffect::RecordBudgetWarn {
                    scope: scope.label(),
                    observed_micro_usd: stage_running,
                    limit_micro_usd: limit,
                });
            }
        }
    }

    // 2. Workflow-level cost budget.
    if let Some(limit) = workflow_policy.limit_micro_usd() {
        if workflow_policy.is_halt()
            && let Some(ref unknown_stage) = state.cost_unknown_stage
        {
            let trip = WalkAwayTrip {
                synthetic_stage: SmolStr::new(format!("{runtime_stage}#metering-halt")),
                bound_kind: "metering".to_owned(),
                reason: format!(
                    "{METERING_UNAVAILABLE_REASON_PREFIX}: workflow cost_budget unenforceable \
                     because stage {unknown_stage:?} recorded no measurable cost"
                ),
            };
            effects.push(StepEffect::RecordWalkAwayHalt {
                synthetic_stage: trip.synthetic_stage.clone(),
                bound_kind: trip.bound_kind.clone(),
                reason: trip.reason.clone(),
            });
            return (effects, Some(trip));
        }
        if state.workflow_micro_usd > limit {
            let scope = BudgetScope::Workflow;
            if workflow_policy.is_halt() {
                let trip = WalkAwayTrip {
                    synthetic_stage: SmolStr::new(format!("{runtime_stage}#budget-halt")),
                    bound_kind: "workflow_cost_budget".to_owned(),
                    reason: format!(
                        "budget_exceeded: {} reached {} micro-USD \
                         (limit: {limit} micro-USD); failed at stage {:?}",
                        scope.label(),
                        state.workflow_micro_usd,
                        base_stage_id.0.as_str()
                    ),
                };
                effects.push(StepEffect::RecordWalkAwayHalt {
                    synthetic_stage: trip.synthetic_stage.clone(),
                    bound_kind: trip.bound_kind.clone(),
                    reason: trip.reason.clone(),
                });
                return (effects, Some(trip));
            }
            if !state.workflow_warn_emitted {
                state.workflow_warn_emitted = true;
                effects.push(StepEffect::RecordBudgetWarn {
                    scope: scope.label(),
                    observed_micro_usd: state.workflow_micro_usd,
                    limit_micro_usd: limit,
                });
            }
        }
    }

    // 3. Composable workflow-scope walk-away bounds (Time / Cost / Tokens).
    for bound in &program.bounds {
        match *bound {
            Bound::Time { ms } => {
                if let Some(started) = execution_started_at_ms {
                    let elapsed = now_ms.saturating_sub(started);
                    if elapsed > ms {
                        let trip = WalkAwayTrip {
                            synthetic_stage: SmolStr::new(format!(
                                "{runtime_stage}#bound-halt-time"
                            )),
                            bound_kind: "time".to_owned(),
                            reason: format!(
                                "bound_exceeded: workflow time bound exceeded: {elapsed} > {ms} ms \
                                 at stage {:?}",
                                base_stage_id.0.as_str()
                            ),
                        };
                        effects.push(StepEffect::RecordWalkAwayHalt {
                            synthetic_stage: trip.synthetic_stage.clone(),
                            bound_kind: trip.bound_kind.clone(),
                            reason: trip.reason.clone(),
                        });
                        return (effects, Some(trip));
                    }
                }
            }
            Bound::Cost { micro_usd } => {
                if let Some(ref unknown_stage) = state.cost_unknown_stage {
                    let trip = WalkAwayTrip {
                        synthetic_stage: SmolStr::new(format!("{runtime_stage}#metering-halt")),
                        bound_kind: "cost".to_owned(),
                        reason: format!(
                            "{METERING_UNAVAILABLE_REASON_PREFIX}: workflow cost bound \
                             unenforceable because stage {unknown_stage:?} recorded no measurable \
                             cost"
                        ),
                    };
                    effects.push(StepEffect::RecordWalkAwayHalt {
                        synthetic_stage: trip.synthetic_stage.clone(),
                        bound_kind: trip.bound_kind.clone(),
                        reason: trip.reason.clone(),
                    });
                    return (effects, Some(trip));
                }
                if state.workflow_micro_usd > micro_usd {
                    let trip = WalkAwayTrip {
                        synthetic_stage: SmolStr::new(format!("{runtime_stage}#bound-halt-cost")),
                        bound_kind: "cost".to_owned(),
                        reason: format!(
                            "bound_exceeded: workflow cost bound exceeded: {} > {micro_usd} \
                             micro-USD at stage {:?}",
                            state.workflow_micro_usd,
                            base_stage_id.0.as_str()
                        ),
                    };
                    effects.push(StepEffect::RecordWalkAwayHalt {
                        synthetic_stage: trip.synthetic_stage.clone(),
                        bound_kind: trip.bound_kind.clone(),
                        reason: trip.reason.clone(),
                    });
                    return (effects, Some(trip));
                }
            }
            Bound::Tokens { tokens } => {
                if let Some(ref unknown_stage) = state.tokens_unknown_stage {
                    let trip = WalkAwayTrip {
                        synthetic_stage: SmolStr::new(format!("{runtime_stage}#metering-halt")),
                        bound_kind: "tokens".to_owned(),
                        reason: format!(
                            "{TOKEN_METERING_UNAVAILABLE_REASON_PREFIX}: workflow token bound \
                             unenforceable because stage {unknown_stage:?} recorded no token count"
                        ),
                    };
                    effects.push(StepEffect::RecordWalkAwayHalt {
                        synthetic_stage: trip.synthetic_stage.clone(),
                        bound_kind: trip.bound_kind.clone(),
                        reason: trip.reason.clone(),
                    });
                    return (effects, Some(trip));
                }
                if state.workflow_tokens > tokens {
                    let trip = WalkAwayTrip {
                        synthetic_stage: SmolStr::new(format!("{runtime_stage}#bound-halt-tokens")),
                        bound_kind: "tokens".to_owned(),
                        reason: format!(
                            "bound_exceeded: workflow token bound exceeded: {} > {tokens} tokens \
                             at stage {:?}",
                            state.workflow_tokens,
                            base_stage_id.0.as_str()
                        ),
                    };
                    effects.push(StepEffect::RecordWalkAwayHalt {
                        synthetic_stage: trip.synthetic_stage.clone(),
                        bound_kind: trip.bound_kind.clone(),
                        reason: trip.reason.clone(),
                    });
                    return (effects, Some(trip));
                }
            }
        }
    }

    (effects, None)
}
