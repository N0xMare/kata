//! Model Gateway spend-slice escrow, per-`gateway_id` generation reconciliation,
//! mark deduplication, and tighten-only `principal:<submitted_by>` spend caps
//! (ADR 0003 §5, ADR 0005 Layer 4, ADR 0009).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Canonical cross-execution principal spend-cap scope identifier.
#[must_use]
pub fn principal_scope_id(submitted_by: &str) -> String {
    format!("principal:{}", submitted_by.trim())
}

/// True iff `scope_id` spans multiple executions (`principal:*`).
#[must_use]
pub fn is_cross_execution_scope(scope_id: &str) -> bool {
    scope_id.starts_with("principal:")
}

/// Lifecycle state of a control-plane gateway slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SliceStatus {
    PendingGrant,
    Open,
    Revoking,
    Unclosed,
    Settled,
    Lost,
}

impl SliceStatus {
    #[must_use]
    pub const fn is_unsettled(self) -> bool {
        matches!(
            self,
            Self::PendingGrant | Self::Open | Self::Revoking | Self::Unclosed
        )
    }
}

/// Scope declaration carried on slice mint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeDecl {
    pub scope_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_limit_micros: Option<u64>,
}

/// Durable budget scope state (`gateway_budget_scopes` row).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetScopeState {
    pub scope_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_limit: Option<u64>,
    pub tokens_escrowed: u64,
    pub tokens_spent: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_limit_micros: Option<u64>,
    pub cost_escrowed_micros: u64,
    pub cost_spent_micros: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_reason: Option<String>,
    pub created_at_ms: u64,
}

/// Durable gateway slice state (`gateway_slices` row).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceState {
    pub slice_id: String,
    pub gateway_id: String,
    pub gateway_generation: u64,
    pub execution_id: String,
    pub attempt_id: String,
    pub node_id: String,
    pub node_incarnation: u64,
    pub status: SliceStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_cost_micros: Option<u64>,
    pub spent_tokens: u64,
    pub spent_cost_micros: u64,
    #[serde(default)]
    pub has_unknown_usage: bool,
    pub scope_ids: Vec<String>,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_at_ms: Option<u64>,
}

/// Adopted mark key `(gateway_id, gateway_generation, mark_seq)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MarkKey {
    pub gateway_id: String,
    pub gateway_generation: u64,
    pub mark_seq: u64,
}

/// One gateway mark reported during slice settlement (`adopted_gateway_marks` row).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayMarkInput {
    pub gateway_id: String,
    pub gateway_generation: u64,
    pub mark_seq: u64,
    pub slice_id: String,
    pub attempt_id: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    pub cost_micros: u64,
    #[serde(default)]
    pub is_unknown: bool,
    pub terminal_kind: String,
}

/// Command input for [`mint_slice`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintSliceCommand {
    pub slice_id: String,
    pub gateway_id: String,
    pub gateway_generation: u64,
    pub execution_id: String,
    pub attempt_id: String,
    pub node_id: String,
    pub node_incarnation: u64,
    #[serde(default)]
    pub scopes: Vec<ScopeDecl>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_spend_cap_micros: Option<u64>,
    pub desired_chunk_tokens: u64,
    pub desired_chunk_cost_micros: u64,
    #[serde(default)]
    pub existing_scopes: Vec<BudgetScopeState>,
    pub now_ms: u64,
}

/// Outcome of [`mint_slice`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum MintSliceDecision {
    Granted {
        slice: Box<SliceState>,
        updated_scopes: Vec<BudgetScopeState>,
    },
    ScopeFrozen {
        scope_id: String,
        reason: String,
    },
    BoundExhausted {
        scope_id: String,
        siblings_hold_escrow: bool,
    },
    Invalid {
        reason: String,
    },
}

/// Command input for [`refill_slice`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefillSliceCommand {
    pub slice: SliceState,
    pub scopes: Vec<BudgetScopeState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_cost_micros: Option<u64>,
}

/// Outcome of [`refill_slice`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RefillSliceDecision {
    Granted {
        added_tokens: Option<u64>,
        added_cost_micros: Option<u64>,
        slice: Box<SliceState>,
        updated_scopes: Vec<BudgetScopeState>,
    },
    Denied {
        code: String,
        reason: String,
    },
}

/// Command input for [`settle_slice`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleSliceCommand {
    pub slice: SliceState,
    pub scopes: Vec<BudgetScopeState>,
    pub marks: Vec<GatewayMarkInput>,
    #[serde(default)]
    pub already_adopted_keys: Vec<MarkKey>,
    pub now_ms: u64,
}

/// Outcome of [`settle_slice`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleSliceDecision {
    pub slice: SliceState,
    pub updated_scopes: Vec<BudgetScopeState>,
    pub newly_adopted_marks: Vec<GatewayMarkInput>,
    pub duplicate_marks_ignored: usize,
    pub unspent_tokens_returned: u64,
    pub unspent_cost_micros_returned: u64,
    pub froze_scopes: bool,
}

/// Command input for [`reconcile_gateway_generation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileGatewayCommand {
    pub gateway_id: String,
    pub observed_generation: u64,
    pub slices: Vec<SliceState>,
    pub scopes: Vec<BudgetScopeState>,
    pub now_ms: u64,
}

/// Outcome of [`reconcile_gateway_generation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileGatewayDecision {
    pub lost_slice_ids: Vec<String>,
    pub frozen_scope_ids: Vec<String>,
    pub updated_slices: Vec<SliceState>,
    pub updated_scopes: Vec<BudgetScopeState>,
}

const fn tighten_min(existing: Option<u64>, incoming: Option<u64>) -> Option<u64> {
    match (existing, incoming) {
        (Some(a), Some(b)) => Some(if a < b { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Upsert a budget scope applying tighten-only `MIN` bounds on conflict.
#[must_use]
pub fn upsert_scope_tighten_only(
    existing: Option<BudgetScopeState>,
    decl: &ScopeDecl,
    execution_id: &str,
    now_ms: u64,
) -> BudgetScopeState {
    let scope_exec = if is_cross_execution_scope(&decl.scope_id) {
        None
    } else {
        Some(execution_id.to_owned())
    };
    match existing {
        Some(mut prev) => {
            prev.token_limit = tighten_min(prev.token_limit, decl.token_limit);
            prev.cost_limit_micros = tighten_min(prev.cost_limit_micros, decl.cost_limit_micros);
            prev
        }
        None => BudgetScopeState {
            scope_id: decl.scope_id.clone(),
            execution_id: scope_exec,
            token_limit: decl.token_limit,
            tokens_escrowed: 0,
            tokens_spent: 0,
            cost_limit_micros: decl.cost_limit_micros,
            cost_escrowed_micros: 0,
            cost_spent_micros: 0,
            frozen_reason: None,
            created_at_ms: now_ms,
        },
    }
}

/// Mint a new spend slice across all enclosing scopes (including tighten-only
/// `principal:<submitted_by>` when `principal_spend_cap_micros` is set).
#[must_use]
pub fn mint_slice(cmd: &MintSliceCommand) -> MintSliceDecision {
    if cmd.slice_id.trim().is_empty()
        || cmd.gateway_id.trim().is_empty()
        || cmd.attempt_id.trim().is_empty()
    {
        return MintSliceDecision::Invalid {
            reason: "slice_id, gateway_id, and attempt_id must be non-empty".to_owned(),
        };
    }

    let mut scope_map: BTreeMap<String, BudgetScopeState> = cmd
        .existing_scopes
        .iter()
        .cloned()
        .map(|s| (s.scope_id.clone(), s))
        .collect();

    let mut decls = cmd.scopes.clone();
    if let (Some(principal), Some(cap)) = (
        cmd.submitted_by
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        cmd.principal_spend_cap_micros,
    ) {
        let pid = principal_scope_id(principal);
        if let Some(existing_decl) = decls.iter_mut().find(|d| d.scope_id == pid) {
            existing_decl.cost_limit_micros =
                tighten_min(existing_decl.cost_limit_micros, Some(cap));
        } else {
            decls.push(ScopeDecl {
                scope_id: pid,
                token_limit: None,
                cost_limit_micros: Some(cap),
            });
        }
    }

    let mut ordered_scope_ids: Vec<String> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    for decl in &decls {
        if decl.scope_id.trim().is_empty() {
            return MintSliceDecision::Invalid {
                reason: "scope_id must be non-empty".to_owned(),
            };
        }
        let prev = scope_map.remove(&decl.scope_id);
        let merged = upsert_scope_tighten_only(prev, decl, &cmd.execution_id, cmd.now_ms);
        scope_map.insert(decl.scope_id.clone(), merged);
        if seen_ids.insert(decl.scope_id.clone()) {
            ordered_scope_ids.push(decl.scope_id.clone());
        }
    }

    let mut any_token_bound = false;
    let mut min_rem_tokens = u64::MAX;
    let mut any_cost_bound = false;
    let mut min_rem_cost = u64::MAX;

    for scope_id in &ordered_scope_ids {
        let scope = &scope_map[scope_id];
        if let Some(ref reason) = scope.frozen_reason {
            return MintSliceDecision::ScopeFrozen {
                scope_id: scope.scope_id.clone(),
                reason: reason.clone(),
            };
        }
        if let Some(lim) = scope.token_limit {
            any_token_bound = true;
            let used = scope.tokens_spent.saturating_add(scope.tokens_escrowed);
            let rem = lim.saturating_sub(used);
            if rem == 0 {
                return MintSliceDecision::BoundExhausted {
                    scope_id: scope.scope_id.clone(),
                    siblings_hold_escrow: scope.tokens_escrowed > 0,
                };
            }
            min_rem_tokens = min_rem_tokens.min(rem);
        }
        if let Some(lim) = scope.cost_limit_micros {
            any_cost_bound = true;
            let used = scope
                .cost_spent_micros
                .saturating_add(scope.cost_escrowed_micros);
            let rem = lim.saturating_sub(used);
            if rem == 0 {
                return MintSliceDecision::BoundExhausted {
                    scope_id: scope.scope_id.clone(),
                    siblings_hold_escrow: scope.cost_escrowed_micros > 0,
                };
            }
            min_rem_cost = min_rem_cost.min(rem);
        }
    }

    let grant_tokens = if any_token_bound {
        Some(min_rem_tokens.min(cmd.desired_chunk_tokens.max(1)))
    } else {
        None
    };
    let grant_cost_micros = if any_cost_bound {
        Some(min_rem_cost.min(cmd.desired_chunk_cost_micros.max(1)))
    } else {
        None
    };

    for scope_id in &ordered_scope_ids {
        if let Some(scope) = scope_map.get_mut(scope_id) {
            if scope.token_limit.is_some()
                && let Some(gt) = grant_tokens
            {
                scope.tokens_escrowed = scope.tokens_escrowed.saturating_add(gt);
            }
            if scope.cost_limit_micros.is_some()
                && let Some(gc) = grant_cost_micros
            {
                scope.cost_escrowed_micros = scope.cost_escrowed_micros.saturating_add(gc);
            }
        }
    }

    let slice = SliceState {
        slice_id: cmd.slice_id.clone(),
        gateway_id: cmd.gateway_id.clone(),
        gateway_generation: cmd.gateway_generation,
        execution_id: cmd.execution_id.clone(),
        attempt_id: cmd.attempt_id.clone(),
        node_id: cmd.node_id.clone(),
        node_incarnation: cmd.node_incarnation,
        status: SliceStatus::Open,
        grant_tokens,
        grant_cost_micros,
        spent_tokens: 0,
        spent_cost_micros: 0,
        has_unknown_usage: false,
        scope_ids: ordered_scope_ids,
        created_at_ms: cmd.now_ms,
        settled_at_ms: None,
    };

    MintSliceDecision::Granted {
        slice: Box::new(slice),
        updated_scopes: scope_map.into_values().collect(),
    }
}

/// Refill an open slice from remaining headroom in every enclosing scope.
#[must_use]
pub fn refill_slice(cmd: &RefillSliceCommand) -> RefillSliceDecision {
    if cmd.slice.status != SliceStatus::Open {
        return RefillSliceDecision::Denied {
            code: "slice_closed".to_owned(),
            reason: format!(
                "slice {} is not open (status={:?})",
                cmd.slice.slice_id, cmd.slice.status
            ),
        };
    }
    if cmd.slice.has_unknown_usage {
        return RefillSliceDecision::Denied {
            code: "scope_frozen".to_owned(),
            reason: format!(
                "slice {} recorded unknown usage; refill refused",
                cmd.slice.slice_id
            ),
        };
    }

    let mut scope_map: BTreeMap<String, BudgetScopeState> = cmd
        .scopes
        .iter()
        .cloned()
        .map(|s| (s.scope_id.clone(), s))
        .collect();

    let mut min_rem_tokens = u64::MAX;
    let mut min_rem_cost = u64::MAX;
    let mut any_tok = false;
    let mut any_cost = false;

    for sid in &cmd.slice.scope_ids {
        let Some(scope) = scope_map.get(sid) else {
            return RefillSliceDecision::Denied {
                code: "scope_missing".to_owned(),
                reason: format!("enclosing scope {sid:?} missing from state"),
            };
        };
        if let Some(ref reason) = scope.frozen_reason {
            return RefillSliceDecision::Denied {
                code: "scope_frozen".to_owned(),
                reason: format!("scope {sid:?} is frozen: {reason}"),
            };
        }
        if let Some(lim) = scope.token_limit {
            any_tok = true;
            let rem = lim.saturating_sub(scope.tokens_spent.saturating_add(scope.tokens_escrowed));
            if rem == 0 {
                return RefillSliceDecision::Denied {
                    code: "bound_exhausted".to_owned(),
                    reason: format!("scope {sid:?} token budget exhausted"),
                };
            }
            min_rem_tokens = min_rem_tokens.min(rem);
        }
        if let Some(lim) = scope.cost_limit_micros {
            any_cost = true;
            let rem = lim.saturating_sub(
                scope
                    .cost_spent_micros
                    .saturating_add(scope.cost_escrowed_micros),
            );
            if rem == 0 {
                return RefillSliceDecision::Denied {
                    code: "bound_exhausted".to_owned(),
                    reason: format!("scope {sid:?} cost budget exhausted"),
                };
            }
            min_rem_cost = min_rem_cost.min(rem);
        }
    }

    let added_tokens = if any_tok && cmd.slice.grant_tokens.is_some() {
        let desired = cmd.requested_tokens.unwrap_or(min_rem_tokens).max(1);
        Some(min_rem_tokens.min(desired))
    } else {
        None
    };
    let added_cost_micros = if any_cost && cmd.slice.grant_cost_micros.is_some() {
        let desired = cmd.requested_cost_micros.unwrap_or(min_rem_cost).max(1);
        Some(min_rem_cost.min(desired))
    } else {
        None
    };

    let mut updated_slice = cmd.slice.clone();
    if let (Some(cur), Some(add)) = (updated_slice.grant_tokens, added_tokens) {
        updated_slice.grant_tokens = Some(cur.saturating_add(add));
    }
    if let (Some(cur), Some(add)) = (updated_slice.grant_cost_micros, added_cost_micros) {
        updated_slice.grant_cost_micros = Some(cur.saturating_add(add));
    }

    for sid in &updated_slice.scope_ids {
        if let Some(scope) = scope_map.get_mut(sid) {
            if scope.token_limit.is_some()
                && let Some(add) = added_tokens
            {
                scope.tokens_escrowed = scope.tokens_escrowed.saturating_add(add);
            }
            if scope.cost_limit_micros.is_some()
                && let Some(add) = added_cost_micros
            {
                scope.cost_escrowed_micros = scope.cost_escrowed_micros.saturating_add(add);
            }
        }
    }

    RefillSliceDecision::Granted {
        added_tokens,
        added_cost_micros,
        slice: Box::new(updated_slice),
        updated_scopes: scope_map.into_values().collect(),
    }
}

/// Settle a slice against gateway marks with strict `(gateway_id, gateway_generation, mark_seq)`
/// deduplication, unspent escrow return, and fail-closed unknown-usage scope freezing.
#[must_use]
pub fn settle_slice(cmd: &SettleSliceCommand) -> SettleSliceDecision {
    let mut slice = cmd.slice.clone();
    let mut scope_map: BTreeMap<String, BudgetScopeState> = cmd
        .scopes
        .iter()
        .cloned()
        .map(|s| (s.scope_id.clone(), s))
        .collect();
    let mut adopted_keys: BTreeSet<MarkKey> = cmd.already_adopted_keys.iter().cloned().collect();

    let mut newly_adopted = Vec::new();
    let mut duplicate_count = 0usize;
    let mut delta_tokens: u64 = 0;
    let mut delta_cost: u64 = 0;
    let mut unknown_hit = slice.has_unknown_usage;

    for mark in &cmd.marks {
        if mark.slice_id != slice.slice_id || mark.gateway_id != slice.gateway_id {
            continue;
        }
        if slice.gateway_generation > 0 && mark.gateway_generation != slice.gateway_generation {
            unknown_hit = true;
            continue;
        }
        let key = MarkKey {
            gateway_id: mark.gateway_id.clone(),
            gateway_generation: mark.gateway_generation,
            mark_seq: mark.mark_seq,
        };
        if !adopted_keys.insert(key) {
            duplicate_count = duplicate_count.saturating_add(1);
            continue;
        }
        let mark_tokens = mark.input_tokens.saturating_add(mark.output_tokens);
        delta_tokens = delta_tokens.saturating_add(mark_tokens);
        delta_cost = delta_cost.saturating_add(mark.cost_micros);
        if mark.is_unknown || mark.terminal_kind == "unknown" {
            unknown_hit = true;
        }
        newly_adopted.push(mark.clone());
    }

    let was_unsettled = slice.status.is_unsettled();
    slice.spent_tokens = slice.spent_tokens.saturating_add(delta_tokens);
    slice.spent_cost_micros = slice.spent_cost_micros.saturating_add(delta_cost);
    slice.has_unknown_usage = unknown_hit;
    slice.status = SliceStatus::Settled;
    slice.settled_at_ms = Some(slice.settled_at_ms.unwrap_or(cmd.now_ms));

    let released_escrow_tokens = if was_unsettled {
        slice.grant_tokens.unwrap_or(0)
    } else {
        0
    };
    let released_escrow_cost = if was_unsettled {
        slice.grant_cost_micros.unwrap_or(0)
    } else {
        0
    };
    let unspent_tokens_returned = released_escrow_tokens.saturating_sub(slice.spent_tokens);
    let unspent_cost_micros_returned = released_escrow_cost.saturating_sub(slice.spent_cost_micros);

    let mut froze_scopes = false;
    for sid in &slice.scope_ids {
        if let Some(scope) = scope_map.get_mut(sid) {
            if scope.token_limit.is_some() {
                scope.tokens_escrowed =
                    scope.tokens_escrowed.saturating_sub(released_escrow_tokens);
                scope.tokens_spent = scope.tokens_spent.saturating_add(delta_tokens);
            }
            if scope.cost_limit_micros.is_some() {
                scope.cost_escrowed_micros = scope
                    .cost_escrowed_micros
                    .saturating_sub(released_escrow_cost);
                scope.cost_spent_micros = scope.cost_spent_micros.saturating_add(delta_cost);
            }
            if unknown_hit && scope.frozen_reason.is_none() {
                scope.frozen_reason =
                    Some(format!("unknown_usage_mark on slice {}", slice.slice_id));
                froze_scopes = true;
            }
        }
    }

    SettleSliceDecision {
        slice,
        updated_scopes: scope_map.into_values().collect(),
        newly_adopted_marks: newly_adopted,
        duplicate_marks_ignored: duplicate_count,
        unspent_tokens_returned,
        unspent_cost_micros_returned,
        froze_scopes,
    }
}

/// Reconcile a single `gateway_id` against `observed_generation` (`SliceBudget.tla::GwLoseData`).
///
/// Marks stale unsettled slices on THAT `gateway_id` `Lost` with `has_unknown_usage = true`
/// and permanently freezes their enclosing scopes, leaving every other `gateway_id` untouched.
#[must_use]
pub fn reconcile_gateway_generation(cmd: &ReconcileGatewayCommand) -> ReconcileGatewayDecision {
    let mut scope_map: BTreeMap<String, BudgetScopeState> = cmd
        .scopes
        .iter()
        .cloned()
        .map(|s| (s.scope_id.clone(), s))
        .collect();
    let mut lost_slice_ids = Vec::new();
    let mut frozen_set: BTreeSet<String> = BTreeSet::new();
    let mut updated_slices = Vec::with_capacity(cmd.slices.len());

    for mut slice in cmd.slices.iter().cloned() {
        if slice.gateway_id == cmd.gateway_id
            && slice.status.is_unsettled()
            && slice.gateway_generation > 0
            && slice.gateway_generation != cmd.observed_generation
        {
            let prev_gen = slice.gateway_generation;
            slice.status = SliceStatus::Lost;
            slice.has_unknown_usage = true;
            slice.settled_at_ms = Some(cmd.now_ms);
            lost_slice_ids.push(slice.slice_id.clone());

            for sid in &slice.scope_ids {
                if let Some(scope) = scope_map.get_mut(sid) {
                    if scope.frozen_reason.is_none() {
                        scope.frozen_reason = Some(format!(
                            "gateway_generation_reset:{}:{prev_gen}->{}",
                            cmd.gateway_id, cmd.observed_generation
                        ));
                    }
                    frozen_set.insert(sid.clone());
                }
            }
        }
        updated_slices.push(slice);
    }

    ReconcileGatewayDecision {
        lost_slice_ids,
        frozen_scope_ids: frozen_set.into_iter().collect(),
        updated_slices,
        updated_scopes: scope_map.into_values().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_tighten_only_dedup_marks_and_multi_gateway_generation_isolation() {
        // 1. Mint slice on gw-a with principal cap 1000 micros.
        let m1 = mint_slice(&MintSliceCommand {
            slice_id: "sl-1".to_owned(),
            gateway_id: "gw-a".to_owned(),
            gateway_generation: 10,
            execution_id: "ex-1".to_owned(),
            attempt_id: "att-1".to_owned(),
            node_id: "n1".to_owned(),
            node_incarnation: 1,
            scopes: vec![],
            submitted_by: Some("alice".to_owned()),
            principal_spend_cap_micros: Some(1_000),
            desired_chunk_tokens: 500,
            desired_chunk_cost_micros: 600,
            existing_scopes: vec![],
            now_ms: 100,
        });
        let (sl1, scopes) = match m1 {
            MintSliceDecision::Granted {
                slice,
                updated_scopes,
            } => (*slice, updated_scopes),
            other => panic!("expected Granted, got {other:?}"),
        };
        assert_eq!(sl1.grant_cost_micros, Some(600));

        // 2. Second slice by alice passes a WIDER cap (5_000) -> tighten-only MIN keeps 1_000!
        //    Remaining headroom is 1_000 - 600 = 400.
        let m2 = mint_slice(&MintSliceCommand {
            slice_id: "sl-2".to_owned(),
            gateway_id: "gw-b".to_owned(),
            gateway_generation: 20,
            execution_id: "ex-2".to_owned(),
            attempt_id: "att-2".to_owned(),
            node_id: "n2".to_owned(),
            node_incarnation: 1,
            scopes: vec![],
            submitted_by: Some("alice".to_owned()),
            principal_spend_cap_micros: Some(5_000),
            desired_chunk_tokens: 500,
            desired_chunk_cost_micros: 600,
            existing_scopes: scopes,
            now_ms: 101,
        });
        let (sl2, scopes) = match m2 {
            MintSliceDecision::Granted {
                slice,
                updated_scopes,
            } => (*slice, updated_scopes),
            other => panic!("expected Granted, got {other:?}"),
        };
        assert_eq!(sl2.grant_cost_micros, Some(400));
        assert_eq!(scopes[0].cost_limit_micros, Some(1_000));

        // 3. Settle sl-1 with duplicate mark -> accounted ONCE and unspent 350 returned.
        let mark = GatewayMarkInput {
            gateway_id: "gw-a".to_owned(),
            gateway_generation: 10,
            mark_seq: 1,
            slice_id: "sl-1".to_owned(),
            attempt_id: "att-1".to_owned(),
            input_tokens: 10,
            output_tokens: 5,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            cost_micros: 250,
            is_unknown: false,
            terminal_kind: "closed".to_owned(),
        };
        let settled = settle_slice(&SettleSliceCommand {
            slice: sl1,
            scopes,
            marks: vec![mark.clone(), mark],
            already_adopted_keys: vec![],
            now_ms: 150,
        });
        assert_eq!(settled.newly_adopted_marks.len(), 1);
        assert_eq!(settled.duplicate_marks_ignored, 1);
        assert_eq!(settled.unspent_cost_micros_returned, 350);
        assert_eq!(settled.updated_scopes[0].cost_spent_micros, 250);
        assert_eq!(settled.updated_scopes[0].cost_escrowed_micros, 400);

        // 4. Generation reset on gw-a leaves sl-2 on gw-b untouched!
        let rec = reconcile_gateway_generation(&ReconcileGatewayCommand {
            gateway_id: "gw-a".to_owned(),
            observed_generation: 11,
            slices: vec![settled.slice, sl2],
            scopes: settled.updated_scopes,
            now_ms: 200,
        });
        assert!(rec.lost_slice_ids.is_empty());
        assert_eq!(rec.updated_slices[1].status, SliceStatus::Open);
    }
}
