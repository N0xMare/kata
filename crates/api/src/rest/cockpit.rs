//! Live Execution Cockpit read projections and routes.
//!
//! ## Routes
//!
//! - `GET /executions/{id}/timeline` — structured stage transition feed,
//!   in-flight progress previews, decoded `SessionEvidence` agent tool-call
//!   timeline, bounded per-stage log tails, and live scope escrow metrics.
//!   Optional query params: `?stage=<name>&max_log_bytes=<n>&limit=<n>`.
//! - `GET /executions/{id}/diff` — bounded unified diff of an execution's
//!   candidate workspace against its base commit so operators can review exact
//!   changes inline before approving, promoting, or parking.
//!   Optional query params: `?path=<rel>&max_bytes=<n>`.
//!
//! All data is projected strictly from durable operational state (`operational.db`),
//! verified CAS artifacts (`SessionEvidence`, stdout/stderr captures), the
//! in-memory live progress ring, and the attached workspace provider — zero
//! synthetic or placeholder data.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use kata_core::operational::{
    GatewayBudgetScopeRow, GatewaySliceRow, GatewaySliceStatus, RecoveredAttempt,
};
use kata_op_contract::requests::{DEFAULT_CANDIDATE_DIFF_MAX_BYTES, MAX_CANDIDATE_DIFF_MAX_BYTES};
use kata_program::execution_program::ExecutionProgram;
use kata_types::agent::{SESSION_EVIDENCE_BYTES, SessionEvidence, SessionEvidenceEvent};
use kata_types::bound::Bound;
use kata_types::execution::ExecutionRecord;
use kata_types::primitives::ObjectId;
use kata_types::steering::{
    ExecutionComparisonDelta, ExecutionComparisonItem, ExecutionComparisonOutputDiff,
    ExecutionComparisonResponse, ExecutionComparisonStageSummary, MAX_COMPARE_EXECUTIONS,
    MIN_COMPARE_EXECUTIONS,
};
use serde::{Deserialize, Serialize};
use tracing::warn;
use ulid::Ulid;

use super::{err_json, parse_execution_id, require_executor};
use crate::executor::{ExecutorError, WorkflowExecutor};
use crate::state::AppState;

/// Default bounded tail length per stage log in `GET /executions/{id}/timeline`.
pub const DEFAULT_TIMELINE_LOG_MAX_BYTES: usize = 16 * 1024;
/// Hard ceiling on per-stage log tail length in `GET /executions/{id}/timeline`.
pub const MAX_TIMELINE_LOG_MAX_BYTES: usize = 64 * 1024;
/// Default max timeline events returned by `GET /executions/{id}/timeline`.
pub const DEFAULT_TIMELINE_EVENT_LIMIT: usize = 200;
/// Hard ceiling on timeline events returned by `GET /executions/{id}/timeline`.
pub const MAX_TIMELINE_EVENT_LIMIT: usize = 1_000;
/// Hard ceiling on changed file names returned in `GET /executions/{id}/diff`.
const MAX_DIFF_CHANGED_FILES: usize = 64;
/// Hard ceiling on raw CAS capture blob size read in-memory for log tail preview.
const MAX_CAS_LOG_READ_BYTES: u64 = 2 * 1024 * 1024;

/// Build the cockpit sub-router (merged under `/api/v1`).
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/executions/compare", get(compare_executions))
        .route("/executions/{id}/timeline", get(get_execution_timeline))
        .route("/executions/{id}/diff", get(get_execution_diff))
}

/// Real-time execution-scoped budget & gateway slice escrow telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionEscrowSummary {
    pub execution_id: String,
    pub elapsed_ms: u64,
    pub ceiling_microdollars: Option<u64>,
    pub reserved_microdollars: u64,
    pub settled_microdollars: u64,
    pub remaining_microdollars: Option<u64>,
    pub burn_rate_microdollars_per_min: u64,
    pub active_slices: usize,
    pub token_ceiling: Option<u64>,
    pub tokens_reserved: u64,
    pub tokens_settled: u64,
    pub tokens_remaining: Option<u64>,
    pub frozen: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frozen_reason: Option<String>,
    pub scopes: Vec<EscrowScopeSnapshot>,
    pub slices: Vec<EscrowSliceSnapshot>,
}

/// One durable row from `gateway_budget_scopes`, projected for operators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowScopeSnapshot {
    pub scope_id: String,
    pub ceiling_microdollars: Option<u64>,
    pub reserved_microdollars: u64,
    pub settled_microdollars: u64,
    pub remaining_microdollars: Option<u64>,
    pub token_ceiling: Option<u64>,
    pub tokens_reserved: u64,
    pub tokens_settled: u64,
    pub tokens_remaining: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frozen_reason: Option<String>,
}

/// One durable row from `gateway_slices`, projected for operators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscrowSliceSnapshot {
    pub slice_id: String,
    pub attempt_id: String,
    pub stage_id: String,
    pub status: String,
    pub protocol: String,
    pub grant_cost_microdollars: Option<u64>,
    pub spent_cost_microdollars: u64,
    pub grant_tokens: Option<u64>,
    pub spent_tokens: u64,
    pub refill_count: u64,
    pub has_unknown_usage: bool,
}

/// One chronological entry in `GET /executions/{id}/timeline`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CockpitTimelineEvent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    pub at_ms: u64,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Bounded stage log tail + session summary for one stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageLogTail {
    pub stage: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<String>,
    pub state: String,
    pub source: String,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<u64>,
    pub progress_dropped: u64,
    pub tool_calls: usize,
    pub model_calls: usize,
    pub session_events_dropped: u32,
    pub scratch_commits: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model_reported: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
}

/// Response body of `GET /api/v1/executions/{id}/timeline`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionTimelineResponse {
    pub execution_id: String,
    pub workflow_name: String,
    pub status: String,
    pub elapsed_ms: u64,
    pub escrow: ExecutionEscrowSummary,
    pub events: Vec<CockpitTimelineEvent>,
    pub stage_logs: Vec<StageLogTail>,
}

/// Response body of `GET /api/v1/executions/{id}/diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionDiffResponse {
    pub execution_id: String,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parked_ref: Option<String>,
    pub changed_files: Vec<String>,
    pub diff: String,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<usize>,
}

/// Query parameters for `GET /api/v1/executions/{id}/timeline`.
#[derive(Debug, Default, Deserialize)]
struct TimelineParams {
    stage: Option<String>,
    max_log_bytes: Option<usize>,
    limit: Option<usize>,
}

/// Query parameters for `GET /api/v1/executions/{id}/diff`.
#[derive(Debug, Default, Deserialize)]
struct DiffParams {
    path: Option<String>,
    max_bytes: Option<u32>,
}

/// Query parameters for `GET /api/v1/executions/compare`.
#[derive(Debug, Default, Deserialize)]
struct CompareParams {
    ids: Option<String>,
}

/// Compute burn rate in micro-USD per minute from settled spend and elapsed
/// duration using overflow-safe integer math.
///
/// Elapsed durations below 1 second clamp to 1 second so sub-second runs do not
/// extrapolate noisy multi-million-dollar spikes; zero spend always reports 0.
#[must_use]
pub(crate) fn compute_burn_rate_microdollars_per_min(
    settled_microdollars: u64,
    elapsed_ms: u64,
) -> u64 {
    if settled_microdollars == 0 {
        return 0;
    }
    let effective_ms = elapsed_ms.max(1_000);
    let per_min =
        u128::from(settled_microdollars).saturating_mul(60_000) / u128::from(effective_ms);
    u64::try_from(per_min).unwrap_or(u64::MAX)
}

fn is_active_slice(status: GatewaySliceStatus) -> bool {
    matches!(
        status,
        GatewaySliceStatus::PendingGrant | GatewaySliceStatus::Open | GatewaySliceStatus::Revoking
    )
}

fn program_cost_ceiling(program: Option<&ExecutionProgram>) -> Option<u64> {
    let program = program?;
    let budget_limit = program.workflow_budget.limit_micro_usd();
    let bound_limit = program.bounds.iter().find_map(|bound| match bound {
        Bound::Cost { micro_usd } => Some(*micro_usd),
        _ => None,
    });
    match (budget_limit, bound_limit) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

fn program_token_ceiling(program: Option<&ExecutionProgram>) -> Option<u64> {
    let program = program?;
    program.bounds.iter().find_map(|bound| match bound {
        Bound::Tokens { tokens } => Some(*tokens),
        _ => None,
    })
}

fn project_scope_row(row: &GatewayBudgetScopeRow) -> EscrowScopeSnapshot {
    let remaining_microdollars = row.cost_limit_micros.map(|ceiling| {
        ceiling.saturating_sub(
            row.cost_spent_micros
                .saturating_add(row.cost_escrowed_micros),
        )
    });
    let tokens_remaining = row.token_limit.map(|ceiling| {
        ceiling.saturating_sub(row.tokens_spent.saturating_add(row.tokens_escrowed))
    });
    EscrowScopeSnapshot {
        scope_id: row.scope_id.clone(),
        ceiling_microdollars: row.cost_limit_micros,
        reserved_microdollars: row.cost_escrowed_micros,
        settled_microdollars: row.cost_spent_micros,
        remaining_microdollars,
        token_ceiling: row.token_limit,
        tokens_reserved: row.tokens_escrowed,
        tokens_settled: row.tokens_spent,
        tokens_remaining,
        frozen_reason: row.frozen_reason.clone(),
    }
}

fn project_slice_row(row: &GatewaySliceRow, stage_id: String) -> EscrowSliceSnapshot {
    EscrowSliceSnapshot {
        slice_id: row.slice_id.clone(),
        attempt_id: row.attempt_id.to_string(),
        stage_id,
        status: row.status.as_str().to_owned(),
        protocol: row.protocol.clone(),
        grant_cost_microdollars: row.grant_cost_micros,
        spent_cost_microdollars: row.spent_cost_micros,
        grant_tokens: row.grant_tokens,
        spent_tokens: row.spent_tokens,
        refill_count: row.refill_count,
        has_unknown_usage: row.has_unknown_usage,
    }
}

/// Build an [`ExecutionEscrowSummary`] from durable `gateway_budget_scopes`,
/// `gateway_slices`, `ExecutionProgram` budgets, and the `ExecutionRecord`.
pub(crate) fn build_execution_escrow_summary(
    executor: &WorkflowExecutor,
    execution_id: Ulid,
    record: &ExecutionRecord,
    program: Option<&ExecutionProgram>,
    attempts: &[RecoveredAttempt],
    now_ms: u64,
) -> Result<ExecutionEscrowSummary, ExecutorError> {
    let db = executor.execution_lifecycle().db();
    let scope_rows = db
        .gateway_budget_scopes_for_execution(execution_id)
        .map_err(|error| {
            ExecutorError::DurabilityFailed(format!(
                "read gateway_budget_scopes for {execution_id}: {error}"
            ))
        })?;

    let stage_by_attempt: BTreeMap<Ulid, &str> = attempts
        .iter()
        .map(|a| (a.row.attempt_id, a.row.stage_id.as_str()))
        .collect();
    let raw_slices = db
        .gateway_slices_for_execution(execution_id)
        .map_err(|error| {
            ExecutorError::DurabilityFailed(format!(
                "read gateway_slices for execution {execution_id}: {error}"
            ))
        })?;
    let slice_rows: Vec<(GatewaySliceRow, String)> = raw_slices
        .into_iter()
        .map(|slice| {
            let stage_id = stage_by_attempt
                .get(&slice.attempt_id)
                .copied()
                .unwrap_or("unknown")
                .to_owned();
            (slice, stage_id)
        })
        .collect();

    let start_ms = record.started_at_ms.unwrap_or(record.submitted_at_ms);
    let end_ms = record.finished_at_ms.unwrap_or(now_ms);
    let elapsed_ms = end_ms.saturating_sub(start_ms);

    let prog_cost_ceiling = program_cost_ceiling(program);
    let prog_token_ceiling = program_token_ceiling(program);
    let exec_scope_key = format!("exec:{execution_id}");
    let exec_scope = scope_rows.iter().find(|s| s.scope_id == exec_scope_key);

    let active_slices = slice_rows
        .iter()
        .filter(|(s, _)| is_active_slice(s.status))
        .count();

    let (
        ceiling_microdollars,
        reserved_microdollars,
        settled_microdollars,
        token_ceiling,
        tokens_reserved,
        tokens_settled,
    ) = if let Some(scope) = exec_scope {
        let ceiling = scope.cost_limit_micros.or(prog_cost_ceiling);
        let settled = scope.cost_spent_micros.max(record.running_cost_micro_usd);
        let tok_ceiling = scope.token_limit.or(prog_token_ceiling);
        (
            ceiling,
            scope.cost_escrowed_micros,
            settled,
            tok_ceiling,
            scope.tokens_escrowed,
            scope.tokens_spent,
        )
    } else {
        let slices_spent_cost = slice_rows
            .iter()
            .map(|(s, _)| s.spent_cost_micros)
            .fold(0u64, u64::saturating_add);
        let slices_reserved_cost = slice_rows
            .iter()
            .filter(|(s, _)| is_active_slice(s.status))
            .map(|(s, _)| {
                s.grant_cost_micros
                    .unwrap_or(0)
                    .saturating_sub(s.spent_cost_micros)
            })
            .fold(0u64, u64::saturating_add);
        let slices_spent_tokens = slice_rows
            .iter()
            .map(|(s, _)| s.spent_tokens)
            .fold(0u64, u64::saturating_add);
        let slices_reserved_tokens = slice_rows
            .iter()
            .filter(|(s, _)| is_active_slice(s.status))
            .map(|(s, _)| s.grant_tokens.unwrap_or(0).saturating_sub(s.spent_tokens))
            .fold(0u64, u64::saturating_add);
        (
            prog_cost_ceiling,
            slices_reserved_cost,
            record.running_cost_micro_usd.max(slices_spent_cost),
            prog_token_ceiling,
            slices_reserved_tokens,
            slices_spent_tokens,
        )
    };

    let remaining_microdollars = ceiling_microdollars.map(|ceiling| {
        ceiling.saturating_sub(settled_microdollars.saturating_add(reserved_microdollars))
    });
    let tokens_remaining = token_ceiling
        .map(|ceiling| ceiling.saturating_sub(tokens_settled.saturating_add(tokens_reserved)));
    let burn_rate_microdollars_per_min =
        compute_burn_rate_microdollars_per_min(settled_microdollars, elapsed_ms);

    let frozen_reason = scope_rows.iter().find_map(|s| s.frozen_reason.clone());
    let frozen = frozen_reason.is_some();

    let scopes = scope_rows.iter().map(project_scope_row).collect();
    let slices = slice_rows
        .iter()
        .map(|(row, stage_id)| project_slice_row(row, stage_id.clone()))
        .collect();

    Ok(ExecutionEscrowSummary {
        execution_id: record.id.clone(),
        elapsed_ms,
        ceiling_microdollars,
        reserved_microdollars,
        settled_microdollars,
        remaining_microdollars,
        burn_rate_microdollars_per_min,
        active_slices,
        token_ceiling,
        tokens_reserved,
        tokens_settled,
        tokens_remaining,
        frozen,
        frozen_reason,
        scopes,
        slices,
    })
}

/// Convenience helper used by the SSE escrow feed: builds an escrow snapshot
/// directly from `execution_id`, returning `Ok(None)` if the execution does not
/// exist.
pub(crate) fn execution_escrow_snapshot(
    executor: &WorkflowExecutor,
    execution_id: Ulid,
) -> Result<Option<(ExecutionEscrowSummary, bool)>, ExecutorError> {
    let id_str = execution_id.to_string();
    let Some(record) = executor.try_get_execution(&id_str)? else {
        return Ok(None);
    };
    let terminal = record.status.is_terminal();
    let program = executor.execution_program_for_execution(execution_id).ok();
    let attempts = executor
        .execution_lifecycle()
        .db()
        .attempts_for_execution(execution_id)
        .map_err(|error| {
            ExecutorError::DurabilityFailed(format!(
                "read attempts for escrow snapshot {execution_id}: {error}"
            ))
        })?;
    let now_ms = unix_now_ms(record.submitted_at_ms);
    let summary = build_execution_escrow_summary(
        executor,
        execution_id,
        &record,
        program.as_ref(),
        &attempts,
        now_ms,
    )?;
    Ok(Some((summary, terminal)))
}

fn unix_now_ms(fallback: u64) -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(fallback)
}

/// Slice the UTF-8-safe tail of `input` to at most `max_bytes`.
#[must_use]
pub(crate) fn tail_utf8(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let mut start = input.len() - max_bytes;
    while start < input.len() && !input.is_char_boundary(start) {
        start += 1;
    }
    (input[start..].to_owned(), true)
}

fn read_cas_capture_tail(
    cas: &kata_core::store::cas::CasStore,
    object_id_str: &str,
    size_bytes: u64,
    max_log_bytes: usize,
) -> Option<(String, bool)> {
    if size_bytes == 0 {
        return Some((String::new(), false));
    }
    if size_bytes > MAX_CAS_LOG_READ_BYTES {
        return Some((
            format!(
                "[capture is {size_bytes} bytes; exceeds {MAX_CAS_LOG_READ_BYTES}-byte preview ceiling]"
            ),
            true,
        ));
    }
    let object_id = object_id_str.parse::<ObjectId>().ok()?;
    match cas.get_verified(&object_id, size_bytes, MAX_CAS_LOG_READ_BYTES) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            Some(tail_utf8(&text, max_log_bytes))
        }
        Err(error) => {
            warn!(%object_id_str, %error, "cockpit: failed reading CAS capture blob");
            None
        }
    }
}

fn read_session_evidence(
    cas: &kata_core::store::cas::CasStore,
    output: &serde_json::Value,
) -> Option<SessionEvidence> {
    let agent = output.get("agent")?;
    let object_id_str = agent.get("session_evidence_object_id")?.as_str()?;
    let size_bytes = agent.get("session_evidence_size_bytes")?.as_u64()?;
    let object_id = object_id_str.parse::<ObjectId>().ok()?;
    let bytes = match cas.get_verified(&object_id, size_bytes, SESSION_EVIDENCE_BYTES) {
        Ok(bytes) => bytes,
        Err(error) => {
            warn!(%object_id_str, %error, "cockpit: failed reading SessionEvidence CAS blob");
            return None;
        }
    };
    match serde_json::from_slice::<SessionEvidence>(&bytes) {
        Ok(evidence) => Some(evidence),
        Err(error) => {
            warn!(%object_id_str, %error, "cockpit: failed decoding SessionEvidence blob");
            None
        }
    }
}

fn session_event_to_timeline(
    event: &SessionEvidenceEvent,
    at_ms: u64,
    stage: &str,
    attempt_id: &str,
) -> CockpitTimelineEvent {
    let (kind, tool_call_id, model, status, detail) = match event {
        SessionEvidenceEvent::ToolCall { id } => (
            "tool_call",
            Some(id.to_string()),
            None,
            None,
            format!("tool call {id}"),
        ),
        SessionEvidenceEvent::ToolResult { id, status } => (
            "tool_result",
            Some(id.to_string()),
            None,
            Some(status.to_string()),
            format!("tool result {id}: {status}"),
        ),
        SessionEvidenceEvent::ModelCall { model, outcome } => (
            "model_call",
            None,
            Some(model.to_string()),
            Some(outcome.to_string()),
            format!("model {model}: {outcome}"),
        ),
        SessionEvidenceEvent::CodeModeLimit { which } => (
            "code_mode_limit",
            None,
            None,
            Some(which.to_string()),
            format!("code mode limit hit: {which}"),
        ),
        SessionEvidenceEvent::CodeModeInterpreterEnded { signal } => (
            "code_mode_interpreter_ended",
            None,
            None,
            signal.as_ref().map(ToString::to_string),
            match signal {
                Some(sig) => format!("code mode interpreter ended ({sig})"),
                None => "code mode interpreter exited".to_owned(),
            },
        ),
        SessionEvidenceEvent::TurnEnd { step, outcome } => (
            "turn_end",
            None,
            None,
            Some(outcome.to_string()),
            format!("turn end {step}: {outcome}"),
        ),
        SessionEvidenceEvent::CodeModeWorkersLive { live } => (
            "code_mode_workers_live",
            None,
            None,
            None,
            format!("{live} live code-mode worker(s) after turn end"),
        ),
        SessionEvidenceEvent::Notice { method } => {
            ("notice", None, None, None, format!("notice: {method}"))
        }
        SessionEvidenceEvent::SteeringApplied { seq, bytes } => (
            "steering_applied",
            None,
            None,
            Some("applied".to_owned()),
            format!("operator steering #{seq} applied ({bytes} bytes)"),
        ),
    };
    CockpitTimelineEvent {
        seq: None,
        at_ms,
        kind: kind.to_owned(),
        stage: Some(stage.to_owned()),
        attempt_id: Some(attempt_id.to_owned()),
        state: None,
        tool_call_id,
        model,
        status,
        detail: Some(detail),
    }
}

// ---------------------------------------------------------------------------
// GET /executions/{id}/timeline
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
async fn get_execution_timeline(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<TimelineParams>,
) -> impl IntoResponse {
    let executor = match require_executor(&state, "workflow execution not available on this node") {
        Ok(executor) => executor,
        Err(response) => return response,
    };
    let execution_id = match parse_execution_id(&id) {
        Ok(execution_id) => execution_id,
        Err(response) => return response,
    };
    let max_log_bytes = params
        .max_log_bytes
        .unwrap_or(DEFAULT_TIMELINE_LOG_MAX_BYTES);
    if !(1..=MAX_TIMELINE_LOG_MAX_BYTES).contains(&max_log_bytes) {
        return err_json(
            StatusCode::BAD_REQUEST,
            format!("max_log_bytes {max_log_bytes} is outside 1..={MAX_TIMELINE_LOG_MAX_BYTES}"),
        );
    }
    let event_limit = params.limit.unwrap_or(DEFAULT_TIMELINE_EVENT_LIMIT);
    if !(1..=MAX_TIMELINE_EVENT_LIMIT).contains(&event_limit) {
        return err_json(
            StatusCode::BAD_REQUEST,
            format!("limit {event_limit} is outside 1..={MAX_TIMELINE_EVENT_LIMIT}"),
        );
    }
    let stage_filter = params
        .stage
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let record = match executor.try_get_execution(&id) {
        Ok(Some(record)) => record,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, format!("execution {id} not found")),
        Err(error) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    let program = executor.execution_program_for_execution(execution_id).ok();
    let db = executor.execution_lifecycle().db();
    let attempts = match db.attempts_for_execution(execution_id) {
        Ok(attempts) => attempts,
        Err(error) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    let now_ms = unix_now_ms(record.submitted_at_ms);
    let escrow = match build_execution_escrow_summary(
        executor,
        execution_id,
        &record,
        program.as_ref(),
        &attempts,
        now_ms,
    ) {
        Ok(escrow) => escrow,
        Err(error) => return error.into_response(),
    };

    // 1. Durable transition chain for this execution (capped to MAX_TIMELINE_EVENT_LIMIT).
    let mut staged_events: Vec<(u64, i64, usize, CockpitTimelineEvent)> = Vec::new();
    match db.read_transitions_for_execution(execution_id, 1, MAX_TIMELINE_EVENT_LIMIT) {
        Ok(page) => {
            for frame in page.frames {
                if let Some(filter) = stage_filter
                    && frame.stage_id.as_deref() != Some(filter)
                {
                    continue;
                }
                let at_ms = u64::try_from(frame.recorded_at_ms).unwrap_or(record.submitted_at_ms);
                let idx = staged_events.len();
                staged_events.push((
                    at_ms,
                    frame.seq,
                    idx,
                    CockpitTimelineEvent {
                        seq: Some(frame.seq),
                        at_ms,
                        kind: "stage_transition".to_owned(),
                        stage: frame.stage_id,
                        attempt_id: frame.attempt_id.map(|a| a.to_string()),
                        state: Some(frame.resulting_state),
                        tool_call_id: None,
                        model: None,
                        status: None,
                        detail: Some(frame.kind),
                    },
                ));
            }
        }
        Err(error) => {
            warn!(%execution_id, %error, "cockpit: failed reading execution transition chain");
        }
    }

    // 2. Per-attempt live progress, SessionEvidence tool-call events, and bounded log tails.
    let cas = db.output_cas();
    let mut latest_log_by_stage: BTreeMap<String, StageLogTail> = BTreeMap::new();

    for attempt in &attempts {
        let stage_id = attempt.row.stage_id.as_str();
        if let Some(filter) = stage_filter {
            if stage_id != filter {
                continue;
            }
        } else if stage_id.starts_with("__") || stage_id.starts_with('#') {
            continue;
        }
        let attempt_id = attempt.row.attempt_id;
        let attempt_id_str = attempt_id.to_string();
        let state_str = attempt
            .state
            .clone()
            .unwrap_or_else(|| "pending".to_owned());

        let live = executor.live_progress_for_attempt(attempt_id);
        if let Some(snap) = &live {
            for preview in &snap.recent_previews {
                let idx = staged_events.len();
                staged_events.push((
                    snap.last_event_at_ms,
                    i64::MAX,
                    idx,
                    CockpitTimelineEvent {
                        seq: None,
                        at_ms: snap.last_event_at_ms,
                        kind: "stage_progress".to_owned(),
                        stage: Some(stage_id.to_owned()),
                        attempt_id: Some(attempt_id_str.clone()),
                        state: Some(state_str.clone()),
                        tool_call_id: None,
                        model: None,
                        status: None,
                        detail: Some(preview.clone()),
                    },
                ));
            }
        }

        let output = db
            .accepted_attempt_output(execution_id, attempt_id)
            .ok()
            .flatten()
            .or_else(|| {
                record
                    .outputs
                    .as_ref()
                    .and_then(|map| map.get(stage_id).cloned())
            });

        let mut tool_calls = 0usize;
        let mut model_calls = 0usize;
        let mut session_events_dropped = 0u32;
        let mut scratch_commits = 0usize;
        let mut model_reported: Option<String> = None;
        let mut stop_reason: Option<String> = None;

        if let Some(out_val) = output.as_ref() {
            if let Some(agent) = out_val.get("agent") {
                model_reported = agent
                    .get("model_reported")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned);
                stop_reason = agent
                    .get("stop_reason")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned);
            }
            if let Some(cas) = cas
                && let Some(evidence) = read_session_evidence(cas, out_val)
            {
                session_events_dropped = evidence.events_dropped;
                scratch_commits = evidence.scratch_commits.len();
                let base_ts = attempt
                    .row
                    .started_at_ms
                    .or(attempt.row.dispatched_at_ms)
                    .or(attempt.row.finished_at_ms)
                    .and_then(|v| u64::try_from(v).ok())
                    .unwrap_or(record.submitted_at_ms);
                for ev in &evidence.events {
                    match ev {
                        SessionEvidenceEvent::ToolCall { .. } => tool_calls += 1,
                        SessionEvidenceEvent::ModelCall { .. } => model_calls += 1,
                        _ => {}
                    }
                    let idx = staged_events.len();
                    staged_events.push((
                        base_ts,
                        i64::MAX - 1,
                        idx,
                        session_event_to_timeline(ev, base_ts, stage_id, &attempt_id_str),
                    ));
                }
            }
        }

        let mut source: &'static str = "empty";
        let mut stdout_tail = String::new();
        let mut stderr_tail = String::new();
        let mut truncated = false;
        let mut byte_offset = None;
        let mut progress_dropped = 0u64;

        let is_terminal =
            kata_core::operational::ATTEMPT_TERMINAL_STATES.contains(&state_str.as_str());

        if !is_terminal && let Some(snap) = live.as_ref() {
            let joined = snap.recent_previews.join("\n");
            let (tail, trunc) = tail_utf8(&joined, max_log_bytes);
            stdout_tail = tail;
            truncated = trunc || snap.dropped > 0;
            byte_offset = Some(snap.byte_offset);
            progress_dropped = snap.dropped;
            source = "live_progress";
        } else if let Some(out_val) = output.as_ref() {
            let mut read_cas = false;
            if let Some(cas) = cas {
                if let (Some(obj), Some(sz)) = (
                    out_val
                        .get("stdout_object_id")
                        .and_then(serde_json::Value::as_str),
                    out_val
                        .get("stdout_size_bytes")
                        .and_then(serde_json::Value::as_u64),
                ) && let Some((tail, trunc)) = read_cas_capture_tail(cas, obj, sz, max_log_bytes)
                {
                    stdout_tail = tail;
                    truncated |= trunc;
                    read_cas = true;
                }
                if let (Some(obj), Some(sz)) = (
                    out_val
                        .get("stderr_object_id")
                        .and_then(serde_json::Value::as_str),
                    out_val
                        .get("stderr_size_bytes")
                        .and_then(serde_json::Value::as_u64),
                ) && let Some((tail, trunc)) = read_cas_capture_tail(cas, obj, sz, max_log_bytes)
                {
                    stderr_tail = tail;
                    truncated |= trunc;
                    read_cas = true;
                }
            }
            if read_cas {
                source = "cas_capture";
                if stdout_tail.is_empty()
                    && let Some(content) = out_val
                        .get("content")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                {
                    let (tail, trunc) = tail_utf8(content, max_log_bytes);
                    stdout_tail = tail;
                    truncated |= trunc;
                }
            } else if let Some(content) = out_val.get("content").and_then(serde_json::Value::as_str)
            {
                let (tail, trunc) = tail_utf8(content, max_log_bytes);
                stdout_tail = tail;
                truncated = trunc;
                source = "stage_output";
            } else {
                let raw = serde_json::to_string_pretty(out_val).unwrap_or_default();
                let (tail, trunc) = tail_utf8(&raw, max_log_bytes);
                stdout_tail = tail;
                truncated = trunc;
                source = "stage_output";
            }
        } else if is_terminal && let Ok(Some(reason)) = db.attempt_terminal_reason(attempt_id) {
            let (tail, trunc) = tail_utf8(&reason, max_log_bytes);
            stderr_tail = tail;
            truncated = trunc;
            source = "terminal_error";
        }

        latest_log_by_stage.insert(
            stage_id.to_owned(),
            StageLogTail {
                stage: stage_id.to_owned(),
                attempt_id: Some(attempt_id_str),
                state: state_str,
                source: source.to_owned(),
                stdout_tail,
                stderr_tail,
                truncated,
                byte_offset,
                progress_dropped,
                tool_calls,
                model_calls,
                session_events_dropped,
                scratch_commits,
                model_reported,
                stop_reason,
            },
        );
    }

    // Include completed stages that exist on `record.outputs` without an attempt row
    // (for example, main-resolved joins or cached outputs).
    if let Some(outputs) = record.outputs.as_ref() {
        for (stage, val) in outputs {
            if let Some(filter) = stage_filter
                && stage != filter
            {
                continue;
            }
            if latest_log_by_stage.contains_key(stage) {
                continue;
            }
            let text = val
                .get("content")
                .and_then(serde_json::Value::as_str)
                .map_or_else(
                    || serde_json::to_string_pretty(val).unwrap_or_default(),
                    ToOwned::to_owned,
                );
            let (stdout_tail, truncated) = tail_utf8(&text, max_log_bytes);
            latest_log_by_stage.insert(
                stage.clone(),
                StageLogTail {
                    stage: stage.clone(),
                    attempt_id: None,
                    state: "completed".to_owned(),
                    source: "stage_output".to_owned(),
                    stdout_tail,
                    stderr_tail: String::new(),
                    truncated,
                    byte_offset: None,
                    progress_dropped: 0,
                    tool_calls: 0,
                    model_calls: 0,
                    session_events_dropped: 0,
                    scratch_commits: 0,
                    model_reported: None,
                    stop_reason: None,
                },
            );
        }
    }

    if stage_filter.is_none() {
        for steer in &record.evidence.steering {
            let idx = staged_events.len();
            let digest_prefix = &steer.guidance_digest[..steer.guidance_digest.len().min(12)];
            staged_events.push((
                steer.recorded_at_ms,
                i64::MAX - 2,
                idx,
                CockpitTimelineEvent {
                    seq: i64::try_from(steer.seq).ok(),
                    at_ms: steer.recorded_at_ms,
                    kind: "steering_recorded".to_owned(),
                    stage: None,
                    attempt_id: steer.assignment_id.clone(),
                    state: None,
                    tool_call_id: None,
                    model: None,
                    status: Some(steer.kind.as_str().to_owned()),
                    detail: Some(format!(
                        "steering #{} ({}, {} bytes, blake3={digest_prefix})",
                        steer.seq,
                        steer.kind.as_str(),
                        steer.guidance_bytes
                    )),
                },
            ));
        }
    }

    staged_events.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let keep_from = staged_events.len().saturating_sub(event_limit);
    let events: Vec<CockpitTimelineEvent> = staged_events
        .into_iter()
        .skip(keep_from)
        .map(|(_, _, _, ev)| ev)
        .collect();

    let elapsed_ms = escrow.elapsed_ms;
    Json(ExecutionTimelineResponse {
        execution_id: record.id,
        workflow_name: record.workflow_name,
        status: record.status.as_tag().to_owned(),
        elapsed_ms,
        escrow,
        events,
        stage_logs: latest_log_by_stage.into_values().collect(),
    })
    .into_response()
}

// ---------------------------------------------------------------------------
// GET /executions/{id}/diff
// ---------------------------------------------------------------------------

/// Validate a repo-relative path filter (same fail-closed rules as
/// `op_dispatch::candidate_diff`).
fn normalize_diff_path(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Err(format!("path {raw:?} is blank"));
    }
    if raw.starts_with('/') {
        return Err(format!("path {raw:?} must be repo-relative, not absolute"));
    }
    if raw.contains(['\\', '\0']) {
        return Err(format!("path {raw:?} must be /-separated with no NUL"));
    }
    let trimmed = raw.strip_suffix('/').unwrap_or(raw);
    if trimmed
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(format!("path {raw:?} has an empty, '.' or '..' segment"));
    }
    Ok(trimmed.to_owned())
}

async fn get_execution_diff(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<DiffParams>,
) -> impl IntoResponse {
    let executor = match require_executor(&state, "workflow execution not available on this node") {
        Ok(executor) => executor,
        Err(response) => return response,
    };
    let execution_id = match parse_execution_id(&id) {
        Ok(execution_id) => execution_id,
        Err(response) => return response,
    };
    let max_bytes = params.max_bytes.unwrap_or(DEFAULT_CANDIDATE_DIFF_MAX_BYTES);
    if !(1..=MAX_CANDIDATE_DIFF_MAX_BYTES).contains(&max_bytes) {
        return err_json(
            StatusCode::BAD_REQUEST,
            format!("max_bytes {max_bytes} is outside 1..={MAX_CANDIDATE_DIFF_MAX_BYTES}"),
        );
    }
    let path_filter = match params.path.as_deref().map(normalize_diff_path).transpose() {
        Ok(path) => path,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, msg),
    };

    let record = match executor.try_get_execution(&id) {
        Ok(Some(record)) => record,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, format!("execution {id} not found")),
        Err(error) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    let head = match executor
        .execution_lifecycle()
        .db()
        .execution_work_tree_head(execution_id)
    {
        Ok(head) => head,
        Err(error) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    let parked_ref = record
        .evidence
        .parked_candidate
        .as_ref()
        .map(|parked| parked.parked_ref.clone());

    let (Some(base_commit), Some(head_commit)) =
        crate::op_dispatch::resolve_candidate_commits(&record, head.as_ref())
    else {
        return Json(ExecutionDiffResponse {
            execution_id: record.id,
            available: false,
            unavailable_reason: Some(
                "execution has no recorded candidate commit (not an isolated workspace run)"
                    .to_owned(),
            ),
            base_commit: None,
            head_commit: None,
            parked_ref,
            changed_files: Vec::new(),
            diff: String::new(),
            truncated: false,
            total_bytes: None,
        })
        .into_response();
    };

    if base_commit == head_commit
        || (head.is_some_and(|h| h.head_seq == 0) && record.evidence.parked_candidate.is_none())
    {
        return Json(ExecutionDiffResponse {
            execution_id: record.id,
            available: true,
            unavailable_reason: None,
            base_commit: Some(base_commit),
            head_commit: Some(head_commit),
            parked_ref,
            changed_files: Vec::new(),
            diff: String::new(),
            truncated: false,
            total_bytes: Some(0),
        })
        .into_response();
    }

    let Some(provider) = executor.workspace_provider().cloned() else {
        return Json(ExecutionDiffResponse {
            execution_id: record.id,
            available: false,
            unavailable_reason: Some(
                "this node has no workspace provider attached to compute a candidate diff"
                    .to_owned(),
            ),
            base_commit: Some(base_commit),
            head_commit: Some(head_commit),
            parked_ref,
            changed_files: Vec::new(),
            diff: String::new(),
            truncated: false,
            total_bytes: None,
        })
        .into_response();
    };

    let base_arg = base_commit.clone();
    let head_arg = head_commit.clone();
    let filter_arg = path_filter.clone();
    let diff_result = tokio::task::spawn_blocking(move || {
        let changes = provider.recorded_commit_diff(&base_arg, &head_arg)?;
        let text_diff = provider.recorded_commit_text_diff(
            &base_arg,
            &head_arg,
            max_bytes as usize,
            filter_arg.as_deref(),
        )?;
        Ok::<_, kata_types::error::KataError>((changes, text_diff))
    })
    .await;

    let (changes, text_diff) = match diff_result {
        Ok(Ok(pair)) => pair,
        Ok(Err(error)) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("read candidate diff for {execution_id}: {error}"),
            );
        }
        Err(join_err) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("candidate diff task failed: {join_err}"),
            );
        }
    };

    let dir_prefix = path_filter.as_deref().map(|prefix| format!("{prefix}/"));
    let mut changed_files: Vec<String> = changes
        .into_iter()
        .map(|change| change.path.to_string())
        .filter(|file| match (&path_filter, &dir_prefix) {
            (Some(exact), Some(prefix)) => file == exact || file.starts_with(prefix),
            _ => true,
        })
        .collect();
    changed_files.sort();
    changed_files.truncate(MAX_DIFF_CHANGED_FILES);

    let total_bytes = (!text_diff.truncated).then_some(text_diff.text.len());
    Json(ExecutionDiffResponse {
        execution_id: record.id,
        available: true,
        unavailable_reason: None,
        base_commit: Some(base_commit),
        head_commit: Some(head_commit),
        parked_ref,
        changed_files,
        diff: text_diff.text,
        truncated: text_diff.truncated,
        total_bytes,
    })
    .into_response()
}

// ---------------------------------------------------------------------------
// GET /executions/compare?ids=id1,id2,...
// ---------------------------------------------------------------------------

fn parse_compare_ids(raw: Option<&str>) -> Result<Vec<Ulid>, String> {
    let raw = raw.map(str::trim).unwrap_or_default();
    if raw.is_empty() {
        return Err(format!(
            "query parameter `ids` is required ({MIN_COMPARE_EXECUTIONS}..={MAX_COMPARE_EXECUTIONS} comma-separated execution ULIDs)"
        ));
    }
    let mut ids = Vec::new();
    let mut seen = BTreeSet::new();
    for token in raw.split(',') {
        if ids.len() >= MAX_COMPARE_EXECUTIONS {
            return Err(format!(
                "compare requires between {MIN_COMPARE_EXECUTIONS} and {MAX_COMPARE_EXECUTIONS} unique execution ids"
            ));
        }
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err("empty execution id in `ids` query parameter".to_owned());
        }
        let ulid = Ulid::from_string(trimmed)
            .map_err(|_| format!("invalid execution id {trimmed:?} in `ids`"))?;
        if !seen.insert(ulid) {
            return Err(format!("duplicate execution id {trimmed:?} in `ids`"));
        }
        ids.push(ulid);
    }
    if ids.len() < MIN_COMPARE_EXECUTIONS {
        return Err(format!(
            "compare requires between {MIN_COMPARE_EXECUTIONS} and {MAX_COMPARE_EXECUTIONS} unique execution ids (got {})",
            ids.len()
        ));
    }
    Ok(ids)
}

fn extract_token_usage(output: &serde_json::Value) -> (u64, u64, u64, u64, u64) {
    let Some(tu) = output
        .get("token_usage")
        .or_else(|| output.get("agent").and_then(|a| a.get("token_usage")))
    else {
        return (0, 0, 0, 0, 0);
    };
    let input = tu
        .get("input_tokens")
        .or_else(|| tu.get("input"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let output_toks = tu
        .get("output_tokens")
        .or_else(|| tu.get("output"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let cache_read = tu
        .get("cache_read_tokens")
        .or_else(|| tu.get("cache_read"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let cache_write = tu
        .get("cache_write_tokens")
        .or_else(|| tu.get("cache_write"))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let cost = tu
        .get("cost_micro_usd")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    (input, output_toks, cache_read, cache_write, cost)
}

async fn compare_executions(
    State(state): State<AppState>,
    Query(params): Query<CompareParams>,
) -> impl IntoResponse {
    let Some(executor) = state.workflow_executor.as_ref().map(Arc::clone) else {
        return err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "workflow execution not available on this node",
        );
    };
    let ids = match parse_compare_ids(params.ids.as_deref()) {
        Ok(ids) => ids,
        Err(reason) => return err_json(StatusCode::BAD_REQUEST, reason),
    };

    match tokio::task::spawn_blocking(move || build_comparison_response(&executor, &ids)).await {
        Ok(Ok(response)) => Json(response).into_response(),
        Ok(Err((status, message))) => err_json(status, message),
        Err(join_err) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("compare task failed: {join_err}"),
        ),
    }
}

fn build_comparison_response(
    executor: &WorkflowExecutor,
    ids: &[Ulid],
) -> Result<ExecutionComparisonResponse, (StatusCode, String)> {
    let db = executor.execution_lifecycle().db();
    let now_ms = kata_types::time::now_ms();
    let mut items = Vec::with_capacity(ids.len());

    for exec_id in ids {
        let exec_id_str = exec_id.to_string();
        let record = match executor.try_get_execution(&exec_id_str) {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("execution {exec_id} not found"),
                ));
            }
            Err(error) => {
                return Err((StatusCode::INTERNAL_SERVER_ERROR, error.to_string()));
            }
        };
        let attempts = db.attempts_for_execution(*exec_id).map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("read attempts for {exec_id}: {error}"),
            )
        })?;
        let program = executor.execution_program_for_execution(*exec_id).ok();
        let escrow = build_execution_escrow_summary(
            executor,
            *exec_id,
            &record,
            program.as_ref(),
            &attempts,
            now_ms,
        )
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?;

        let mut stages_by_name: BTreeMap<
            String,
            (ExecutionComparisonStageSummary, u64, u64, bool),
        > = BTreeMap::new();

        for attempt in &attempts {
            let stage_name = attempt.row.stage_id.clone();
            let state_str = attempt
                .state
                .clone()
                .unwrap_or_else(|| "pending".to_owned());
            let accepted_val = if state_str == "completed" {
                db.accepted_attempt_output(*exec_id, attempt.row.attempt_id)
                    .ok()
                    .flatten()
            } else {
                None
            };
            let has_output = accepted_val.is_some();
            let (in_tok, out_tok, cache_read, cache_write, stage_cost) = accepted_val
                .as_ref()
                .map_or((0, 0, 0, 0, 0), extract_token_usage);
            let model_reported = accepted_val.as_ref().and_then(|val| {
                val.get("agent")
                    .and_then(|agent| agent.get("model_reported"))
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned)
            });

            let replace = match stages_by_name.get(&stage_name) {
                None => true,
                Some((prev, _, _, prev_has_out)) => {
                    (prev.status != "completed" && state_str == "completed")
                        || (!prev_has_out && has_output)
                }
            };
            if replace {
                stages_by_name.insert(
                    stage_name.clone(),
                    (
                        ExecutionComparisonStageSummary {
                            stage: stage_name,
                            status: state_str,
                            model_reported,
                            cost_micro_usd: stage_cost,
                            input_tokens: in_tok,
                            output_tokens: out_tok,
                        },
                        cache_read,
                        cache_write,
                        has_output,
                    ),
                );
            }
        }

        // Fill metrics from `record.outputs` for stages that either have no
        // attempt row OR had a main-resolved attempt with `accepted_attempt_output == None`.
        if let Some(outputs) = record.outputs.as_ref() {
            for (stage_name, out_val) in outputs {
                let needs_fill = match stages_by_name.get(stage_name) {
                    None => true,
                    Some((_, _, _, has_out)) => !*has_out,
                };
                if !needs_fill {
                    continue;
                }
                let (in_tok, out_tok, cache_read, cache_write, stage_cost) =
                    extract_token_usage(out_val);
                let model_reported = out_val.get("agent").and_then(|agent| {
                    agent
                        .get("model_reported")
                        .and_then(serde_json::Value::as_str)
                        .map(ToOwned::to_owned)
                });
                let status = stages_by_name
                    .get(stage_name)
                    .map_or_else(|| "completed".to_owned(), |(s, _, _, _)| s.status.clone());
                stages_by_name.insert(
                    stage_name.clone(),
                    (
                        ExecutionComparisonStageSummary {
                            stage: stage_name.clone(),
                            status,
                            model_reported,
                            cost_micro_usd: stage_cost,
                            input_tokens: in_tok,
                            output_tokens: out_tok,
                        },
                        cache_read,
                        cache_write,
                        true,
                    ),
                );
            }
        }

        let mut total_input = 0u64;
        let mut total_output = 0u64;
        let mut total_cache_read = 0u64;
        let mut total_cache_write = 0u64;
        let mut stages = Vec::with_capacity(stages_by_name.len());
        for (summary, cache_read, cache_write, _) in stages_by_name.into_values() {
            total_input = total_input.saturating_add(summary.input_tokens);
            total_output = total_output.saturating_add(summary.output_tokens);
            total_cache_read = total_cache_read.saturating_add(cache_read);
            total_cache_write = total_cache_write.saturating_add(cache_write);
            stages.push(summary);
        }

        let stage_count = stages.len();
        let completed_stages = stages.iter().filter(|s| s.status == "completed").count();
        let failed_stages = stages
            .iter()
            .filter(|s| matches!(s.status.as_str(), "failed" | "cancelled" | "orphaned"))
            .count();

        let duration_ms = record
            .finished_at_ms
            .map(|end| end.saturating_sub(record.started_at_ms.unwrap_or(record.submitted_at_ms)));
        let summed_tokens = total_input
            .saturating_add(total_output)
            .saturating_add(total_cache_read)
            .saturating_add(total_cache_write);
        let total_tokens = summed_tokens.max(escrow.tokens_settled);
        let summed_stage_cost = stages
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.cost_micro_usd));
        let cost_micro_usd = record
            .running_cost_micro_usd
            .max(summed_stage_cost)
            .max(escrow.settled_microdollars);

        items.push(ExecutionComparisonItem {
            execution_id: record.id,
            workflow_name: record.workflow_name,
            status: record.status,
            submitted_at_ms: record.submitted_at_ms,
            started_at_ms: record.started_at_ms,
            finished_at_ms: record.finished_at_ms,
            duration_ms,
            stage_count,
            completed_stages,
            failed_stages,
            cost_micro_usd,
            gateway_settled_micro_usd: escrow.settled_microdollars,
            total_input_tokens: total_input,
            total_output_tokens: total_output,
            total_cache_read_tokens: total_cache_read,
            total_cache_write_tokens: total_cache_write,
            total_tokens,
            steering_count: record.evidence.steering.len(),
            error: record.error,
            outputs: record.outputs,
            stages,
        });
    }

    let delta = build_comparison_delta(&items);
    Ok(ExecutionComparisonResponse {
        executions: items,
        delta,
    })
}

fn build_comparison_delta(items: &[ExecutionComparisonItem]) -> ExecutionComparisonDelta {
    let baseline_execution_id = items
        .first()
        .map_or_else(String::new, |item| item.execution_id.clone());

    let fastest = items
        .iter()
        .filter_map(|item| item.duration_ms.map(|ms| (ms, &item.execution_id)))
        .min_by_key(|(ms, _)| *ms);
    let slowest = items
        .iter()
        .filter_map(|item| item.duration_ms.map(|ms| (ms, &item.execution_id)))
        .max_by_key(|(ms, _)| *ms);
    let duration_spread_ms = match (fastest, slowest) {
        (Some((min_ms, _)), Some((max_ms, _))) => Some(max_ms.saturating_sub(min_ms)),
        _ => None,
    };

    let effective_cost =
        |item: &ExecutionComparisonItem| item.cost_micro_usd.max(item.gateway_settled_micro_usd);
    let lowest_cost = items.iter().min_by_key(|item| effective_cost(item));
    let highest_cost = items.iter().max_by_key(|item| effective_cost(item));
    let cost_spread_micro_usd = match (lowest_cost, highest_cost) {
        (Some(lo), Some(hi)) => effective_cost(hi).saturating_sub(effective_cost(lo)),
        _ => 0,
    };

    let min_tokens = items.iter().map(|i| i.total_tokens).min().unwrap_or(0);
    let max_tokens = items.iter().map(|i| i.total_tokens).max().unwrap_or(0);
    let token_spread = max_tokens.saturating_sub(min_tokens);

    let all_same_status = items
        .first()
        .is_none_or(|first| items.iter().all(|item| item.status == first.status));

    let mut all_stage_keys = BTreeSet::new();
    for item in items {
        if let Some(outputs) = item.outputs.as_ref() {
            for key in outputs.keys() {
                all_stage_keys.insert(key.clone());
            }
        }
    }

    let mut output_diffs = Vec::with_capacity(all_stage_keys.len());
    let mut differing_output_stages = Vec::new();
    for stage in all_stage_keys {
        let mut values = BTreeMap::new();
        for item in items {
            if let Some(val) = item.outputs.as_ref().and_then(|m| m.get(&stage)) {
                values.insert(item.execution_id.clone(), val.clone());
            }
        }
        let first_val = values.values().next();
        let identical = values.len() == items.len()
            && first_val.is_some_and(|first| values.values().all(|v| v == first));
        if !identical {
            differing_output_stages.push(stage.clone());
        }
        output_diffs.push(ExecutionComparisonOutputDiff {
            stage,
            identical,
            values,
        });
    }

    ExecutionComparisonDelta {
        baseline_execution_id,
        fastest_execution_id: fastest.map(|(_, id)| id.clone()),
        slowest_execution_id: slowest.map(|(_, id)| id.clone()),
        duration_spread_ms,
        lowest_cost_execution_id: lowest_cost.map(|i| i.execution_id.clone()),
        highest_cost_execution_id: highest_cost.map(|i| i.execution_id.clone()),
        cost_spread_micro_usd,
        token_spread,
        all_same_status,
        differing_output_stages,
        output_diffs,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burn_rate_uses_exact_integer_math_and_handles_edges() {
        assert_eq!(compute_burn_rate_microdollars_per_min(0, 60_000), 0);
        assert_eq!(compute_burn_rate_microdollars_per_min(0, 0), 0);
        // 60_000 micro-USD in 30_000 ms => 120_000 micro-USD/min.
        assert_eq!(
            compute_burn_rate_microdollars_per_min(60_000, 30_000),
            120_000
        );
        // Sub-second elapsed clamps to 1s (60x multiplier, never divides by zero).
        assert_eq!(compute_burn_rate_microdollars_per_min(1_000, 5), 60_000);
        assert_eq!(compute_burn_rate_microdollars_per_min(1_000, 0), 60_000);
        // Large spend does not overflow u128.
        assert_eq!(
            compute_burn_rate_microdollars_per_min(u64::MAX, 60_000),
            u64::MAX
        );
    }

    #[test]
    fn tail_utf8_preserves_multibyte_boundaries() {
        let s = "hello 🚀 world";
        let (tail, trunc) = tail_utf8(s, 8);
        assert!(trunc);
        assert!(tail.len() <= 8);
        assert!(s.ends_with(&tail));
        assert_eq!(tail_utf8("abc", 10), ("abc".to_owned(), false));
    }

    #[test]
    fn normalize_diff_path_rejects_traversal_and_absolute_paths() {
        assert_eq!(normalize_diff_path("src/lib.rs").unwrap(), "src/lib.rs");
        assert_eq!(normalize_diff_path("src/dir/").unwrap(), "src/dir");
        assert!(normalize_diff_path("").is_err());
        assert!(normalize_diff_path("   ").is_err());
        assert!(normalize_diff_path("/etc/passwd").is_err());
        assert!(normalize_diff_path("../secret").is_err());
        assert!(normalize_diff_path("a/../b").is_err());
        assert!(normalize_diff_path("a/./b").is_err());
        assert!(normalize_diff_path("a\\b").is_err());
        assert!(normalize_diff_path("a\0b").is_err());
    }
}
