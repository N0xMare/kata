//! Admin-scoped durable API audit log read route (`GET /api/v1/audit`).

use axum::Json;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use kata_core::operational::ApiAuditQuery;
use serde::Deserialize;
use serde_json::json;
use tracing::warn;

use super::err_json;
use crate::state::AppState;

/// Build the audit sub-router (merged under `/api/v1`).
pub fn router() -> Router<AppState> {
    Router::new().route("/audit", get(list_audit_entries))
}

/// Query parameters for `GET /api/v1/audit`.
#[derive(Debug, Default, Deserialize)]
struct AuditParams {
    principal: Option<String>,
    method: Option<String>,
    since_ms: Option<i64>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn list_audit_entries(
    State(state): State<AppState>,
    Query(params): Query<AuditParams>,
) -> impl IntoResponse {
    let Some(executor) = state.workflow_executor.as_ref() else {
        return Json(json!([])).into_response();
    };
    let db = executor.execution_lifecycle().db().clone();
    let query = ApiAuditQuery {
        principal: params.principal,
        method: params.method,
        since_ms: params.since_ms,
        limit: params.limit,
        offset: params.offset,
    };
    let result = tokio::task::spawn_blocking(move || db.query_api_audit_log(&query)).await;
    match result {
        Ok(Ok(entries)) => Json(entries).into_response(),
        Ok(Err(error)) => {
            warn!(%error, "failed to read api_audit_log");
            err_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
        }
        Err(join_err) => {
            warn!(%join_err, "audit log query task failed");
            err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("audit log query task failed: {join_err}"),
            )
        }
    }
}
