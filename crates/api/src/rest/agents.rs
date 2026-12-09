//! Agent status endpoints and BYO agent-run route.

use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use kata_types::agent_run::{
    AgentRunRequest, validate_agent_run_allowed_tools, validate_agent_run_output_schema,
};

use super::{err_json, require_executor};
use crate::auth::{
    AuditTargetId, VerifiedApiToken, enforce_admission_constraints, forbidden_policy,
};
use crate::executor::{ExecutorError, SubmissionPrincipal, WorkflowExecutor};
use crate::state::AppState;

/// Canonical synthetic `workflow_name` produced by
/// `compile_agent_run_execution_program` for `POST /api/v1/agents/run`.
///
/// Refused set under signed-token policy constraints (fail-closed):
/// * `allowed_workflows = Some(list)` — refused `403 Forbidden` unless
///   `"api.agent_run"` is explicitly present in `list` (so a token scoped to
///   specific workflow packs or an empty list cannot bypass `allowed_workflows`
///   via direct agent runs).
/// * `allowed_repos = Some(list)` — refused `403 Forbidden` unless this node's
///   resolved target repository matches an entry in `list`.
const DIRECT_AGENT_WORKFLOW_NAME: &str = "api.agent_run";

/// Agent routes.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/agents", get(list_agents))
        .route("/agents/run", get(get_agent_run).post(run_agent))
}

async fn list_agents(State(state): State<AppState>) -> impl IntoResponse {
    Json(agent_run_capabilities(&state))
}

async fn get_agent_run(State(state): State<AppState>) -> impl IntoResponse {
    Json(agent_run_capabilities(&state))
}

async fn run_agent(
    State(state): State<AppState>,
    verified_token: Option<Extension<VerifiedApiToken>>,
    payload: Result<Json<AgentRunRequest>, JsonRejection>,
) -> impl IntoResponse {
    let Json(request) = match payload {
        Ok(payload) => payload,
        Err(rejection) => {
            return err_json(
                StatusCode::BAD_REQUEST,
                format!("invalid JSON request body: {rejection}"),
            );
        }
    };

    if let Some(error) = validate_agent_run_request(&request) {
        return err_json(StatusCode::BAD_REQUEST, error);
    }

    let verified_token = verified_token.map(|Extension(token)| token);
    if verified_token
        .as_ref()
        .is_some_and(|t| t.allowed_workflows.is_some() || t.allowed_repos.is_some())
    {
        let target_repo = if verified_token
            .as_ref()
            .is_some_and(|t| t.allowed_repos.is_some())
        {
            state.resolve_target_repo().await
        } else {
            None
        };
        if let Err(reason) = enforce_admission_constraints(
            verified_token.as_ref(),
            DIRECT_AGENT_WORKFLOW_NAME,
            target_repo.as_deref(),
        ) {
            return forbidden_policy(reason);
        }
    }

    let submission_principal = verified_token.as_ref().map(|token| SubmissionPrincipal {
        submitted_by: token.issued_for.to_string(),
        spend_cap_micros: token.spend_cap_micros,
    });

    let executor = match require_executor(&state, "agent run execution is unavailable on this node")
    {
        Ok(executor) => executor,
        Err(response) => return response,
    };

    // The agent-run route surfaces its own operator-facing text for these
    // variants (distinct from the canonical `ExecutorError` bodies), so it keeps
    // its arms explicit.
    match Box::pin(executor.run_agent_as(request, submission_principal)).await {
        Ok(result) => {
            let run_id = result.run_id.0.to_string();
            let mut resp = (StatusCode::OK, Json(result)).into_response();
            resp.extensions_mut().insert(AuditTargetId(run_id));
            resp
        }
        Err(ExecutorError::UnsupportedAgent(agent)) => err_json(
            StatusCode::BAD_REQUEST,
            format!("unsupported agent: {agent}"),
        ),
        Err(ExecutorError::NoWorkers) => err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "no local execution capacity is available",
        ),
        Err(ExecutorError::AdmissionClosed) => err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "installed main is shutting down and no longer admits agent runs",
        ),
        Err(ExecutorError::PolicyDenied(message)) => {
            err_json(StatusCode::PRECONDITION_FAILED, message)
        }
        // The canonical mapping for the rest: an `adapter_undeclared` (or any other
        // CHECK refusal) is the caller's 400, a pool with no certified worker a
        // retriable 503, and only a genuinely internal failure a 500.
        Err(err) => err.into_response(),
    }
}

fn validate_agent_run_request(request: &AgentRunRequest) -> Option<String> {
    if request.prompt.trim().is_empty() {
        return Some("prompt must not be empty".to_string());
    }
    if request.agent.trim().is_empty() {
        return Some("agent must not be empty".to_string());
    }
    if request.timeout_ms == Some(0) {
        return Some("timeout_ms must be a positive integer when provided".to_string());
    }
    if let Err(error) = validate_agent_run_allowed_tools(&request.allowed_tools) {
        return Some(error);
    }
    if let Some(schema) = request.output_schema.as_ref()
        && let Err(error) = validate_agent_run_output_schema(schema)
    {
        return Some(format!("invalid output_schema: {error}"));
    }
    None
}

fn agent_run_capabilities(state: &AppState) -> kata_types::agent_run::AgentRunCapabilities {
    state.workflow_executor.as_deref().map_or_else(
        WorkflowExecutor::unavailable_agent_run_capabilities,
        WorkflowExecutor::agent_run_capabilities,
    )
}
