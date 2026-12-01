//! `GET /api/v1/deployment/facts` — surface this deployment's explicit
//! [`DeploymentFacts`](kata_types::deployment_facts::DeploymentFacts) snapshot
//! with its self-verifying digest so `kata check --against <url>` judges a
//! workflow against the exact facts admission enforces (agents, ceilings,
//! egress allowlist, containment policy, and bound environment `PATH`
//! programs).
//!
//! Returns `200 OK` with a [`DeploymentFactsDocument`] JSON body when wired
//! into [`AppState`] at boot (`with_deployment_facts`), or `503 Service
//! Unavailable` with `{ "error": "deployment_facts_not_wired" }` otherwise.

use axum::{Json, Router, extract::State, http::StatusCode, response::IntoResponse, routing::get};
use serde::Serialize;

use crate::state::AppState;

#[derive(Debug, Serialize)]
struct DeploymentFactsUnavailable {
    error: &'static str,
}

/// Router fragment for `/api/v1/deployment/facts`. Merged into
/// `rest_router()` in `mod.rs`.
pub fn router() -> Router<AppState> {
    Router::new().route("/deployment/facts", get(get_deployment_facts))
}

async fn get_deployment_facts(State(state): State<AppState>) -> impl IntoResponse {
    match state.deployment_facts.as_ref() {
        Some(facts) => (StatusCode::OK, Json(facts.to_document())).into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(DeploymentFactsUnavailable {
                error: "deployment_facts_not_wired",
            }),
        )
            .into_response(),
    }
}
