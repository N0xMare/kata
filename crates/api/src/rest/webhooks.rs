//! Webhook ingress and trigger-management routes.
//!
//! * `POST /api/v1/webhooks/github` — served OUTSIDE the bearer-token
//!   middleware ([`ingress_router`], mounted public by
//!   [`crate::server::ApiServer::build`]): a GitHub delivery cannot carry a kata
//!   token, and its authentication is the HMAC-SHA256 `X-Hub-Signature-256`
//!   over the raw body, verified by [`crate::webhooks::github::verify_signature`]
//!   before anything else is read. With no webhook subsystem or no secret the
//!   route refuses every request `503` (fail closed). A body over
//!   [`MAX_BODY_BYTES`] is refused `413` before it is read.
//! * `GET /api/v1/triggers` (`Operate`), `POST /api/v1/triggers` and
//!   `DELETE /api/v1/triggers/{id}` (`Admin`) — behind the bearer middleware
//!   ([`router`]); classified in [`crate::auth`].

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, get, on, post};
use serde_json::{Value, json};

use super::err_json;
use crate::state::AppState;
use crate::webhooks::cron::next_fire_after;
use crate::webhooks::github::MAX_BODY_BYTES;
use crate::webhooks::trigger::TriggerSource;
use crate::webhooks::{PutTrigger, TriggerRule, ValidatedTrigger, WebhookError, WebhookService};

/// The public, HMAC-authenticated ingress route.
pub fn ingress_router() -> Router<AppState> {
    Router::new()
        .route("/webhooks/github", post(github_webhook))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
}

/// The bearer-authenticated trigger-management routes.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/triggers", get(list_triggers).post(create_trigger))
        .route("/triggers/{id}", on(MethodFilter::DELETE, remove_trigger))
}

async fn github_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    crate::webhooks::ingress::handle_github(&state, &headers, &body).await
}

// `Err` is an already-built `Response` returned verbatim; see `require_executor`.
#[allow(clippy::result_large_err)]
fn require_webhooks(state: &AppState) -> Result<&WebhookService, Response> {
    state.webhooks.as_deref().ok_or_else(|| {
        err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "webhook triggers are not configured on this main",
        )
    })
}

fn error_response(error: &WebhookError) -> Response {
    let status = match error {
        WebhookError::Invalid(_) => StatusCode::BAD_REQUEST,
        WebhookError::Conflict(_) => StatusCode::CONFLICT,
        WebhookError::Config(_) | WebhookError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err_json(status, error.to_string())
}

/// The listing view of a trigger: its definition minus the bundle's file
/// bodies, plus the bundle digest and (cron) the next fire.
fn trigger_view(trigger: &ValidatedTrigger) -> Value {
    let rule = &trigger.rule;
    let next_fire_at = match &trigger.source {
        TriggerSource::Cron(schedule) => next_fire_after(schedule, chrono::Utc::now())
            .ok()
            .map(|at| at.to_rfc3339()),
        TriggerSource::GitHub(_) => None,
    };
    json!({
        "id": rule.id,
        "github": rule.github,
        "cron": rule.cron,
        "next_fire_at": next_fire_at,
        "source_bundle": {
            "entry": rule.source_bundle.entry,
            "digest": rule.source_bundle.digest,
            "files": rule.source_bundle.files.keys().collect::<Vec<_>>(),
        },
        "params": rule.params,
        "event_params": rule.event_params,
        "target": rule.target,
        "report": rule.report,
    })
}

async fn list_triggers(State(state): State<AppState>) -> Response {
    let service = match require_webhooks(&state) {
        Ok(service) => service,
        Err(response) => return response,
    };
    match service.triggers() {
        Ok(triggers) => Json(triggers.iter().map(trigger_view).collect::<Vec<_>>()).into_response(),
        Err(error) => error_response(&error),
    }
}

async fn create_trigger(State(state): State<AppState>, Json(raw): Json<Value>) -> Response {
    let service = match require_webhooks(&state) {
        Ok(service) => service,
        Err(response) => return response,
    };
    let rule: TriggerRule = match serde_json::from_value(raw) {
        Ok(rule) => rule,
        Err(error) => {
            return err_json(
                StatusCode::BAD_REQUEST,
                format!("invalid trigger definition: {error}"),
            );
        }
    };
    let status = match service.register_trigger(&rule) {
        Ok(PutTrigger::Created) => StatusCode::CREATED,
        Ok(PutTrigger::Unchanged) => StatusCode::OK,
        Err(error) => return error_response(&error),
    };
    match rule.validate() {
        Ok(validated) => (status, Json(trigger_view(&validated))).into_response(),
        Err(reason) => err_json(StatusCode::INTERNAL_SERVER_ERROR, reason),
    }
}

async fn remove_trigger(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let service = match require_webhooks(&state) {
        Ok(service) => service,
        Err(response) => return response,
    };
    match service.remove_trigger(&id) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => err_json(StatusCode::NOT_FOUND, format!("trigger {id:?} not found")),
        Err(error) => error_response(&error),
    }
}
