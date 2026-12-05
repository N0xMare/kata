//! Workflow and execution endpoints.
//!
//! ## Routes
//!
//! - `GET  /workflows`           — list entries in the workflow library
//!   (paginated: `?limit=`/`?offset=`; `?status=` is rejected 400 — library
//!   entries have no lifecycle status)
//! - `GET  /workflows/{name}`    — inspect a named library entry
//! - `GET  /executions`          — list submitted executions, paginated
//!   (`?limit=`/`?offset=`) and filterable by lifecycle status
//!   (`?status=pending,running,completed,failed,cancelled`, comma-separated; unknown
//!   tags → 400). `?limit=` is clamped server-side; see [`super::page`].
//! - `POST /executions`          — submit a workflow for execution
//! - `GET  /executions/{id}`     — fetch the current state of an execution
//! - `GET  /executions/{id}/workspace` — fetch execution workspace detail
//! - `POST /executions/{id}/human-request-answer` — attach an exact-id
//!   operator answer
//! - `POST /executions/{id}/external-inputs` — append prompt/context input
//!
//! ## Submission schema
//!
//! `POST /executions` accepts exactly one workflow source: a library
//! reference or inline Starlark. Sending more than one
//! returns 400:
//!
//! ```json
//! { "workflow_ref": "self-review" }
//! ```
//!
//! ```json
//! {
//!   "workflow_starlark": "only = stage(id = \"only\", prompt = \"hi\")\nworkflow(\"demo\", root = [only])\n",
//!   "workflow_filename": "demo.star"
//! }
//! ```
//!
//! The response carries the assigned execution id and the initial
//! status (`pending`). Clients then poll `GET /executions/{id}` until
//! the status reaches `completed` or `failed`.

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use kata_types::execution::{
    ExecutionExternalInputAppendRequest, ExecutionHumanRequestAnswerRequest,
};
use kata_types::target::TargetSpec;
use serde::Deserialize;
use serde_json::json;
use tracing::warn;
use ulid::Ulid;

use super::page::PageParams;
use super::{err_json, parse_execution_id, require_executor};
use crate::executor::{ExecutorError, StageOutputResult};

/// Serde status tags a listed [`kata_types::execution::ExecutionRecord`] can
/// carry — the whitelist the `GET /executions?status=` filter validates against.
/// Kept in lockstep with [`kata_types::execution::ExecutionStatus::as_tag`].
const EXECUTION_STATUS_TAGS: &[&str] = &[
    "pending",
    "running",
    "paused",
    "completed",
    "failed",
    "cancelled",
];
use crate::state::AppState;

/// Build the workflow + execution sub-router.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/workflows", get(list_workflows))
        .route("/workflows/{name}", get(get_workflow))
        .route("/executions", get(list_executions).post(create_execution))
        .route("/executions/{id}", get(get_execution))
        .route("/executions/{id}/graph", get(get_execution_graph))
        .route("/executions/{id}/workspace", get(get_execution_workspace))
        .route(
            "/executions/{id}/human-request-answer",
            post(answer_human_request),
        )
        .route(
            "/executions/{id}/external-inputs",
            post(append_external_input),
        )
        .route(
            "/executions/{id}/stages/{stage}/output",
            get(get_stage_output),
        )
}

// ---------------------------------------------------------------------------
// GET /workflows — list library entries
// ---------------------------------------------------------------------------

async fn list_workflows(
    State(state): State<AppState>,
    Query(page): Query<PageParams>,
) -> impl IntoResponse {
    // Library entries are files on disk, not runs — they carry no lifecycle
    // status. Refuse a `?status=` here rather than silently ignoring the shared
    // param.
    if let Err(response) = page.reject_status_if_unsupported("the workflow library") {
        return response;
    }
    let Some(executor) = state.workflow_executor.as_ref() else {
        // Stateless nodes cannot enumerate a library. Preserve the
        // old "empty array" behaviour so clients that scraped the
        // stub endpoint still parse cleanly.
        return Json(json!([])).into_response();
    };
    let entries: Vec<serde_json::Value> = executor
        .library()
        .list_effective()
        .into_iter()
        .map(|e| {
            json!({
                "name": e.name,
                "format": kata_program::library::WorkflowEntry::FORMAT,
                "path": e.path.display().to_string(),
                "root_priority": e.root_priority,
            })
        })
        .collect();
    Json(serde_json::Value::Array(page.paginate(entries))).into_response()
}

// ---------------------------------------------------------------------------
// GET /workflows/{name} — inspect a library entry
// ---------------------------------------------------------------------------

async fn get_workflow(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> impl IntoResponse {
    let executor = match require_executor(&state, "workflow library not configured on this node") {
        Ok(executor) => executor,
        Err(response) => return response,
    };
    match executor.compile_ref_artifact(&name) {
        Ok(artifact) => Json(json!({
            "name": artifact.name,
            "stages": artifact.stage_count,
            "edges": artifact.edge_count,
            "format": artifact.source_format_label(),
            "provenance": artifact.provenance,
            "stage_names": artifact.stage_names,
            "invocation_plan": artifact.invocation_plan,
            "execution_program": artifact.execution_program,
            "preflight": artifact.preflight,
        }))
        .into_response(),
        // Custom not-found body (no "in library" suffix), so this stays explicit
        // rather than delegating to the canonical `ExecutorError` mapping.
        Err(ExecutorError::RefNotFound(_)) => err_json(
            StatusCode::NOT_FOUND,
            format!("workflow {name:?} not found"),
        ),
        Err(e) => err_json(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// POST /executions — submit a workflow
//
// Not idempotent: the route takes no idempotency key. A reply lost after the
// admission committed leaves the execution admitted (a restarted main runs it
// to completion), and a client that retries admits a second one.
// ---------------------------------------------------------------------------

/// Body of `POST /executions`. Exactly one of `workflow_ref`
/// or `workflow_starlark`
/// must be set; omitting all
/// source fields or setting more than one is a 400. Using a
/// struct-with-options rather than a tagged enum makes the API more
/// forgiving to clients that send extra fields and gives us one
/// shared deserializer error path. `external_inputs` may seed checked
/// prompt/context rows before the runner starts.
#[derive(Debug, Deserialize)]
struct CreateExecutionBody {
    /// Library reference — looked up through the executor's
    /// `WorkflowLibrary`.
    #[serde(default, rename = "workflow_ref")]
    ref_name: Option<String>,
    /// Inline Starlark workflow definition. `load()` statements are
    /// resolved against the API node's configured workflow library roots.
    #[serde(default, rename = "workflow_starlark")]
    starlark: Option<String>,
    /// Optional diagnostic filename for inline Starlark parse errors
    /// and import provenance.
    #[serde(default, rename = "workflow_filename")]
    filename: Option<String>,
    /// Canonical self-verifying workflow source bundle compiled inside a
    /// confined one-shot evaluation child (zero server-side filesystem reads).
    #[serde(default)]
    source_bundle: Option<kata_types::bundle::SourceBundle>,
    /// Checked external-input rows to append before the first stage can render.
    #[serde(default)]
    external_inputs: Vec<ExecutionExternalInputAppendRequest>,
    /// Typed invocation params as a `{name: value}` object, resolved +
    /// default-filled against the workflow's declared `workflow(params=..)`
    /// contract at admission (the same resolution every face shares). Omitting it
    /// submits with no supplied params.
    #[serde(default)]
    params: serde_json::Map<String, serde_json::Value>,
    /// What an isolated run works on: `trunk`, the default when omitted, or
    /// `pr:<N>`, the forge's pull request N; parsed by the one target parser
    /// every face uses.
    #[serde(default)]
    target: Option<String>,
}

async fn create_execution(
    State(state): State<AppState>,
    Json(body): Json<CreateExecutionBody>,
) -> impl IntoResponse {
    let executor = match require_executor(&state, "workflow execution not available on this node") {
        Ok(executor) => executor,
        Err(response) => return response,
    };

    let source_count = usize::from(
        body.ref_name
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
    ) + usize::from(
        body.starlark
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
    ) + usize::from(body.source_bundle.is_some());
    if source_count > 1 {
        return err_json(
            StatusCode::BAD_REQUEST,
            "exactly one of workflow_ref, workflow_starlark, or source_bundle must be set",
        );
    }
    if source_count == 0 {
        return err_json(
            StatusCode::BAD_REQUEST,
            "body must include workflow_ref, workflow_starlark, or source_bundle",
        );
    }
    let target = match body.target.as_deref().map(TargetSpec::parse).transpose() {
        Ok(target) => target,
        Err(refusal) => {
            return err_json(
                StatusCode::BAD_REQUEST,
                ExecutorError::InvalidTarget(refusal).to_string(),
            );
        }
    };

    let execution_program = if let Some(name) = body
        .ref_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match executor.compile_ref_execution_program(name) {
            Ok(execution_program) => execution_program,
            Err(ExecutorError::RefNotFound(_)) => {
                return err_json(
                    StatusCode::NOT_FOUND,
                    format!("workflow {name:?} not found in library"),
                );
            }
            Err(e) => {
                return err_json(StatusCode::BAD_REQUEST, e.to_string());
            }
        }
    } else if let Some(starlark_text) = body.starlark.as_deref().filter(|s| !s.trim().is_empty()) {
        let filename = body.filename.as_deref().unwrap_or("<inline>");
        match crate::executor::compile_inline_starlark_execution_program(
            starlark_text,
            filename,
            executor.library().roots(),
        ) {
            Ok(execution_program) => execution_program,
            Err(e) => {
                return err_json(StatusCode::BAD_REQUEST, e.to_string());
            }
        }
    } else if let Some(bundle) = body.source_bundle {
        if let Err(error) = bundle.verify() {
            return err_json(StatusCode::BAD_REQUEST, error.to_string());
        }
        let Some(eval_child_program) = state.eval_child_program.clone() else {
            return err_json(
                StatusCode::SERVICE_UNAVAILABLE,
                "eval_child_not_wired: confined evaluation child is not configured on this node",
            );
        };
        let facts = state.deployment_facts.clone();
        let compiled = tokio::task::spawn_blocking(move || {
            kata_eval_child::compile_source_bundle_confined(
                &eval_child_program,
                kata_eval_child::EvalChildLimits::default(),
                &bundle,
                facts.as_deref(),
            )
        })
        .await;
        match compiled {
            Ok(Ok(program)) => program,
            Ok(Err(kata_types::KataError::Validation(msg))) => {
                return err_json(StatusCode::BAD_REQUEST, msg);
            }
            Ok(Err(error)) => {
                return err_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
            }
            Err(join_err) => {
                warn!(error = %join_err, "source_bundle confined compile task failed");
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("source_bundle compile task failed: {join_err}"),
                );
            }
        }
    } else {
        unreachable!("source_count guarantees exactly one non-empty source")
    };

    // On a blocking task: resolving the target reads the repository before the
    // admission permit is taken.
    let Some(submit_executor) = state.workflow_executor.clone() else {
        return err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "workflow execution not available on this node",
        );
    };
    let submitted = tokio::task::spawn_blocking(move || {
        submit_executor.submit_execution_program_with_inputs(
            execution_program,
            body.external_inputs,
            body.params,
            kata_types::params::ParamProvenance::Rest,
            target,
        )
    })
    .await;
    let submitted = match submitted {
        Ok(submitted) => submitted,
        Err(error) => {
            warn!(error = %error, "workflow submission task failed");
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("the submission task failed: {error}"),
            );
        }
    };
    // Every refusal takes the canonical mapping (`ExecutorError as
    // IntoResponse`), whose status is of the class the `/ops` `run` gives the
    // same refusal — a shutting-down main, a spent active-execution budget or a
    // main with no workspace provider for an isolated pack 503 (retriable) — so
    // `kata run`'s exit status and the MCP face's code agree. The stable `param.*` code of a rejected param set
    // rides in the error string every face surfaces verbatim.
    match submitted {
        Ok(id) => (
            StatusCode::ACCEPTED,
            Json(json!({ "id": id, "status": "pending" })),
        )
            .into_response(),
        Err(e) => {
            let message = e.to_string();
            let response = e.into_response();
            if response.status().is_server_error() {
                warn!(error = %message, "workflow submission failed");
            }
            response
        }
    }
}

// ---------------------------------------------------------------------------
// GET /executions — list all
// ---------------------------------------------------------------------------

async fn list_executions(
    State(state): State<AppState>,
    Query(page): Query<PageParams>,
) -> impl IntoResponse {
    // Validate `?status=` up front so an unknown tag is a 400 with the
    // valid-values list even on a degraded node (mirrors the events endpoint).
    let status_filter = match page.resolve_status(EXECUTION_STATUS_TAGS) {
        Ok(filter) => filter,
        Err(response) => return response,
    };
    let Some(executor) = state.workflow_executor.as_ref() else {
        return Json(json!([])).into_response();
    };
    let mut records = match executor.try_list_executions() {
        Ok(records) => records,
        Err(error) => {
            warn!(%error, "execution list unavailable: lifecycle authority read failed");
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
        }
    };
    if let Some(allowed) = &status_filter {
        records.retain(|record| allowed.contains(record.status.as_tag()));
    }
    let page = page.paginate(records);
    Json(serde_json::to_value(page).unwrap_or(json!([]))).into_response()
}

// ---------------------------------------------------------------------------
// GET /executions/{id} — fetch one
// ---------------------------------------------------------------------------

async fn get_execution(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    let executor = match require_executor(&state, "workflow execution not available on this node") {
        Ok(executor) => executor,
        Err(response) => return response,
    };
    match executor.try_get_execution(&id) {
        Ok(Some(record)) => {
            Json(serde_json::to_value(record).unwrap_or(json!(null))).into_response()
        }
        Ok(None) => err_json(StatusCode::NOT_FOUND, format!("execution {id} not found")),
        Err(error) => {
            warn!(%error, %id, "execution unavailable: lifecycle authority read failed");
            err_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// GET /executions/{id}/workspace — execution workspace detail
// ---------------------------------------------------------------------------

async fn get_execution_workspace(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let executor = match require_executor(&state, "workflow execution not available on this node") {
        Ok(executor) => executor,
        Err(response) => return response,
    };
    // This route maps a malformed id to 404 (not the 400 the shared
    // `parse_execution_id` helper returns), so it keeps its own parse.
    let Ok(execution_id) = Ulid::from_string(&id) else {
        return err_json(StatusCode::NOT_FOUND, format!("execution {id} not found"));
    };
    match executor.execution_workspace_snapshot(execution_id) {
        Ok(snapshot) => Json(snapshot).into_response(),
        Err(ExecutorError::ExecutionNotFound(msg)) => err_json(StatusCode::NOT_FOUND, msg),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// POST /executions/{id}/human-request-answer — exact-id HRQ answer evidence
// ---------------------------------------------------------------------------

async fn answer_human_request(
    State(state): State<AppState>,
    principal: Option<axum::Extension<crate::auth::ApiPrincipal>>,
    Path(id): Path<String>,
    Json(body): Json<ExecutionHumanRequestAnswerRequest>,
) -> impl IntoResponse {
    let executor = match require_executor(&state, "workflow execution not available on this node") {
        Ok(executor) => executor,
        Err(response) => return response,
    };
    let execution_id = match parse_execution_id(&id) {
        Ok(execution_id) => execution_id,
        Err(response) => return response,
    };
    // The principal the transport proved: an answer that resolves an `oci` input wait
    // records it, and is refused without one.
    let principal =
        principal.map(|axum::Extension(crate::auth::ApiPrincipal(principal))| principal);
    match executor.answer_human_request(execution_id, body, principal.as_ref()) {
        Ok(answered) => (StatusCode::OK, Json(answered)).into_response(),
        Err(ExecutorError::InvalidDefinition(msg)) => err_json(StatusCode::BAD_REQUEST, msg),
        Err(ExecutorError::ExecutionNotFound(msg)) => err_json(StatusCode::NOT_FOUND, msg),
        // Custom body re-keyed on the path id, so this arm stays explicit.
        Err(ExecutorError::HumanRequestNotFound {
            execution_id: _,
            request_id,
        }) => err_json(
            StatusCode::NOT_FOUND,
            format!("human request {request_id:?} not found in execution {id}"),
        ),
        // The input wait already has its one outcome (named), or its
        // execution's outcome is published.
        Err(ExecutorError::InputRequestConflict(msg)) => err_json(StatusCode::CONFLICT, msg),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// POST /executions/{id}/external-inputs — append prompt/context input evidence
// ---------------------------------------------------------------------------

async fn append_external_input(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<ExecutionExternalInputAppendRequest>,
) -> impl IntoResponse {
    let executor = match require_executor(&state, "workflow execution not available on this node") {
        Ok(executor) => executor,
        Err(response) => return response,
    };
    let execution_id = match parse_execution_id(&id) {
        Ok(execution_id) => execution_id,
        Err(response) => return response,
    };
    // This route diverges from the canonical mapping for two variants: an
    // unknown channel is a 404 re-keyed on the path id (not the 400 "not
    // declared" form), and PolicyDenied is a 409 (not 412). Those stay explicit.
    match executor.append_external_input(execution_id, body) {
        Ok(appended) => (StatusCode::OK, Json(appended)).into_response(),
        Err(ExecutorError::InvalidDefinition(msg)) => err_json(StatusCode::BAD_REQUEST, msg),
        Err(ExecutorError::ExecutionNotFound(msg)) => err_json(StatusCode::NOT_FOUND, msg),
        Err(ExecutorError::ExternalInputChannelNotFound {
            execution_id: _,
            channel,
        }) => err_json(
            StatusCode::NOT_FOUND,
            format!("external input channel {channel:?} not found in execution {id}"),
        ),
        Err(ExecutorError::PolicyDenied(msg)) => err_json(StatusCode::CONFLICT, msg),
        Err(e) => err_json(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// GET /executions/{id}/stages/{stage}/output — single stage output
// ---------------------------------------------------------------------------

async fn get_stage_output(
    State(app): State<AppState>,
    Path((id, stage_name)): Path<(String, String)>,
) -> impl IntoResponse {
    let executor = match require_executor(&app, "workflow execution not available on this node") {
        Ok(executor) => executor,
        Err(response) => return response,
    };
    match executor.try_get_stage_output(&id, &stage_name) {
        Ok(StageOutputResult::ExecutionNotFound) => {
            err_json(StatusCode::NOT_FOUND, format!("execution {id} not found"))
        }
        Ok(StageOutputResult::StageNotFound) => err_json(
            StatusCode::NOT_FOUND,
            format!("stage {stage_name:?} not found in execution {id}"),
        ),
        Ok(StageOutputResult::NotYetComplete) => err_json(
            // 425 Too Early — stage is in the ledger but not yet done.
            StatusCode::from_u16(425).unwrap(),
            format!("stage {stage_name:?} has not yet completed"),
        ),
        Ok(StageOutputResult::Completed(output)) => Json(output).into_response(),
        Err(error) => err_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

// ---------------------------------------------------------------------------
// GET /executions/{id}/graph — live DAG + cyclic loop topology projection
// ---------------------------------------------------------------------------

async fn get_execution_graph(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let executor = match require_executor(&state, "workflow execution not available on this node") {
        Ok(executor) => executor,
        Err(response) => return response,
    };
    let execution_id = match parse_execution_id(&id) {
        Ok(execution_id) => execution_id,
        Err(response) => return response,
    };
    let record = match executor.try_get_execution(&id) {
        Ok(Some(record)) => record,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, format!("execution {id} not found")),
        Err(error) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    let program = match executor.execution_program_for_execution(execution_id) {
        Ok(program) => program,
        Err(error) => return error.into_response(),
    };
    let attempts = match executor
        .execution_lifecycle()
        .db()
        .attempts_for_execution(execution_id)
    {
        Ok(attempts) => attempts,
        Err(error) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    let pending_approvals = executor
        .pending_approvals()
        .map(|list| {
            list.into_iter()
                .filter(|a| a.execution_id == id)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let workers = executor.list_workers();

    let now_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(record.submitted_at_ms);

    // Group durable attempts by stage_id so cyclic loops accurately count
    // iterations, durations, and latest state.
    let mut attempts_by_stage: std::collections::BTreeMap<
        &str,
        Vec<&kata_core::operational::RecoveredAttempt>,
    > = std::collections::BTreeMap::new();
    for attempt in &attempts {
        attempts_by_stage
            .entry(attempt.row.stage_id.as_str())
            .or_default()
            .push(attempt);
    }

    let approval_by_stage: std::collections::BTreeMap<
        &str,
        &kata_types::approval::PendingApproval,
    > = pending_approvals
        .iter()
        .map(|a| (a.stage_name.as_str(), a))
        .collect();

    let sandbox_by_stage: std::collections::BTreeMap<&str, &str> = record
        .capsule_networks
        .iter()
        .map(|n| (n.stage.as_str(), n.network.label()))
        .collect();

    // Map stage_id -> loop id for visual grouping in dashboards.
    let mut loop_for_stage: std::collections::BTreeMap<&str, String> =
        std::collections::BTreeMap::new();
    let mut loops_json = Vec::with_capacity(program.review_loops.len());
    for rl in &program.review_loops {
        let loop_id = format!("{}..{}", rl.worker_stage, rl.reviewer_stage);
        loop_for_stage.insert(rl.worker_stage.as_str(), loop_id.clone());
        loop_for_stage.insert(rl.reviewer_stage.as_str(), loop_id.clone());
        let worker_count = attempts_by_stage
            .get(rl.worker_stage.as_str())
            .map_or(0, Vec::len);
        let reviewer_count = attempts_by_stage
            .get(rl.reviewer_stage.as_str())
            .map_or(0, Vec::len);
        let current_iteration = worker_count.max(reviewer_count);
        let loop_active = attempts_by_stage
            .get(rl.worker_stage.as_str())
            .into_iter()
            .chain(attempts_by_stage.get(rl.reviewer_stage.as_str()))
            .flat_map(|v| v.iter())
            .any(|a| {
                !a.state
                    .as_deref()
                    .is_some_and(|s| kata_core::operational::ATTEMPT_TERMINAL_STATES.contains(&s))
            });
        loops_json.push(json!({
            "id": loop_id,
            "worker_stage": rl.worker_stage,
            "reviewer_stage": rl.reviewer_stage,
            "current_iteration": current_iteration,
            "max_iterations": rl.max_iterations,
            "active": loop_active,
        }));
    }

    let mut active_stages = 0usize;
    let mut completed_stages = 0usize;
    let mut failed_stages = 0usize;
    let mut stage_state_map: std::collections::BTreeMap<&str, &'static str> =
        std::collections::BTreeMap::new();
    let mut nodes_json = Vec::with_capacity(program.stages.len());

    for (stage_id, stage) in &program.stages {
        let sid = stage_id.0.as_str();
        let stage_attempts = attempts_by_stage.get(sid).map_or(&[][..], Vec::as_slice);
        let latest = stage_attempts.last().copied();
        let iterations = stage_attempts.len();

        let state_str: &'static str = if approval_by_stage.contains_key(sid) {
            "awaiting_approval"
        } else if let Some(att) = latest {
            match att.state.as_deref() {
                Some("completed") => "completed",
                Some("failed" | "orphaned") => "failed",
                Some("cancelled") => "cancelled",
                Some("skipped") => "skipped",
                Some("awaiting_approval") => "awaiting_approval",
                Some(_) => "running",
                None => "pending",
            }
        } else if record.outputs.as_ref().is_some_and(|o| o.contains_key(sid)) {
            "completed"
        } else {
            "pending"
        };

        match state_str {
            "running" | "awaiting_approval" => active_stages += 1,
            "completed" => completed_stages += 1,
            "failed" => failed_stages += 1,
            _ => {}
        }
        stage_state_map.insert(sid, state_str);

        let kind =
            if stage.synthesized == Some(kata_types::workflow::SynthesizedStage::ParallelJoin) {
                "join"
            } else {
                match stage.op.agent.as_str() {
                    "shell" => "shell",
                    "workspace_effect" => "effect",
                    "sleep" => "sleep",
                    "subworkflow" => "subworkflow",
                    "memory_snapshot" => "memory",
                    _ => "agent",
                }
            };

        let duration_ms: Option<u64> = latest.and_then(|att| {
            let start = att
                .row
                .started_at_ms
                .or(att.row.dispatched_at_ms)
                .and_then(|v| u64::try_from(v).ok())?;
            let end = att
                .row
                .finished_at_ms
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(now_ms);
            Some(end.saturating_sub(start))
        });

        let worker_id = latest.and_then(|att| att.row.worker_id.clone());

        nodes_json.push(json!({
            "id": sid,
            "kind": kind,
            "agent": stage.op.agent_label.as_deref().unwrap_or(stage.op.agent.as_str()),
            "state": state_str,
            "iterations": iterations,
            "duration_ms": duration_ms,
            "worker_id": worker_id,
            "sandbox": sandbox_by_stage.get(sid).copied(),
            "approval_required": stage.policies.approval_required,
            "in_loop": loop_for_stage.get(sid),
        }));
    }

    // Build branch label lookup `(from, to) -> tag`.
    let mut branch_labels: std::collections::BTreeMap<(&str, &str), &str> =
        std::collections::BTreeMap::new();
    for br in &program.branch_routes {
        for arm in &br.arms {
            for target in &arm.targets {
                branch_labels.insert(
                    (br.condition_stage.0.as_str(), target.0.as_str()),
                    arm.tag.as_str(),
                );
            }
        }
    }

    let mut edges_json = Vec::with_capacity(program.edges.len() + program.review_loops.len());
    for edge in &program.edges {
        let from = edge.from.0.as_str();
        let to = edge.to.0.as_str();
        let branch_tag = branch_labels.get(&(from, to)).copied();
        let edge_kind = if branch_tag.is_some() {
            "branch"
        } else {
            "normal"
        };
        let from_state = stage_state_map.get(from).copied().unwrap_or("pending");
        let to_state = stage_state_map.get(to).copied().unwrap_or("pending");
        let active =
            from_state == "completed" && matches!(to_state, "running" | "awaiting_approval");
        let traversed_count = attempts_by_stage.get(to).map_or(0, Vec::len);
        edges_json.push(json!({
            "from": from,
            "to": to,
            "kind": edge_kind,
            "label": branch_tag,
            "active": active,
            "traversed_count": traversed_count,
        }));
    }

    // Emit explicit cyclic back-edges for every declared review_loop so
    // visualizers render looping topologies cleanly.
    for rl in &program.review_loops {
        let reviewer_count = attempts_by_stage
            .get(rl.reviewer_stage.as_str())
            .map_or(0, Vec::len);
        let worker_count = attempts_by_stage
            .get(rl.worker_stage.as_str())
            .map_or(0, Vec::len);
        let back_traversals = worker_count.saturating_sub(1);
        let worker_running = stage_state_map
            .get(rl.worker_stage.as_str())
            .copied()
            .is_some_and(|s| s == "running")
            && worker_count > 1;
        edges_json.push(json!({
            "from": rl.reviewer_stage,
            "to": rl.worker_stage,
            "kind": "loop_back",
            "label": format!("refine (max {})", rl.max_iterations),
            "active": worker_running,
            "traversed_count": back_traversals.min(reviewer_count),
        }));
    }

    let start_ms = record.started_at_ms.unwrap_or(record.submitted_at_ms);
    let end_ms = record.finished_at_ms.unwrap_or(now_ms);
    let elapsed_ms = end_ms.saturating_sub(start_ms);
    let workers_alive = workers.iter().filter(|w| w.alive).count();
    let active_assignments: u32 = workers.iter().map(|w| w.active_assignment_count).sum();
    let slots_total = workers
        .iter()
        .filter(|w| w.alive)
        .fold(0u32, |sum, w| sum.saturating_add(w.slots));

    let approvals_json: Vec<serde_json::Value> = pending_approvals
        .iter()
        .map(|a| {
            json!({
                "assignment_id": a.assignment_id,
                "stage_name": a.stage_name,
                "reason": a.reason,
            })
        })
        .collect();

    Json(json!({
        "execution_id": record.id,
        "workflow_name": record.workflow_name,
        "status": record.status.as_tag(),
        "paused": matches!(record.status, kata_types::execution::ExecutionStatus::Paused),
        "pause_reason": record.pause_reason,
        "submitted_at_ms": record.submitted_at_ms,
        "started_at_ms": record.started_at_ms,
        "finished_at_ms": record.finished_at_ms,
        "elapsed_ms": elapsed_ms,
        "running_cost_micro_usd": record.running_cost_micro_usd,
        "error": record.error,
        "is_cyclic": !program.review_loops.is_empty(),
        "nodes": nodes_json,
        "edges": edges_json,
        "loops": loops_json,
        "pending_approvals": approvals_json,
        "stats": {
            "total_stages": program.stages.len(),
            "active_stages": active_stages,
            "completed_stages": completed_stages,
            "failed_stages": failed_stages,
            "workers_alive": workers_alive,
            "slots_total": slots_total,
            "active_assignments": active_assignments,
        },
    }))
    .into_response()
}
