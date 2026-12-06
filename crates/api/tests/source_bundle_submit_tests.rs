//! End-to-end tests for submitting canonical [`SourceBundle`]s to
//! `POST /api/v1/executions` compiled inside a live confined `kata-eval-child`.

#[path = "common/mod.rs"]
mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::http::StatusCode;
use kata_api::server::ApiServer;
use kata_api::state::AppState;
use kata_core::{SubsystemHealth, SubsystemId, SystemHealth};
use kata_eval_child::EvalChildProgram;
use kata_types::bundle::SourceBundle;
use kata_types::config::{ApiAuthConfig, ApiConfig};
use kata_types::primitives::ContentHash;
use serde_json::json;

kata_eval_child::eval_child_entry!();

fn test_config() -> ApiConfig {
    ApiConfig {
        bind: "127.0.0.1:0".into(),
        auth: ApiAuthConfig::Disabled {},
    }
}

fn bundle_with_load_and_subworkflow() -> SourceBundle {
    let mut files = BTreeMap::new();
    files.insert(
        "helpers/common.star".to_owned(),
        "def label(name):\n    return \"task: \" + name\n".to_owned(),
    );
    files.insert(
        "subworkflows/child.star".to_owned(),
        "load(\"helpers/common.star\", \"label\")\n\
         c = stage(id = \"c\", prompt = label(\"child\"))\n\
         workflow(\"child\", root = [c])\n"
            .to_owned(),
    );
    files.insert(
        "parent.star".to_owned(),
        "load(\"helpers/common.star\", \"label\")\n\
         a = stage(id = \"a\", prompt = label(\"parent\"))\n\
         b = subworkflow(id = \"b\", pack = \"child\")\n\
         workflow(\"parent\", root = [sequence(a, b)])\n"
            .to_owned(),
    );
    let mut subworkflows = BTreeMap::new();
    subworkflows.insert("child".to_owned(), "subworkflows/child.star".to_owned());
    SourceBundle::new("parent.star".to_owned(), files, subworkflows, None).expect("valid bundle")
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn source_bundle_submits_through_confined_eval_child_and_admits() {
    let stack = common::boot_executor();
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, Arc::clone(&stack.executor))
        .with_eval_child_program(EvalChildProgram::this_executable());
    let router = ApiServer::build(&test_config(), state)
        .unwrap()
        .into_router();

    let bundle = bundle_with_load_and_subworkflow();
    let (status, body) = common::post_json(
        &router,
        "/api/v1/executions",
        json!({ "source_bundle": bundle }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "body: {body}");
    assert!(body["id"].as_str().is_some_and(|s| !s.is_empty()));
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn source_bundle_fails_closed_503_when_eval_child_is_not_wired() {
    let supervisor = Arc::new(kata_transport::WorkerPoolSupervisor::new());
    let dispatcher = Arc::new(kata_workflow::dispatcher::Dispatcher::new(
        Arc::clone(&supervisor),
        Arc::new(kata_transport::heartbeat::HeartbeatMonitor::new(
            std::time::Duration::from_millis(50),
            std::time::Duration::from_secs(5),
        )),
        kata_core::InFlightLedger::in_memory(),
    ));
    let executor = Arc::new(kata_api::executor::WorkflowExecutor::new(
        dispatcher, supervisor,
    ));
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, executor);
    let router = ApiServer::build(&test_config(), state)
        .unwrap()
        .into_router();

    let bundle = bundle_with_load_and_subworkflow();
    let (status, body) = common::post_json(
        &router,
        "/api/v1/executions",
        json!({ "source_bundle": bundle }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "body: {body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|s| s.contains("eval_child_not_wired")),
        "unexpected error body: {body}"
    );
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn source_bundle_refuses_tampered_bytes_hash_mismatch_and_dual_source() {
    let stack = common::boot_executor();
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, Arc::clone(&stack.executor))
        .with_eval_child_program(EvalChildProgram::this_executable());
    let router = ApiServer::build(&test_config(), state)
        .unwrap()
        .into_router();

    // 1. Tampered file content -> 400 bundle_file_hash_mismatch
    let mut tampered = bundle_with_load_and_subworkflow();
    tampered
        .files
        .insert("parent.star".to_owned(), "tampered".to_owned());
    let (status, body) = common::post_json(
        &router,
        "/api/v1/executions",
        json!({ "source_bundle": tampered }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|s| s.contains("bundle_file_hash_mismatch")),
        "unexpected error body: {body}"
    );

    // 2. Mismatched expected_program_hash -> 400 bundle_program_hash_mismatch
    let mut files = BTreeMap::new();
    files.insert(
        "demo.star".to_owned(),
        "s = stage(id = \"s\", prompt = \"hi\")\nworkflow(\"demo\", root = [s])\n".to_owned(),
    );
    let wrong_hash = SourceBundle::new(
        "demo.star".to_owned(),
        files,
        BTreeMap::new(),
        Some(ContentHash::new([0xCC; 32])),
    )
    .expect("valid bundle");
    let (status, body) = common::post_json(
        &router,
        "/api/v1/executions",
        json!({ "source_bundle": wrong_hash }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|s| s.contains("bundle_program_hash_mismatch")),
        "unexpected error body: {body}"
    );

    // 3. Dual source (source_bundle + workflow_starlark) -> 400
    let valid = bundle_with_load_and_subworkflow();
    let (status, body) = common::post_json(
        &router,
        "/api/v1/executions",
        json!({
            "source_bundle": valid,
            "workflow_starlark": "s = stage(id = \"s\", prompt = \"hi\")\nworkflow(\"demo\", root = [s])\n"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn runtime_template_rendering_runs_in_confined_eval_child_and_bounds_runaway_loops() {
    let stack = common::boot_executor();
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, Arc::clone(&stack.executor))
        .with_eval_child_program(EvalChildProgram::this_executable());
    let router = ApiServer::build(&test_config(), state)
        .unwrap()
        .into_router();

    // Parameterized prompt template passes check-time dry render (HTTP 202),
    // then hits minijinja fuel at runtime dispatch inside the confined
    // eval-child without stalling or crashing the control plane.
    let runaway_star = r#"
s = stage(
    id = "runaway",
    agent = "default",
    prompt = "{% for a in params.text %}{% for b in params.text %}{% for c in params.text %}{% endfor %}{% endfor %}{% endfor %}",
)
workflow(
    "runaway-template",
    root = [s],
    params = { "text": field("string") },
)
"#;
    let bundle = common::source_bundle_for_starlark_named("runaway.star", runaway_star);
    let (status, body) = common::post_json(
        &router,
        "/api/v1/executions",
        json!({ "source_bundle": bundle, "params": { "text": "a".repeat(200) } }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "body: {body}");
    let id = body["id"].as_str().expect("execution id");
    let rec = common::wait_terminal(&stack.executor, id).await;
    assert_eq!(rec.status, kata_api::executor::ExecutionStatus::Failed);
    let err = rec.error.unwrap_or_default().to_lowercase();
    assert!(
        err.contains("fuel") || err.contains("eval_child"),
        "expected fuel/eval-child failure, got: {err}"
    );
}
