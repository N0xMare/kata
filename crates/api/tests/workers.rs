//! REST coverage for `GET /api/v1/workers`.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use kata_api::server::ApiServer;
use kata_api::state::AppState;
use kata_core::{SubsystemHealth, SubsystemId, SystemHealth};
use kata_program::library::WorkflowLibrary;
use kata_transport::transport::WorkerTransport;
use kata_transport::{InProcessTransport, WorkerPoolSupervisor};
use kata_types::config::{ApiAuthConfig, ApiConfig};
use kata_types::worker::WorkerInventory;
use smol_str::SmolStr;
use tower::ServiceExt;

fn test_config() -> ApiConfig {
    ApiConfig {
        bind: "127.0.0.1:0".into(),
        auth: ApiAuthConfig::Disabled {},
    }
}

fn health() -> Arc<SystemHealth> {
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    health
}

fn state_with_supervisor(supervisor: Arc<WorkerPoolSupervisor>) -> AppState {
    let library = Arc::new(WorkflowLibrary::new(vec![]));
    let executor = common::build_executor(supervisor, library);
    AppState::with_executor(health(), executor)
}

async fn get_workers(state: AppState) -> (StatusCode, WorkerInventory) {
    let server = ApiServer::build(&test_config(), state).unwrap();
    let router = server.into_router();
    let req = Request::builder()
        .uri("/api/v1/workers")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let inventory: WorkerInventory = serde_json::from_slice(&body).unwrap();
    (status, inventory)
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn workers_endpoint_returns_empty_list_without_executor() {
    let (status, inventory) = get_workers(AppState::new(health())).await;
    assert_eq!(status, StatusCode::OK);
    assert!(inventory.is_empty());
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn workers_endpoint_returns_sorted_supervisor_snapshot() {
    let supervisor = Arc::new(WorkerPoolSupervisor::new());
    let (z_home, _z_worker) = InProcessTransport::pair(8);
    let (a_home, _a_worker) = InProcessTransport::pair(8);
    let z_home: Arc<dyn WorkerTransport> = Arc::new(z_home);
    let a_home: Arc<dyn WorkerTransport> = Arc::new(a_home);

    supervisor.register_worker_with_containment(
        SmolStr::new("z-worker"),
        z_home,
        vec!["shell".to_string()],
        kata_workflow::test_harness::rig_worker_containment(),
    );
    supervisor.register_worker_with_containment(
        SmolStr::new("a-worker"),
        a_home,
        vec![
            "shell".to_string(),
            "agent:codex".to_string(),
            "agent:codex".to_string(),
        ],
        kata_workflow::test_harness::rig_worker_containment(),
    );
    supervisor
        .get_worker("a-worker")
        .unwrap()
        .active_assignments
        .store(2, Ordering::Relaxed);

    let (status, inventory) = get_workers(state_with_supervisor(supervisor)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        inventory.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(),
        vec!["a-worker", "z-worker"]
    );
    assert_eq!(
        inventory[0].capabilities,
        vec!["agent:codex".to_string(), "shell".to_string()]
    );
    assert_eq!(inventory[0].transport, "in_process");
    assert!(inventory[0].alive);
    assert_eq!(inventory[0].active_assignment_count, 2);
    assert_eq!(inventory[0].slots, 1);
    assert_eq!(inventory[1].slots, 1);
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn workers_endpoint_reports_registered_slots() {
    let supervisor = Arc::new(WorkerPoolSupervisor::new());
    let (home, _worker) = InProcessTransport::pair(8);
    supervisor.register_worker_with_containment_and_slots(
        SmolStr::new("wide-worker"),
        Arc::new(home),
        vec!["shell".to_string()],
        kata_workflow::test_harness::rig_worker_containment(),
        4,
    );

    let server = ApiServer::build(&test_config(), state_with_supervisor(supervisor)).unwrap();
    let req = Request::builder()
        .uri("/api/v1/workers")
        .body(Body::empty())
        .unwrap();
    let resp = server.into_router().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    // Read the raw JSON, not the shared type, so the wire key is what is asserted.
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json[0]["id"], "wide-worker");
    assert_eq!(json[0]["slots"], 4);
}

/// `cluster_status` reports each worker's `slots`, and sums capacity over LIVE
/// workers only: `slots_total` is the registered slots, `slots_available` the
/// slots not taken by an in-flight assignment, floored at zero per worker so an
/// over-committed worker cannot eat another's free slots.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn cluster_status_reports_slot_capacity_of_live_workers() {
    let supervisor = Arc::new(WorkerPoolSupervisor::new());
    let containment = kata_workflow::test_harness::rig_worker_containment;
    let (wide_home, _wide) = InProcessTransport::pair(8);
    let (over_home, _over) = InProcessTransport::pair(8);
    let (dead_home, _dead) = InProcessTransport::pair(8);
    let dead_home: Arc<dyn WorkerTransport> = Arc::new(dead_home);
    supervisor.register_worker_with_containment_and_slots(
        SmolStr::new("a-wide"),
        Arc::new(wide_home),
        vec![],
        containment(),
        4,
    );
    supervisor.register_worker_with_containment_and_slots(
        SmolStr::new("b-over"),
        Arc::new(over_home),
        vec![],
        containment(),
        2,
    );
    supervisor.register_worker_with_containment_and_slots(
        SmolStr::new("c-dead"),
        Arc::clone(&dead_home),
        vec![],
        containment(),
        8,
    );
    supervisor
        .get_worker("a-wide")
        .unwrap()
        .active_assignments
        .store(1, Ordering::Relaxed);
    supervisor
        .get_worker("b-over")
        .unwrap()
        .active_assignments
        .store(5, Ordering::Relaxed);
    dead_home.shutdown().await.unwrap();

    let library = Arc::new(WorkflowLibrary::new(vec![]));
    let executor = common::build_executor(supervisor, library);
    let status = kata_api::op_dispatch::invoke_operation(
        &executor,
        kata_op_contract::Operation::ClusterStatus,
        serde_json::json!({}),
    )
    .await
    .unwrap();

    assert_eq!(status["workers_total"], 3, "{status}");
    assert_eq!(status["workers_alive"], 2, "{status}");
    // a-wide 4 + b-over 2; the dead c-dead's 8 is excluded.
    assert_eq!(status["slots_total"], 6, "{status}");
    // a-wide 4-1 = 3; b-over 2-5 floors at 0.
    assert_eq!(status["slots_available"], 3, "{status}");
    let slots = status["workers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| {
            (
                w["worker_id"].as_str().unwrap(),
                w["slots"].as_u64().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(slots, vec![("a-wide", 4), ("b-over", 2), ("c-dead", 8)]);
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn workers_endpoint_has_no_provisioning_post_route() {
    let server = ApiServer::build(&test_config(), AppState::new(health())).unwrap();
    let router = server.into_router();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/workers")
        .body(Body::empty())
        .unwrap();

    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
}

kata_eval_child::eval_child_entry!();
