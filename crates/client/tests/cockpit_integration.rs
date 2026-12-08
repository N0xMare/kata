//! End-to-end SDK integration tests for the Live Execution Cockpit methods:
//! `execution_graph`, `execution_timeline`, `execution_diff`,
//! `subscribe_cockpit_frames`, and operator approval/rejection controls over a
//! real loopback `ApiServer`.

mod common;
use common::{SETTLE_BUDGET, SETTLE_POLL, boot_oci_server};

use std::time::{Duration, Instant};

use futures::StreamExt as _;
use kata_client::{EventFrame, ExecutionStatus, KataClientError};
use kata_test_utils::{MockAgentBackend, MockResponse};

#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn client_cockpit_methods_drive_graph_timeline_diff_and_sse_escrow() {
    let mock = MockAgentBackend::new();
    mock.push(MockResponse::Text("implemented feature".to_owned()));
    let (client, _boot) = boot_oci_server(&[], mock, Some("client-cockpit")).await;

    let starlark = r#"
work = stage(id = "work", agent = "default", prompt = "build feature")
workflow(
    "client-cockpit-wf",
    root = [work],
    cost_budget = cost_budget(mode = "warn", limit_usd = 1.25),
)
"#;
    let exec = client
        .run_starlark(starlark, Some("client-cockpit.star"))
        .await
        .expect("submit");
    let rec = exec
        .wait_for_terminal_with(SETTLE_BUDGET, SETTLE_POLL)
        .await
        .expect("wait terminal");
    assert_eq!(rec.status, ExecutionStatus::Completed);

    // 1. Typed execution_graph includes escrow ceiling from workflow bounds.
    let graph = client.execution_graph(exec.id()).await.expect("graph");
    assert_eq!(graph.execution_id, exec.id());
    assert_eq!(graph.status, "completed");
    let escrow = graph.escrow.expect("graph escrow present");
    assert_eq!(escrow.ceiling_microdollars, Some(1_250_000));
    assert_eq!(escrow.active_slices, 0);

    // 2. Typed execution_timeline returns transitions, stage logs, and escrow.
    let timeline = client
        .execution_timeline(exec.id(), Some("work"), Some(4096), Some(100))
        .await
        .expect("timeline");
    assert_eq!(timeline.execution_id, exec.id());
    assert_eq!(timeline.escrow.ceiling_microdollars, Some(1_250_000));
    assert!(
        timeline
            .events
            .iter()
            .any(|e| e.kind == "stage_transition" && e.stage.as_deref() == Some("work"))
    );
    assert_eq!(timeline.stage_logs.len(), 1);
    assert_eq!(timeline.stage_logs[0].stage, "work");

    // 3. Typed execution_diff returns available=false cleanly on non-isolated run.
    let diff = client
        .execution_diff(exec.id(), None, None)
        .await
        .expect("diff");
    assert!(!diff.available);
    assert!(diff.unavailable_reason.is_some());

    // 4. subscribe_cockpit_frames emits an initial EventFrame::Escrow frame.
    let mut stream = client
        .subscribe_cockpit_frames(exec.id(), None)
        .await
        .expect("subscribe cockpit");
    let mut saw_escrow = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(2), stream.next()).await {
            Ok(Some(Ok(EventFrame::Escrow(summary)))) => {
                assert_eq!(summary.execution_id, exec.id());
                assert_eq!(summary.ceiling_microdollars, Some(1_250_000));
                saw_escrow = true;
                break;
            }
            Ok(Some(Ok(_))) => {}
            _ => break,
        }
    }
    assert!(
        saw_escrow,
        "expected EventFrame::Escrow on subscribe_cockpit_frames"
    );

    // 5. Validation errors surface cleanly as 400.
    assert!(matches!(
        client
            .execution_diff(exec.id(), Some("../escape"), None)
            .await,
        Err(KataClientError::Api { status: 400, .. })
    ));
}

#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn client_cockpit_approve_and_reject_resolve_parked_gates() {
    let mock = MockAgentBackend::new();
    mock.push(MockResponse::Text("approved output".to_owned()));
    let (client, _boot) = boot_oci_server(&[], mock, Some("client-gate")).await;

    let gated = r#"
gate = stage(id = "gate", agent = "default", prompt = "deploy", approval = True)
workflow("client-gated", root = [gate])
"#;

    // Approve path
    let exec1 = client
        .run_starlark(gated, Some("gated1.star"))
        .await
        .expect("submit 1");
    let deadline = Instant::now() + SETTLE_BUDGET;
    let assign1 = loop {
        let g = client.execution_graph(exec1.id()).await.expect("graph");
        if let Some(p) = g.pending_approvals.first() {
            break p.assignment_id.clone();
        }
        assert!(Instant::now() < deadline, "gate 1 never parked");
        tokio::time::sleep(SETTLE_POLL).await;
    };
    client
        .approve(exec1.id(), &assign1)
        .await
        .expect("approve 1");
    let rec1 = exec1
        .wait_for_terminal_with(SETTLE_BUDGET, SETTLE_POLL)
        .await
        .expect("terminal 1");
    assert_eq!(rec1.status, ExecutionStatus::Completed);

    // Reject path
    let exec2 = client
        .run_starlark(gated, Some("gated2.star"))
        .await
        .expect("submit 2");
    let deadline2 = Instant::now() + SETTLE_BUDGET;
    let assign2 = loop {
        let approvals = client.list_approvals().await.expect("approvals");
        if let Some(p) = approvals.into_iter().find(|a| a.execution_id == exec2.id()) {
            break p.assignment_id;
        }
        assert!(Instant::now() < deadline2, "gate 2 never parked");
        tokio::time::sleep(SETTLE_POLL).await;
    };
    client
        .reject(exec2.id(), &assign2, "operator rejected in cockpit")
        .await
        .expect("reject 2");
    let rec2 = exec2
        .wait_for_terminal_with(SETTLE_BUDGET, SETTLE_POLL)
        .await
        .expect("terminal 2");
    assert_eq!(rec2.status, ExecutionStatus::Failed);
}

kata_eval_child::eval_child_entry!();
