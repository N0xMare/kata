//! Live Execution Cockpit REST & SSE integration tests driving a real Axum
//! router, real `WorkflowExecutor`, real `OperationalDb` + `CasStore`, and a
//! real colocated `JjBackend` workspace provider.

#![allow(clippy::large_futures)]

mod common;
use common::*;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use futures::StreamExt as _;
use kata_api::rest::cockpit::{
    ExecutionDiffResponse, ExecutionEscrowSummary, ExecutionTimelineResponse,
};
use kata_api::server::ApiServer;
use kata_api::state::AppState;
use kata_core::operational::{EscrowSliceRequest, GatewayScopeSpec};
use kata_core::{SubsystemHealth, SubsystemId, SystemHealth};
use kata_program::execution_program::compile_starlark_execution_program;
use kata_test_utils::disabled_auth_config;
use kata_types::agent::{SessionEvidence, SessionEvidenceEvent};
use kata_types::execution::ExecutionStatus;
use kata_types::ledger::ProgressEvent;
use serde_json::json;
use smol_str::SmolStr;
use tower::ServiceExt as _;
use ulid::Ulid;

fn build_router(executor: Arc<kata_api::executor::WorkflowExecutor>) -> Router {
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, executor).with_runtime_status("cockpit-test");
    ApiServer::build(&disabled_auth_config(), state)
        .expect("build api server")
        .into_router()
}

fn git(repo: &std::path::Path, args: &[&str]) -> String {
    let output = kata_test_utils::git::hermetic_git_in(repo)
        .args(args)
        .output()
        .expect("git runs");
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn parse_sse(buf: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for frame in buf.split("\n\n") {
        let mut event = None;
        let mut data = None;
        for line in frame.lines() {
            if let Some(rest) = line.strip_prefix("event:") {
                event = Some(rest.trim().to_owned());
            } else if let Some(rest) = line.strip_prefix("data:") {
                data = Some(rest.trim().to_owned());
            }
        }
        if let (Some(e), Some(d)) = (event, data) {
            out.push((e, d));
        }
    }
    out
}

#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn cockpit_timeline_exposes_transitions_session_evidence_and_bounded_log_tails() {
    let stack = boot_executor();
    stack.mock.push(kata_test_utils::MockResponse::Text(
        "built feature".to_owned(),
    ));
    let router = build_router(Arc::clone(&stack.executor));

    let starlark = r#"
work = stage(id = "work", agent = "default", prompt = "build feature")
workflow("cockpit-timeline-wf", root = [work])
"#;
    let program = compile_starlark_execution_program(starlark, "cockpit-timeline.star", &[])
        .expect("compile");
    let exec_id_str = stack
        .executor
        .submit_execution_program(program)
        .expect("submit");
    let record = wait_terminal(&stack.executor, &exec_id_str).await;
    assert_eq!(record.status, ExecutionStatus::Completed, "{record:?}");
    let exec_id = Ulid::from_string(&exec_id_str).unwrap();

    let attempts = stack.db.attempts_for_execution(exec_id).unwrap();
    let attempt_id = attempts
        .iter()
        .find(|a| a.row.stage_id == "work")
        .expect("work attempt")
        .row
        .attempt_id;

    let cas = stack.store.cas();
    let stdout_bytes = b"line-1\nline-2\nfinal-stage-output-tail\n";
    let stderr_bytes = b"warning: sample stderr line\n";
    let stdout_obj = cas.put_durable(stdout_bytes).expect("put stdout");
    let stderr_obj = cas.put_durable(stderr_bytes).expect("put stderr");

    let evidence = SessionEvidence {
        events: vec![
            SessionEvidenceEvent::ModelCall {
                model: SmolStr::new("claude-sonnet-4-6"),
                outcome: SmolStr::new("completed"),
            },
            SessionEvidenceEvent::ToolCall {
                id: SmolStr::new("toolu_01ABC"),
            },
            SessionEvidenceEvent::ToolResult {
                id: SmolStr::new("toolu_01ABC"),
                status: SmolStr::new("completed"),
            },
            SessionEvidenceEvent::CodeModeLimit {
                which: SmolStr::new("output"),
            },
        ],
        events_dropped: 2,
        scratch_commits: Vec::new(),
    };
    let evidence_bytes = serde_json::to_vec(&evidence).expect("serialize evidence");
    let evidence_obj = cas.put_durable(&evidence_bytes).expect("put evidence");

    let amended_output = json!({
        "kind": "capsule_result",
        "exit_code": 0,
        "content": "fallback content",
        "stdout_object_id": stdout_obj.object_id().to_string(),
        "stdout_size_bytes": stdout_bytes.len() as u64,
        "stderr_object_id": stderr_obj.object_id().to_string(),
        "stderr_size_bytes": stderr_bytes.len() as u64,
        "agent": {
            "adapter": "nanocode_anthropic",
            "model_reported": "claude-sonnet-4-6",
            "stop_reason": "end_turn",
            "session_evidence_object_id": evidence_obj.object_id().to_string(),
            "session_evidence_size_bytes": evidence_bytes.len() as u64,
        }
    });
    stack
        .db
        .amend_attempt_outcome(attempt_id, &serde_json::to_vec(&amended_output).unwrap())
        .expect("amend attempt outcome");

    let (status, body) = get_json(
        &router,
        &format!("/api/v1/executions/{exec_id_str}/timeline"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let timeline: ExecutionTimelineResponse = serde_json::from_value(body).expect("decode");

    assert_eq!(timeline.execution_id, exec_id_str);
    assert_eq!(timeline.workflow_name, "cockpit-timeline-wf");
    assert_eq!(timeline.status, "completed");
    assert!(
        timeline
            .events
            .iter()
            .any(|e| e.kind == "stage_transition" && e.stage.as_deref() == Some("work"))
    );
    assert!(timeline.events.iter().any(|e| e.kind == "model_call"
        && e.model.as_deref() == Some("claude-sonnet-4-6")
        && e.status.as_deref() == Some("completed")));
    assert!(
        timeline
            .events
            .iter()
            .any(|e| e.kind == "tool_call" && e.tool_call_id.as_deref() == Some("toolu_01ABC"))
    );
    assert!(timeline.events.iter().any(|e| e.kind == "tool_result"
        && e.tool_call_id.as_deref() == Some("toolu_01ABC")
        && e.status.as_deref() == Some("completed")));
    assert!(
        timeline
            .events
            .iter()
            .any(|e| e.kind == "code_mode_limit" && e.status.as_deref() == Some("output"))
    );

    assert_eq!(timeline.stage_logs.len(), 1);
    let log = &timeline.stage_logs[0];
    assert_eq!(log.stage, "work");
    assert_eq!(log.source, "cas_capture");
    assert_eq!(log.stdout_tail, "line-1\nline-2\nfinal-stage-output-tail\n");
    assert_eq!(log.stderr_tail, "warning: sample stderr line\n");
    assert!(!log.truncated);
    assert_eq!(log.tool_calls, 1);
    assert_eq!(log.model_calls, 1);
    assert_eq!(log.session_events_dropped, 2);
    assert_eq!(log.model_reported.as_deref(), Some("claude-sonnet-4-6"));
    assert_eq!(log.stop_reason.as_deref(), Some("end_turn"));

    // Bounded tail truncation via `?max_log_bytes=16`
    let (status, body) = get_json(
        &router,
        &format!("/api/v1/executions/{exec_id_str}/timeline?stage=work&max_log_bytes=16&limit=50"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let bounded: ExecutionTimelineResponse = serde_json::from_value(body).unwrap();
    assert_eq!(bounded.stage_logs.len(), 1);
    assert!(bounded.stage_logs[0].truncated);
    assert!(bounded.stage_logs[0].stdout_tail.len() <= 16);
    assert!(
        "line-1\nline-2\nfinal-stage-output-tail\n".ends_with(&bounded.stage_logs[0].stdout_tail)
    );

    // Live progress preview surfaces on an in-flight attempt
    let running_id = Ulid::new();
    let running_prog =
        compile_starlark_execution_program(starlark, "live-progress.star", &[]).expect("compile");
    stack
        .executor
        .execution_lifecycle()
        .put_current_program(running_id, &running_prog)
        .expect("admit running");
    let running_attempt =
        seed_dispatched_capsule_attempt_on_authority(&stack.executor, running_id, "work")
            .expect("seed attempt");
    stack.executor.emit_progress_for_test(ProgressEvent {
        execution_id: running_id,
        assignment_id: running_attempt,
        stage_name: SmolStr::new("work"),
        byte_offset: 128,
        preview: "compiling crate kata-api...".to_owned(),
        dropped: 0,
        at_ms: 1_700_000_000_000,
    });
    let (status, body) = get_json(
        &router,
        &format!("/api/v1/executions/{running_id}/timeline"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let live_tl: ExecutionTimelineResponse = serde_json::from_value(body).unwrap();
    assert_eq!(live_tl.stage_logs[0].source, "live_progress");
    assert_eq!(
        live_tl.stage_logs[0].stdout_tail,
        "compiling crate kata-api..."
    );
    assert_eq!(live_tl.stage_logs[0].byte_offset, Some(128));
    assert!(live_tl.events.iter().any(|e| e.kind == "stage_progress"
        && e.detail.as_deref() == Some("compiling crate kata-api...")));

    // Invalid bounds & unknown ids refuse 400 / 404.
    let (s, _) = get_json(
        &router,
        &format!("/api/v1/executions/{exec_id_str}/timeline?max_log_bytes=0"),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = get_json(
        &router,
        &format!("/api/v1/executions/{exec_id_str}/timeline?limit=0"),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = get_json(
        &router,
        &format!("/api/v1/executions/{}/timeline", Ulid::new()),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn cockpit_escrow_metrics_and_sse_stream_reflect_real_gateway_slices() {
    let stack = boot_executor();
    let router = build_router(Arc::clone(&stack.executor));

    let starlark = r#"
work = stage(id = "work", agent = "default", prompt = "analyze")
workflow(
    "escrow-cockpit-wf",
    root = [work],
    cost_budget = cost_budget(mode = "warn", limit_usd = 0.50),
    bounds = [token_bound(100000)],
)
"#;
    let program =
        compile_starlark_execution_program(starlark, "escrow-cockpit.star", &[]).expect("compile");
    let exec_id = Ulid::new();
    stack
        .executor
        .execution_lifecycle()
        .put_current_program(exec_id, &program)
        .expect("admit");
    let attempt_id = seed_dispatched_capsule_attempt_on_authority(&stack.executor, exec_id, "work")
        .expect("seed attempt");

    let scope_id = format!("exec:{exec_id}");
    stack
        .db
        .escrow_gateway_slice(&EscrowSliceRequest {
            slice_id: "slice-cockpit-01".to_owned(),
            execution_id: exec_id,
            attempt_id,
            node_id: "node-test".to_owned(),
            node_public_key_hex: "00".repeat(32),
            node_incarnation: 1,
            gateway_id: "gw-default".to_owned(),
            protocol: "anthropic_messages".to_owned(),
            login_mode: "api_key".to_owned(),
            scopes: vec![GatewayScopeSpec {
                scope_id: scope_id.clone(),
                token_limit: Some(100_000),
                cost_limit_micros: Some(500_000),
            }],
            desired_chunk_tokens: 20_000,
            desired_chunk_cost_micros: 120_000,
            deadline_unix_ms: i64::MAX / 2,
        })
        .expect("escrow gateway slice");
    stack
        .db
        .confirm_gateway_slice_open("slice-cockpit-01", 1)
        .expect("confirm open");

    let exec_id_str = exec_id.to_string();

    // 1. Graph endpoint exposes live escrow metrics alongside DAG nodes.
    let (status, graph) =
        get_json(&router, &format!("/api/v1/executions/{exec_id_str}/graph")).await;
    assert_eq!(status, StatusCode::OK, "{graph}");
    let escrow: ExecutionEscrowSummary =
        serde_json::from_value(graph["escrow"].clone()).expect("graph escrow decodes");
    assert_eq!(escrow.execution_id, exec_id_str);
    assert_eq!(escrow.ceiling_microdollars, Some(500_000));
    assert_eq!(escrow.reserved_microdollars, 120_000);
    assert_eq!(escrow.settled_microdollars, 0);
    assert_eq!(escrow.remaining_microdollars, Some(380_000));
    assert_eq!(escrow.active_slices, 1);
    assert_eq!(escrow.token_ceiling, Some(100_000));
    assert_eq!(escrow.tokens_reserved, 20_000);
    assert_eq!(escrow.tokens_remaining, Some(80_000));
    assert!(!escrow.frozen);
    assert_eq!(escrow.scopes.len(), 1);
    assert_eq!(escrow.scopes[0].scope_id, scope_id);
    assert_eq!(escrow.slices.len(), 1);
    assert_eq!(escrow.slices[0].slice_id, "slice-cockpit-01");
    assert_eq!(escrow.slices[0].status, "open");
    assert_eq!(escrow.slices[0].stage_id, "work");

    // 2. Live SSE cockpit subscription emits `event: escrow` immediately on attach.
    let sse_req = Request::builder()
        .uri(format!(
            "/api/v1/events?execution_id={exec_id_str}&cockpit=true"
        ))
        .body(Body::empty())
        .unwrap();
    let resp = router.clone().oneshot(sse_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut data_stream = resp.into_body().into_data_stream();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut raw_buf = String::new();
    let (ev_name, ev_data) = loop {
        if let Some(found) = parse_sse(&raw_buf)
            .into_iter()
            .find(|(name, _)| name == "escrow")
        {
            break found;
        }
        let remaining = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .expect("expected event: escrow frame before timeout");
        let chunk = tokio::time::timeout(remaining, data_stream.next())
            .await
            .expect("escrow frame arrives promptly")
            .expect("stream yields chunk")
            .expect("body bytes");
        raw_buf.push_str(&String::from_utf8_lossy(&chunk));
    };
    assert_eq!(ev_name, "escrow");
    let sse_escrow: ExecutionEscrowSummary =
        serde_json::from_str(&ev_data).expect("decode SSE escrow JSON");
    assert_eq!(sse_escrow.ceiling_microdollars, Some(500_000));
    assert_eq!(sse_escrow.reserved_microdollars, 120_000);
    assert_eq!(sse_escrow.remaining_microdollars, Some(380_000));
    assert_eq!(sse_escrow.active_slices, 1);

    // 3. Invalid execution_id with `?cockpit=true` fails closed with 400.
    let (bad_status, _) = get_json(
        &router,
        "/api/v1/events?execution_id=not-a-ulid&cockpit=true",
    )
    .await;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);
}

#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn cockpit_diff_returns_real_bounded_unified_diff_matching_git() {
    use kata_vcs::{JjBackend, VcsBackend};

    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    kata_test_utils::git::init_git_repo_at(&repo);
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(repo.join("src/lib.rs"), "pub fn base() -> i32 { 1 }\n").unwrap();
    kata_test_utils::git::run_git(&repo, &["add", "-A"]);
    kata_test_utils::git::run_git(&repo, &["commit", "-q", "-m", "base"]);
    let base = git(&repo, &["rev-parse", "main"]).trim().to_owned();

    let backend = Arc::new(<JjBackend as VcsBackend>::open(&repo).expect("open jj"));
    let provider: Arc<dyn kata_effects_contract::ExecutionWorkspaceProvider> =
        Arc::clone(&backend) as Arc<dyn kata_effects_contract::ExecutionWorkspaceProvider>;

    let stack = boot_executor_with_custom_ledger(
        kata_core::InFlightLedger::in_memory(),
        Some(Arc::clone(&provider)),
        None,
    );
    stack
        .mock
        .push(kata_test_utils::MockResponse::Text("ok".to_owned()));
    let router = build_router(Arc::clone(&stack.executor));

    // Case 1: Non-isolated run reports `available: false` cleanly (HTTP 200).
    let plain_starlark = r#"
only = stage(id = "only", agent = "default", prompt = "hi")
workflow("plain-no-diff", root = [only])
"#;
    let plain_prog =
        compile_starlark_execution_program(plain_starlark, "plain.star", &[]).expect("compile");
    let plain_id = stack
        .executor
        .submit_execution_program(plain_prog)
        .expect("submit plain");
    wait_terminal(&stack.executor, &plain_id).await;

    let (status, body) = get_json(&router, &format!("/api/v1/executions/{plain_id}/diff")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let plain_diff: ExecutionDiffResponse = serde_json::from_value(body).unwrap();
    assert!(!plain_diff.available);
    assert!(plain_diff.unavailable_reason.is_some());
    assert!(plain_diff.diff.is_empty());
    assert!(plain_diff.changed_files.is_empty());

    // Case 2: Isolated execution with real committed candidate edits in jj/git.
    let iso_starlark = r#"
work = stage(id = "work", agent = "default", prompt = "edit")
workflow("iso-diff-wf", root = [work], worktree_isolated = True)
"#;
    let iso_prog =
        compile_starlark_execution_program(iso_starlark, "iso.star", &[]).expect("compile");
    let exec_id = Ulid::new();
    let key = kata_effects_contract::ExecutionWorkspaceKey::execution(exec_id);
    let target = kata_vcs::test_support::resolve_trunk_target(provider.as_ref(), &key)
        .expect("resolve trunk target");
    stack
        .executor
        .execution_lifecycle()
        .put_current_program_with_target(exec_id, &iso_prog, target)
        .expect("admit isolated");

    let ws = kata_vcs::test_support::create_trunk_workspace(provider.as_ref(), &key)
        .expect("create workspace")
        .path;
    std::fs::write(
        ws.join("src/lib.rs"),
        "pub fn base() -> i32 { 1 }\npub fn live_cockpit() -> bool { true }\n",
    )
    .unwrap();
    std::fs::create_dir_all(ws.join("docs")).unwrap();
    std::fs::write(ws.join("docs/notes.md"), "# Cockpit Notes\n").unwrap();
    backend
        .commit(&kata_types::AgentId(exec_id), "candidate edit")
        .expect("commit candidate");
    let candidate = provider
        .workspace_effect_candidate_commit(&key)
        .expect("candidate lookup")
        .expect("candidate commit sha");

    let seed = kata_core::work_tree::declare_empty_tree(&stack.db, stack.store.cas(), exec_id)
        .expect("declare empty tree");
    stack
        .db
        .record_work_tree_head(exec_id, &base, seed.id().0.0, &candidate)
        .expect("record head");
    rusqlite::Connection::open(stack.op_path.as_ref().expect("op path"))
        .unwrap()
        .execute(
            "UPDATE execution_work_tree_heads SET head_seq = 1 WHERE execution_id = ?1",
            [exec_id.to_bytes().as_slice()],
        )
        .unwrap();

    let exec_id_str = exec_id.to_string();
    let (status, body) = get_json(&router, &format!("/api/v1/executions/{exec_id_str}/diff")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let full: ExecutionDiffResponse = serde_json::from_value(body).unwrap();
    assert!(full.available, "{full:?}");
    assert_eq!(full.base_commit.as_deref(), Some(base.as_str()));
    assert_eq!(full.head_commit.as_deref(), Some(candidate.as_str()));
    assert_eq!(full.changed_files, vec!["docs/notes.md", "src/lib.rs"]);
    assert!(
        full.diff
            .contains("+pub fn live_cockpit() -> bool { true }"),
        "diff must carry real unified additions: {}",
        full.diff
    );
    assert!(full.diff.contains("@@"));
    assert!(!full.truncated);

    // Path-filtered diff narrows cleanly.
    let (status, body) = get_json(
        &router,
        &format!("/api/v1/executions/{exec_id_str}/diff?path=src/lib.rs"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let narrowed: ExecutionDiffResponse = serde_json::from_value(body).unwrap();
    assert_eq!(narrowed.changed_files, vec!["src/lib.rs"]);
    assert!(narrowed.diff.contains("live_cockpit"));
    assert!(!narrowed.diff.contains("Cockpit Notes"));

    // Bounded max_bytes truncates cleanly.
    let (status, body) = get_json(
        &router,
        &format!("/api/v1/executions/{exec_id_str}/diff?max_bytes=24"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let tiny: ExecutionDiffResponse = serde_json::from_value(body).unwrap();
    assert!(tiny.truncated);
    assert!(tiny.diff.len() <= 24);
    assert!(tiny.total_bytes.is_none());

    // Traversal and bad max_bytes refuse 400.
    let (s, _) = get_json(
        &router,
        &format!("/api/v1/executions/{exec_id_str}/diff?path=../etc/passwd"),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = get_json(
        &router,
        &format!("/api/v1/executions/{exec_id_str}/diff?max_bytes=0"),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn cockpit_operator_controls_approve_and_reject_end_to_end() {
    let stack = boot_executor();
    stack.mock.push(kata_test_utils::MockResponse::Text(
        "approved change".to_owned(),
    ));
    let router = build_router(Arc::clone(&stack.executor));

    let gated_starlark = r#"
gated = stage(
    id = "gated",
    agent = "default",
    prompt = "sensitive change",
    approval = True,
)
workflow("gated-cockpit-wf", root = [gated])
"#;

    // 1. Approve flow
    let prog1 =
        compile_starlark_execution_program(gated_starlark, "gated1.star", &[]).expect("compile");
    let id1 = stack
        .executor
        .submit_execution_program(prog1)
        .expect("submit 1");
    let deadline = Instant::now() + Duration::from_secs(15);
    let assignment1 = loop {
        let (status, graph) = get_json(&router, &format!("/api/v1/executions/{id1}/graph")).await;
        assert_eq!(status, StatusCode::OK, "{graph}");
        if let Some(pending) = graph["pending_approvals"]
            .as_array()
            .and_then(|a| a.first())
        {
            assert_eq!(pending["stage_name"], "gated");
            break pending["assignment_id"].as_str().unwrap().to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "gate never parked for {id1}: graph={graph}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let (approve_status, approve_body) = post_json(
        &router,
        &format!("/api/v1/executions/{id1}/approve"),
        json!({ "assignment_id": assignment1 }),
    )
    .await;
    assert_eq!(approve_status, StatusCode::OK, "{approve_body}");
    let rec1 = wait_terminal(&stack.executor, &id1).await;
    assert_eq!(rec1.status, ExecutionStatus::Completed, "{rec1:?}");

    // 2. Reject flow
    let prog2 =
        compile_starlark_execution_program(gated_starlark, "gated2.star", &[]).expect("compile");
    let id2 = stack
        .executor
        .submit_execution_program(prog2)
        .expect("submit 2");
    let deadline2 = Instant::now() + Duration::from_secs(15);
    let assignment2 = loop {
        let (status, approvals) = get_json(&router, "/api/v1/approvals").await;
        assert_eq!(status, StatusCode::OK);
        if let Some(pending) = approvals
            .as_array()
            .and_then(|a| a.iter().find(|item| item["execution_id"] == id2))
        {
            break pending["assignment_id"].as_str().unwrap().to_owned();
        }
        assert!(Instant::now() < deadline2, "gate never parked for {id2}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let (reject_status, reject_body) = post_json(
        &router,
        &format!("/api/v1/executions/{id2}/reject"),
        json!({ "assignment_id": assignment2, "reason": "needs more tests" }),
    )
    .await;
    assert_eq!(reject_status, StatusCode::OK, "{reject_body}");
    let rec2 = wait_terminal(&stack.executor, &id2).await;
    assert_eq!(rec2.status, ExecutionStatus::Failed, "{rec2:?}");
    assert!(
        rec2.error
            .as_deref()
            .is_some_and(|err| err.contains("needs more tests")),
        "rejection reason must propagate onto record: {rec2:?}"
    );
}

kata_eval_child::eval_child_entry!();
