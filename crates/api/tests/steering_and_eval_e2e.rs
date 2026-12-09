//! End-to-end API, durability, RBAC, audit, A/B compare, and Starlark `ab_eval`
//! proofs for Phase 3A-2 (Durable Steering + A/B Eval Matrix).
//!
//! Every durability assertion reads `operational.db` through a SECOND raw
//! read-only `rusqlite::Connection` and verifies live transport frames off the
//! worker end of `InProcessTransport` — never asking kata whether kata worked.

#![allow(clippy::large_futures)]

mod common;
use common::*;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{self, Method, Request, StatusCode};
use kata_api::executor::WorkflowExecutor;
use kata_api::rest::cockpit::ExecutionTimelineResponse;
use kata_api::server::ApiServer;
use kata_api::state::AppState;
use kata_core::operational::{EscrowSliceRequest, GatewayScopeSpec};
use kata_core::{SubsystemHealth, SubsystemId, SystemHealth};
use kata_crypto::{SigningKey, encode_api_token, mint_api_token};
use kata_program::execution_program::compile_starlark_execution_program;
use kata_program::test_harness::install_rig_agents;
use kata_transport::types::{DispatchFrame, WorkerControl};
use kata_types::config::{ApiAuthConfig, ApiConfig};
use kata_types::execution::{ExecutionEvidence, ExecutionRecord, ExecutionStatus};
use kata_types::identity::ApiScope;
use kata_types::steering::{
    ExecutionComparisonResponse, MAX_STEERING_GUIDANCE_BYTES, SteerExecutionResponse, SteeringKind,
    steering_guidance_digest,
};
use kata_types::workflow::StageId;
use kata_workflow::capsule_assembly::RenderedCommand;
use kata_workflow::test_harness::{OciNodeRig, rig_program_names, rig_worker_caps};
use rusqlite::{Connection, OpenFlags};
use serde_json::json;
use smol_str::SmolStr;
use tower::ServiceExt as _;
use ulid::Ulid;

const EVENT_DEADLINE: Duration = Duration::from_secs(20);

fn home_key() -> SigningKey {
    SigningKey::from_seed([0x31u8; 32])
}

fn signed_config() -> ApiConfig {
    let parent = std::env::temp_dir().join("kata-test-verifying-keys");
    std::fs::create_dir_all(&parent).expect("verifying-key dir");
    let file = tempfile::NamedTempFile::new_in(&parent).expect("verifying-key file");
    std::fs::write(
        file.path(),
        hex::encode(home_key().verifying_key().to_bytes()),
    )
    .expect("write verifying key");
    ApiConfig {
        bind: "127.0.0.1:0".into(),
        auth: ApiAuthConfig::SignedToken {
            verifying_key_env: None,
            verifying_key_file: Some(file.into_temp_path().keep().expect("keep key file")),
        },
    }
}

fn bearer(scope: ApiScope, issued_for: &str) -> String {
    let token = mint_api_token(
        &home_key(),
        scope,
        issued_for,
        chrono::Utc::now() - chrono::Duration::hours(1),
        None,
    )
    .expect("mint token");
    format!("Bearer {}", encode_api_token(&token))
}

fn raw_ro(path: &Path) -> Connection {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("open operational.db read-only")
}

async fn send_authed(
    router: &Router,
    method: Method,
    uri: &str,
    auth: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(http::header::AUTHORIZATION, auth);
    let payload = match body {
        Some(val) => {
            builder = builder.header(http::header::CONTENT_TYPE, "application/json");
            Body::from(val.to_string())
        }
        None => Body::empty(),
    };
    let resp = router
        .clone()
        .oneshot(builder.body(payload).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
    };
    (status, json)
}

fn read_steering_evidence_ro(op_path: &Path, execution_id: Ulid) -> Vec<ExecutionEvidence> {
    let conn = raw_ro(op_path);
    let mut stmt = conn
        .prepare(
            "SELECT e.evidence_json \
             FROM execution_evidence e \
             JOIN execution_evidence_claims c ON c.evidence_id = e.evidence_id \
             WHERE c.execution_id = ?1 AND c.claim_key LIKE 'steering:seq:%' \
             ORDER BY c.created_at_ms ASC, c.claim_key ASC",
        )
        .expect("prepare execution_evidence query");
    stmt.query_map([execution_id.to_bytes().as_slice()], |row| {
        let raw: Vec<u8> = row.get(0)?;
        Ok(raw)
    })
    .expect("query execution_evidence")
    .map(|row| {
        let bytes = row.expect("evidence row");
        let rec: kata_core::ExecutionEvidenceRecord =
            serde_json::from_slice(&bytes).expect("decode ExecutionEvidenceRecord");
        rec.evidence
    })
    .collect()
}

fn read_audit_rows_ro(op_path: &Path) -> Vec<(String, String, Option<String>, i64, String)> {
    let conn = raw_ro(op_path);
    let mut stmt = conn
        .prepare(
            "SELECT method, route_template, target_id, status_code, detail \
             FROM api_audit_log ORDER BY seq ASC",
        )
        .expect("prepare api_audit_log query");
    stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, String>(4)?,
        ))
    })
    .expect("query api_audit_log")
    .map(|row| row.expect("audit row"))
    .collect()
}

// ---------------------------------------------------------------------------
// 1. Durable approval-gate guidance (<= 16 KiB) + SQLite + downstream + audit
// ---------------------------------------------------------------------------

#[kata_test_utils::kata_timeout(secs = 45)]
#[tokio::test]
async fn approval_gate_guidance_persists_durably_in_sqlite_surfaces_to_downstream_and_audits_digest()
 {
    kata_types::node_profile::mark_node_installed();
    let dir = tempfile::tempdir().unwrap();
    let rig = OciNodeRig::open(dir.path());
    rig.declare_bound_environment();

    let starlark = r#"
deploy = stage(
    id = "deploy",
    run = "echo deploying with {{ external_inputs.guidance.items }}",
    approval = True,
)
workflow(
    "guided-approval-wf",
    root = [deploy],
    external_input_channels = [
        channel("approval_guidance", expose_as = "guidance", max_items = 4),
    ],
    max_external_input_channels = 1,
)
"#;
    let program =
        compile_starlark_execution_program(starlark, "guided-approval.star", &[]).expect("compile");
    let execution = Ulid::new();
    let runner = rig.runner(&program, execution);
    let directive = rig.directive(&program, "deploy", execution).await;
    let prompt = program.stages[&StageId(SmolStr::new("deploy"))]
        .op
        .prompt_template
        .clone();
    runner
        .submit_stage_as_capsule_for_test(
            &SmolStr::new("deploy"),
            directive,
            &RenderedCommand::rendered(prompt),
        )
        .await
        .expect("gate parks");
    rig.dispatcher
        .execution_lifecycle()
        .mark_running_after_admission(execution)
        .unwrap();

    let attempt_bytes: Vec<u8> = raw_ro(&rig.op_path)
        .query_row("SELECT attempt_id FROM attempts", [], |row| row.get(0))
        .unwrap();
    let gate_id = Ulid::from_bytes(attempt_bytes.try_into().unwrap());

    let executor = Arc::new(
        WorkflowExecutor::new(Arc::clone(&rig.dispatcher), Arc::clone(&rig.supervisor))
            .with_execution_lifecycle(rig.dispatcher.execution_lifecycle()),
    );
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, Arc::clone(&executor));
    let router = ApiServer::build(&signed_config(), state)
        .expect("build signed server")
        .into_router();

    let op_auth = bearer(ApiScope::Operator, "approval-op");
    let submitter_auth = bearer(ApiScope::Submitter, "approval-sub");
    let gate_url = format!("/api/v1/approvals/{gate_id}/approve");

    // RBAC: Submitter is refused 403 on POST /api/v1/approvals/{gate_id}/approve.
    let (status, _) = send_authed(
        &router,
        Method::POST,
        &gate_url,
        &submitter_auth,
        Some(json!({ "guidance": "unauthorized steer" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Fail-closed 400 validation: > 16 KiB, embedded NUL, and whitespace-only.
    let oversize = "x".repeat(MAX_STEERING_GUIDANCE_BYTES + 1);
    for bad in [oversize, "has\0nul".to_owned(), "   \t\n ".to_owned()] {
        let (status, body) = send_authed(
            &router,
            Method::POST,
            &gate_url,
            &op_auth,
            Some(json!({ "guidance": bad })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "invalid guidance must fail closed 400: {body}"
        );
    }

    // Valid approval with durable operator guidance.
    const GUIDANCE: &str = "Use blue-green rollout and verify /healthz before shifting traffic";
    let expected_digest = steering_guidance_digest(GUIDANCE);
    let (status, body) = send_authed(
        &router,
        Method::POST,
        &gate_url,
        &op_auth,
        Some(json!({ "guidance": GUIDANCE })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "approved");
    assert_eq!(body["execution_id"], execution.to_string());
    assert_eq!(body["assignment_id"], gate_id.to_string());
    assert_eq!(body["steering_seq"], 1);
    assert_eq!(body["guidance_bytes"], GUIDANCE.len());
    assert_eq!(body["guidance_digest"], expected_digest);

    // Worker transport receives the approved capsule frame.
    let DispatchFrame::Capsule(dispatched) =
        tokio::time::timeout(EVENT_DEADLINE, rig.worker_side.recv_frame())
            .await
            .expect("capsule dispatched")
            .expect("frame decoded");
    assert_eq!(dispatched.attempt_id, gate_id);

    // Independent assertion #1: second read-only SQLite handle verifies durable
    // steering + approval_guidance external-input projection persisted in operational.db.
    let rows = read_steering_evidence_ro(&rig.op_path, execution);
    assert_eq!(rows.len(), 1, "expected 1 steering evidence row: {rows:?}");
    let ev = &rows[0];
    assert_eq!(ev.steering.len(), 1);
    assert_eq!(ev.steering[0].kind, SteeringKind::ApprovalGuidance);
    assert_eq!(ev.steering[0].seq, 1);
    assert_eq!(ev.steering[0].guidance, GUIDANCE);
    assert_eq!(ev.steering[0].guidance_digest, expected_digest);
    assert_eq!(
        ev.external_inputs.len(),
        1,
        "approval_guidance channel must receive deterministic external input: {ev:?}"
    );
    assert_eq!(ev.external_inputs[0].channel, "approval_guidance");
    assert_eq!(ev.external_inputs[0].text, GUIDANCE);

    // Independent assertion #2: api_audit_log carries length + digest, NEVER raw body!
    let audit = read_audit_rows_ro(&rig.op_path);
    let approve_row = audit
        .iter()
        .find(|(method, route, target, code, _)| {
            method == "POST"
                && route == "/api/v1/approvals/{gate_id}/approve"
                && target.as_deref() == Some(execution.to_string().as_str())
                && *code == 200
        })
        .expect("audit row for approved gate");
    assert!(
        approve_row.4.contains(&format!("bytes={}", GUIDANCE.len())),
        "audit detail must record bytes: {}",
        approve_row.4
    );
    let digest_prefix = expected_digest
        .strip_prefix("blake3:")
        .unwrap_or(&expected_digest);
    assert!(
        approve_row
            .4
            .contains(&format!("blake3={}", &digest_prefix[..16])),
        "audit detail must record blake3 digest prefix: {}",
        approve_row.4
    );
    assert!(
        !approve_row.4.contains("blue-green rollout"),
        "audit log must NEVER store raw unbounded guidance body: {}",
        approve_row.4
    );

    // Independent assertion #3: GET /executions/{id} and /timeline project the guidance.
    let viewer_auth = bearer(ApiScope::Viewer, "approval-viewer");
    let (status, rec_json) = send_authed(
        &router,
        Method::GET,
        &format!("/api/v1/executions/{execution}"),
        &viewer_auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rec_json}");
    let rec: ExecutionRecord = serde_json::from_value(rec_json).expect("decode record");
    assert_eq!(rec.evidence.steering.len(), 1);
    assert_eq!(rec.evidence.steering[0].guidance, GUIDANCE);
    assert!(
        rec.evidence
            .external_inputs
            .iter()
            .any(|inp| inp.channel == "approval_guidance" && inp.text == GUIDANCE)
    );

    let (status, tl_json) = send_authed(
        &router,
        Method::GET,
        &format!("/api/v1/executions/{execution}/timeline"),
        &viewer_auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tl_json}");
    let tl: ExecutionTimelineResponse = serde_json::from_value(tl_json).expect("decode timeline");
    assert!(
        tl.events.iter().any(|ev| ev.kind == "steering_recorded"
            && ev.status.as_deref() == Some("approval_guidance")),
        "timeline must project steering_recorded event: {:?}",
        tl.events
    );

    // Independent assertion #4 (idempotency & zero post-approval mutation):
    // retrying POST /api/v1/approvals/{gate_id}/approve with DIFFERENT guidance
    // hits AlreadyApproved, returns the ORIGINAL guidance metadata, and writes
    // zero duplicate/mutated rows to operational.db.
    let (status, retry_body) = send_authed(
        &router,
        Method::POST,
        &gate_url,
        &op_auth,
        Some(json!({ "guidance": "LATE_RETRY_MUST_NOT_OVERWRITE_ORIGINAL" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retry_body}");
    assert_eq!(retry_body["steering_seq"], 1);
    assert_eq!(retry_body["guidance_bytes"], GUIDANCE.len());
    assert_eq!(retry_body["guidance_digest"], expected_digest);
    let rows_after_retry = read_steering_evidence_ro(&rig.op_path, execution);
    assert_eq!(
        rows_after_retry.len(),
        1,
        "idempotent AlreadyApproved retry must never write a second steering row"
    );
    assert_eq!(rows_after_retry[0].steering[0].guidance, GUIDANCE);
}

// ---------------------------------------------------------------------------
// 1b. Expansion gate: atomic guidance + zero post-approval mutation on retry
// ---------------------------------------------------------------------------

#[kata_test_utils::kata_timeout(secs = 45)]
#[tokio::test]
async fn expansion_gate_approval_cannot_mutate_guidance_after_decision() {
    use kata_core::operational::{ExpansionSpec, MainAttemptSpec, OccurrenceBinding};
    use kata_types::execution_contract::{OccurrenceRef, OperationContractId, OperationPath};
    use kata_types::primitives::ContentHash;
    use kata_types::workflow::ExecutionId;

    kata_types::node_profile::mark_node_installed();
    let dir = tempfile::tempdir().unwrap();
    let rig = OciNodeRig::open(dir.path());
    rig.declare_bound_environment();

    let starlark = r#"
work = stage(id = "work", run = "echo ok")
workflow("exp-gate-guidance-wf", root = [work])
"#;
    let program = compile_starlark_execution_program(starlark, "exp-gate.star", &[]).unwrap();
    let execution = Ulid::new();
    let _runner = rig.runner(&program, execution);
    rig.dispatcher
        .execution_lifecycle()
        .mark_running_after_admission(execution)
        .unwrap();

    let path = OperationPath(vec![7]);
    let spec = MainAttemptSpec {
        stage_id: path.program_operation_stage_id(),
        occurrence: OccurrenceBinding::new(
            OccurrenceRef::new(
                ExecutionId(execution),
                program.program_hash,
                OperationContractId(ContentHash::new([0x5E; 32])),
                path.clone(),
            ),
            None,
            None,
        ),
    };
    let expansion = ExpansionSpec {
        operation: hex::encode(spec.occurrence.operation_contract_id()),
        path,
        stage: "work".to_owned(),
        template: vec![OperationPath(vec![8])],
        maximum: 3,
        policy: hex::encode([0x9E; 32]),
    };
    let gate_id = Ulid::new();
    rig.db
        .claim_expansion_attempt(gate_id, &spec, &expansion)
        .expect("claim expansion attempt");
    rig.db
        .park_expansion_attempt(
            gate_id,
            "loop bound spent",
            &json!({
                "expansion": {
                    "operation": expansion.operation,
                    "path": spec.stage_id,
                    "stage": "work",
                    "resolution": {"outcome": "exhausted", "iterations": 1, "on_max": "escalate"},
                    "members": [],
                    "verdicts": [{"iteration": 0, "verdict": "refine", "feedback": "more"}]
                }
            }),
        )
        .expect("park expansion gate")
        .expect("attempt was live to park");

    let executor = Arc::new(
        WorkflowExecutor::new(Arc::clone(&rig.dispatcher), Arc::clone(&rig.supervisor))
            .with_execution_lifecycle(rig.dispatcher.execution_lifecycle()),
    );
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let router = ApiServer::build(&signed_config(), AppState::with_executor(health, executor))
        .unwrap()
        .into_router();
    let op_auth = bearer(ApiScope::Operator, "exp-op");
    let gate_url = format!("/api/v1/approvals/{gate_id}/approve");

    // 1. Approve WITHOUT guidance.
    let (status, first) =
        send_authed(&router, Method::POST, &gate_url, &op_auth, Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert!(first.get("steering_seq").is_none() || first["steering_seq"].is_null());

    // 2. Retry approve WITH guidance — must be an idempotent no-op with ZERO mutation!
    let (status, retry) = send_authed(
        &router,
        Method::POST,
        &gate_url,
        &op_auth,
        Some(json!({ "guidance": "POST_APPROVAL_MUTATION_MUST_NOT_LAND" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retry}");
    assert!(
        retry.get("steering_seq").is_none() || retry["steering_seq"].is_null(),
        "post-approval retry on unguided expansion gate must not invent steering_seq: {retry}"
    );
    assert!(
        read_steering_evidence_ro(&rig.op_path, execution).is_empty(),
        "operational.db must contain zero steering rows after post-approval retry"
    );
}

// ---------------------------------------------------------------------------
// 1c. Concurrent atomic steering (>64 writers): zero retry cliff & monotonic ts
// ---------------------------------------------------------------------------

#[kata_test_utils::kata_timeout(secs = 45)]
#[test]
fn concurrent_atomic_steering_allocates_monotonic_seq_and_timestamps_above_64() {
    use kata_core::operational::SteeringWrite;

    kata_types::node_profile::mark_node_installed();
    let dir = tempfile::tempdir().unwrap();
    let rig = OciNodeRig::open(dir.path());
    rig.declare_bound_environment();

    let starlark = r#"
work = stage(id = "work", run = "echo ok")
workflow("concurrent-steer-wf", root = [work])
"#;
    let program =
        compile_starlark_execution_program(starlark, "concurrent-steer.star", &[]).unwrap();
    let execution = Ulid::new();
    let _runner = rig.runner(&program, execution);

    const TOTAL: usize = 80;
    const THREADS: usize = 8;
    const PER_THREAD: usize = TOTAL / THREADS;

    let mut handles = Vec::with_capacity(THREADS);
    for t in 0..THREADS {
        let db = Arc::clone(&rig.db);
        handles.push(std::thread::spawn(move || {
            let mut seqs = Vec::with_capacity(PER_THREAD);
            for i in 0..PER_THREAD {
                let text = format!("concurrent steer worker={t} iter={i}");
                let rec = db
                    .append_steering_evidence_atomic(
                        execution,
                        &SteeringWrite {
                            kind: SteeringKind::LiveTurn,
                            assignment_id: None,
                            guidance: &text,
                            principal: None,
                            delivered_to_worker: Some("w1"),
                            extra_external_inputs: &[],
                        },
                    )
                    .expect("atomic steering write must never exhaust retries");
                seqs.push(rec.evidence.steering[0].seq);
            }
            seqs
        }));
    }

    let mut all_seqs: Vec<u64> = handles
        .into_iter()
        .flat_map(|h| h.join().expect("steer thread joins"))
        .collect();
    all_seqs.sort_unstable();
    let expected: Vec<u64> = (1..=(TOTAL as u64)).collect();
    assert_eq!(
        all_seqs, expected,
        "80 concurrent steers must allocate exact 1..=80"
    );

    // Independently verify via second read-only SQLite handle that timestamps are
    // monotonically non-decreasing with sequence number.
    let mut rows: Vec<(u64, u64)> = read_steering_evidence_ro(&rig.op_path, execution)
        .into_iter()
        .map(|ev| {
            let s = &ev.steering[0];
            (s.seq, s.recorded_at_ms)
        })
        .collect();
    assert_eq!(rows.len(), TOTAL);
    rows.sort_by_key(|(seq, _)| *seq);
    for window in rows.windows(2) {
        assert_eq!(window[0].0 + 1, window[1].0);
        assert!(
            window[0].1 <= window[1].1,
            "recorded_at_ms must be monotonically non-decreasing: {:?} > {:?}",
            window[0],
            window[1]
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Live steer endpoint: RBAC (Operator), validation (<= 16 KiB), 409 no-active
// ---------------------------------------------------------------------------

#[kata_test_utils::kata_timeout(secs = 45)]
#[tokio::test(flavor = "multi_thread")]
async fn live_steer_endpoint_enforces_operator_rbac_validation_and_409_without_active_attempt() {
    let stack = boot_executor();
    stack.mock.push(kata_test_utils::MockResponse::Text(
        "completed ok".to_owned(),
    ));

    let starlark = r#"
work = stage(id = "work", agent = "default", prompt = "do work")
workflow("steer-rbac-wf", root = [work])
"#;
    let program = compile_starlark_execution_program(starlark, "steer-rbac.star", &[]).unwrap();
    let exec_id = stack.executor.submit_execution_program(program).unwrap();
    let terminal = wait_terminal(&stack.executor, &exec_id).await;
    assert_eq!(terminal.status, ExecutionStatus::Completed, "{terminal:?}");

    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, Arc::clone(&stack.executor));
    let router = ApiServer::build(&signed_config(), state)
        .expect("build signed server")
        .into_router();

    let steer_url = format!("/api/v1/executions/{exec_id}/steer");
    let viewer_auth = bearer(ApiScope::Viewer, "steer-viewer");
    let submitter_auth = bearer(ApiScope::Submitter, "steer-submitter");
    let operator_auth = bearer(ApiScope::Operator, "steer-operator");

    // Viewer & Submitter MUST be refused 403 and audited in api_audit_log.
    for (label, auth) in [("viewer", &viewer_auth), ("submitter", &submitter_auth)] {
        let (status, _) = send_authed(
            &router,
            Method::POST,
            &steer_url,
            auth,
            Some(json!({ "guidance": "forbidden steer" })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{label} must get 403 on steer"
        );
    }

    let op_path = stack.op_path.as_ref().expect("file-backed operational.db");
    let audit = read_audit_rows_ro(op_path);
    let denied_count = audit
        .iter()
        .filter(|(method, route, target, code, _)| {
            method == "POST"
                && route == "/api/v1/executions/{id}/steer"
                && target.as_deref() == Some(exec_id.as_str())
                && *code == 403
        })
        .count();
    assert_eq!(
        denied_count, 2,
        "both 403 steer refusals must be audited: {audit:?}"
    );

    // Operator validation refusals: > 16 KiB, NUL, whitespace-only -> 400.
    let oversize = "a".repeat(MAX_STEERING_GUIDANCE_BYTES + 1);
    for bad in [oversize, "bad\0steer".to_owned(), "  \n\t ".to_owned()] {
        let (status, body) = send_authed(
            &router,
            Method::POST,
            &steer_url,
            &operator_auth,
            Some(json!({ "guidance": bad })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "must 400 on invalid guidance: {body}"
        );
    }

    // Operator on terminal execution (no active interactive attempt) -> 409 Conflict.
    let (status, body) = send_authed(
        &router,
        Method::POST,
        &steer_url,
        &operator_auth,
        Some(json!({ "guidance": "too late to steer" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "terminal exec must 409 on steer: {body}"
    );
}

// ---------------------------------------------------------------------------
// 3. Live steer persists durably BEFORE transport and emits WorkerControl::Steer
// ---------------------------------------------------------------------------

#[kata_test_utils::kata_timeout(secs = 45)]
#[tokio::test]
async fn live_steer_persists_durably_before_dispatch_and_transmits_worker_control_steer() {
    kata_types::node_profile::mark_node_installed();
    let labels = vec!["default".to_owned()];
    install_rig_agents(labels.iter().cloned());

    let dir = tempfile::tempdir().unwrap();
    let rig = OciNodeRig::open_with_caps(
        dir.path(),
        &rig_program_names(&labels),
        rig_worker_caps(&labels, &[]),
    );
    rig.declare_bound_environment();

    let starlark = r#"
work = stage(id = "work", agent = "default", prompt = "implement feature")
workflow("live-steer-wf", root = [work])
"#;
    let program = compile_starlark_execution_program(starlark, "live-steer.star", &[]).unwrap();
    let execution = Ulid::new();
    let runner = rig.runner(&program, execution);
    let directive = rig.directive(&program, "work", execution).await;
    let prompt = program.stages[&StageId(SmolStr::new("work"))]
        .op
        .prompt_template
        .clone();
    runner
        .submit_stage_as_capsule_for_test(
            &SmolStr::new("work"),
            directive,
            &RenderedCommand::rendered(prompt),
        )
        .await
        .expect("interactive agent stage dispatches");
    rig.dispatcher
        .execution_lifecycle()
        .mark_running_after_admission(execution)
        .unwrap();

    // Worker receives the active interactive agent capsule (leaves it active/dispatched).
    let DispatchFrame::Capsule(capsule_frame) =
        tokio::time::timeout(EVENT_DEADLINE, rig.worker_side.recv_frame())
            .await
            .expect("agent capsule delivered to worker")
            .expect("frame decoded");
    let active_attempt = capsule_frame.attempt_id;

    let executor = Arc::new(
        WorkflowExecutor::new(Arc::clone(&rig.dispatcher), Arc::clone(&rig.supervisor))
            .with_execution_lifecycle(rig.dispatcher.execution_lifecycle()),
    );
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, Arc::clone(&executor));
    let router = ApiServer::build(&signed_config(), state)
        .expect("build signed server")
        .into_router();
    let operator_auth = bearer(ApiScope::Operator, "live-op");
    let steer_url = format!("/api/v1/executions/{execution}/steer");

    let g1 = "Focus on unit tests before refactoring parser";
    let g2 = "Skip docs update and return concise JSON summary";

    for (expected_seq, guidance) in [(1u64, g1), (2u64, g2)] {
        let (status, body) = send_authed(
            &router,
            Method::POST,
            &steer_url,
            &operator_auth,
            Some(json!({ "guidance": guidance })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "steer #{expected_seq} must 200: {body}"
        );
        let resp: SteerExecutionResponse = serde_json::from_value(body).expect("decode steer resp");
        assert_eq!(resp.status, "steered");
        assert_eq!(resp.execution_id, execution.to_string());
        assert_eq!(resp.attempt_id, active_attempt.to_string());
        assert_eq!(resp.seq, expected_seq);
        assert_eq!(resp.guidance_bytes, guidance.len() as u64);
        assert_eq!(resp.guidance_digest, steering_guidance_digest(guidance));
        assert!(resp.delivered);

        // Independent assertion #1: worker transport receives exact WorkerControl::Steer!
        let ctrl = tokio::time::timeout(EVENT_DEADLINE, rig.worker_side.recv_control())
            .await
            .expect("worker receives control frame")
            .expect("control frame decoded");
        assert_eq!(
            ctrl,
            WorkerControl::Steer {
                attempt_id: active_attempt.to_string(),
                seq: expected_seq,
                guidance: guidance.to_owned(),
            }
        );
    }

    // Independent assertion #2: second read-only SQLite handle verifies both monotonic
    // durable steering records persisted in operational.db.
    let rows = read_steering_evidence_ro(&rig.op_path, execution);
    assert_eq!(rows.len(), 2, "expected 2 durable steering rows: {rows:?}");
    assert_eq!(rows[0].steering[0].seq, 1);
    assert_eq!(rows[0].steering[0].kind, SteeringKind::LiveTurn);
    assert_eq!(rows[0].steering[0].guidance, g1);
    assert_eq!(rows[1].steering[0].seq, 2);
    assert_eq!(rows[1].steering[0].kind, SteeringKind::LiveTurn);
    assert_eq!(rows[1].steering[0].guidance, g2);

    // Independent assertion #3: audit log records length + digest, never raw guidance!
    let audit = read_audit_rows_ro(&rig.op_path);
    let steer_audits: Vec<_> = audit
        .iter()
        .filter(|(m, route, target, c, _)| {
            m == "POST"
                && route == "/api/v1/executions/{id}/steer"
                && target.as_deref() == Some(execution.to_string().as_str())
                && *c == 200
        })
        .collect();
    assert_eq!(steer_audits.len(), 2);
    for (_, _, _, _, detail) in steer_audits {
        assert!(detail.contains("bytes="), "missing bytes: {detail}");
        assert!(detail.contains("blake3="), "missing digest: {detail}");
        assert!(!detail.contains("unit tests"), "audit leaked g1: {detail}");
        assert!(
            !detail.contains("concise JSON"),
            "audit leaked g2: {detail}"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. GET /api/v1/executions/compare side-by-side cost/tokens/status/diff
// ---------------------------------------------------------------------------

#[kata_test_utils::kata_timeout(secs = 45)]
#[tokio::test(flavor = "multi_thread")]
async fn compare_executions_endpoint_computes_side_by_side_cost_tokens_duration_and_diffs() {
    let stack = boot_executor();
    stack.mock.push(kata_test_utils::MockResponse::Text(
        "variant-A answer".to_owned(),
    ));
    stack.mock.push(kata_test_utils::MockResponse::Text(
        "variant-B answer".to_owned(),
    ));

    // Run two real executions to completion, then attach distinct token/cost
    // outputs and settled gateway slices for side-by-side comparison.
    let wf_a = r#"
work = stage(id = "work", agent = "default", prompt = "solve A")
workflow("eval-variant-a", root = [work])
"#;
    let wf_b = r#"
work = stage(id = "work", agent = "default", prompt = "solve B")
workflow("eval-variant-b", root = [work])
"#;
    let id_a = stack
        .executor
        .submit_execution_program(compile_starlark_execution_program(wf_a, "a.star", &[]).unwrap())
        .unwrap();
    let id_b = stack
        .executor
        .submit_execution_program(compile_starlark_execution_program(wf_b, "b.star", &[]).unwrap())
        .unwrap();
    let term_a = wait_terminal(&stack.executor, &id_a).await;
    assert_eq!(term_a.status, ExecutionStatus::Completed, "{term_a:?}");
    let term_b = wait_terminal(&stack.executor, &id_b).await;
    assert_eq!(term_b.status, ExecutionStatus::Completed, "{term_b:?}");

    for (exec_str, in_tok, out_tok, stage_cost, gw_settled, answer) in [
        (
            &id_a,
            1000u64,
            400u64,
            15_000u64,
            12_000u64,
            "variant-A answer",
        ),
        (
            &id_b,
            2500u64,
            900u64,
            45_000u64,
            50_000u64,
            "variant-B answer",
        ),
    ] {
        let exec_id = Ulid::from_string(exec_str).unwrap();
        let work_attempt = stack
            .db
            .attempts_for_execution(exec_id)
            .unwrap()
            .into_iter()
            .find(|a| a.row.stage_id == "work")
            .expect("work attempt");
        let amended = json!({
            "kind": "capsule_result",
            "exit_code": 0,
            "content": answer,
            "agent": {
                "adapter": "nanocode_anthropic",
                "model_reported": if exec_str == &id_a { "claude-sonnet-4-6" } else { "claude-opus-4-6" },
                "token_usage": {
                    "input_tokens": in_tok,
                    "output_tokens": out_tok,
                    "cache_read_tokens": 0,
                    "cache_write_tokens": 0,
                    "cost_micro_usd": stage_cost,
                }
            }
        });
        stack
            .db
            .amend_attempt_outcome(
                work_attempt.row.attempt_id,
                &serde_json::to_vec(&amended).unwrap(),
            )
            .expect("amend attempt outcome");
        let slice_attempt =
            seed_dispatched_capsule_attempt_on_authority(&stack.executor, exec_id, "work")
                .expect("seed active slice attempt");
        let scope_id = format!("exec:{exec_id}");
        let slice_id = format!("slice-compare-{exec_id}");
        stack
            .db
            .escrow_gateway_slice(&EscrowSliceRequest {
                slice_id: slice_id.clone(),
                execution_id: exec_id,
                attempt_id: slice_attempt,
                node_id: "node-compare".to_owned(),
                node_public_key_hex: "00".repeat(32),
                node_incarnation: 1,
                gateway_id: "gw-compare".to_owned(),
                protocol: "anthropic_messages".to_owned(),
                login_mode: "api_key".to_owned(),
                scopes: vec![GatewayScopeSpec {
                    scope_id,
                    token_limit: Some(100_000),
                    cost_limit_micros: Some(1_000_000),
                }],
                desired_chunk_tokens: in_tok + out_tok,
                desired_chunk_cost_micros: gw_settled,
                deadline_unix_ms: i64::MAX / 2,
            })
            .expect("escrow gateway slice");
        stack
            .db
            .confirm_gateway_slice_open(&slice_id, 1)
            .expect("confirm gateway slice open");
        stack
            .db
            .complete_gateway_slice_close(
                slice_attempt,
                &slice_id,
                1,
                &[],
                in_tok + out_tok,
                gw_settled,
                false,
            )
            .expect("settle gateway slice");
    }

    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, Arc::clone(&stack.executor));
    let router = ApiServer::build(&signed_config(), state)
        .expect("build signed server")
        .into_router();
    let viewer_auth = bearer(ApiScope::Viewer, "compare-viewer");

    // Fail-closed 400 validation: missing, <2, duplicate, invalid ULID, >16.
    for bad_uri in [
        "/api/v1/executions/compare".to_owned(),
        format!("/api/v1/executions/compare?ids={id_a}"),
        format!("/api/v1/executions/compare?ids={id_a},{id_a}"),
        format!("/api/v1/executions/compare?ids={id_a},not-a-ulid"),
        format!(
            "/api/v1/executions/compare?ids={}",
            (0..17)
                .map(|_| Ulid::new().to_string())
                .collect::<Vec<_>>()
                .join(",")
        ),
    ] {
        let (status, body) = send_authed(&router, Method::GET, &bad_uri, &viewer_auth, None).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{bad_uri} must 400: {body}"
        );
    }

    // Missing valid ULID -> 404.
    let missing = Ulid::new();
    let (status, _) = send_authed(
        &router,
        Method::GET,
        &format!("/api/v1/executions/compare?ids={id_a},{missing}"),
        &viewer_auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Valid comparison (Viewer scope allowed!).
    let (status, body) = send_authed(
        &router,
        Method::GET,
        &format!("/api/v1/executions/compare?ids={id_a},{id_b}"),
        &viewer_auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cmp: ExecutionComparisonResponse = serde_json::from_value(body).expect("decode compare");
    assert_eq!(cmp.executions.len(), 2);
    assert_eq!(cmp.executions[0].execution_id, id_a);
    assert_eq!(cmp.executions[1].execution_id, id_b);
    assert_eq!(cmp.executions[0].cost_micro_usd, 15_000);
    assert_eq!(cmp.executions[0].gateway_settled_micro_usd, 12_000);
    assert_eq!(cmp.executions[0].total_tokens, 1_400);
    assert_eq!(cmp.executions[1].cost_micro_usd, 50_000);
    assert_eq!(cmp.executions[1].gateway_settled_micro_usd, 50_000);
    assert_eq!(cmp.executions[1].total_tokens, 3_400);

    assert!(cmp.delta.all_same_status);
    assert_eq!(
        cmp.delta.lowest_cost_execution_id.as_deref(),
        Some(id_a.as_str())
    );
    assert_eq!(
        cmp.delta.highest_cost_execution_id.as_deref(),
        Some(id_b.as_str())
    );
    assert_eq!(cmp.delta.cost_spread_micro_usd, 35_000);
    assert_eq!(cmp.delta.token_spread, 2_000);
    assert!(
        cmp.delta
            .differing_output_stages
            .iter()
            .any(|s| s == "work"),
        "work stage output diff must be detected: {:?}",
        cmp.delta
    );
}

// ---------------------------------------------------------------------------
// 5. Starlark `@std//kata/std.star` `ab_eval(...)` helper compilation & refusals
// ---------------------------------------------------------------------------

#[test]
fn std_ab_eval_starlark_helper_compiles_variant_fanout_join_and_summary() {
    let std_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("repo root")
        .join("workflows/std");
    let roots = vec![std_root];

    let valid_src = r#"
load("kata/std.star", "ab_eval")

def make_variant(stage_id, meta):
    return stage(
        id = stage_id,
        run = "echo variant=" + meta["name"] + " model=" + meta["model"],
        depends_on = meta["depends_on"],
    )

eval_res = ab_eval(
    "bench",
    [
        {"name": "sonnet", "model": "claude-sonnet-4-6"},
        {"name": "opus", "model": "claude-opus-4-6"},
    ],
    make_variant,
)
workflow("ab-eval-matrix-test", root = eval_res["roots"])
"#;
    let prog = compile_starlark_execution_program(valid_src, "ab-eval-test.star", &roots)
        .expect("ab_eval workflow must compile cleanly");
    assert!(
        prog.stages
            .contains_key(&StageId(SmolStr::new("bench__sonnet")))
    );
    assert!(
        prog.stages
            .contains_key(&StageId(SmolStr::new("bench__opus")))
    );
    assert!(
        prog.stages
            .contains_key(&StageId(SmolStr::new("bench__summary")))
    );

    // Fail-closed compile-time refusals: < 2 variants, duplicate variant names,
    // empty dict key, and invalid ab_eval name characters.
    for (label, eval_name, bad_variants) in [
        ("single_variant", "bad", r#"[{"name": "only"}]"#),
        (
            "duplicate_variant",
            "bad",
            r#"[{"name": "a"}, {"name": "a"}]"#,
        ),
        ("empty_dict_key", "bad", r#"{"": {}, "b": {}}"#),
        (
            "invalid_eval_name",
            "bad name!",
            r#"[{"name": "a"}, {"name": "b"}]"#,
        ),
    ] {
        let bad_src = format!(
            r#"
load("kata/std.star", "ab_eval")
def mk(stage_id, meta):
    return stage(id = stage_id, run = "echo ok", depends_on = meta["depends_on"])
res = ab_eval({eval_name:?}, {bad_variants}, mk)
workflow("bad-ab-eval", root = res["roots"])
"#
        );
        assert!(
            compile_starlark_execution_program(&bad_src, "bad.star", &roots).is_err(),
            "ab_eval must refuse {label}"
        );
    }
}

kata_eval_child::eval_child_entry!();
