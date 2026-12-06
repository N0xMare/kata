//! Regression tests for rich `observe` and `list` — the
//! `kata_op_contract::Operation::Observe` / `Operation::List` operations
//! dispatched through `kata_api::op_dispatch::invoke_operation`.
//!
//! Would red if `Observe`'s response carried only
//! `{execution_id, workflow_name, status, terminal}` — a failed run's contract
//! response surfacing nothing more than the enum `"failed"` — or if no op let an
//! agent that lost its `execution_id` recover it. GREEN (this file): a failed run's `observe`
//! response carries `failure_reason` + `last_stage` + `terminal_detail`, a completed run's carries
//! `stage_outputs`, and `list` enumerates submitted executions most-recent-first.

#![allow(clippy::large_futures)]

mod common;
use common::*;

use std::sync::Arc;

use kata_api::executor::ExecutionStatus;
use kata_api::op_dispatch::invoke_operation;
use kata_op_contract::Operation;
use kata_program::execution_program::compile_starlark_execution_program;
use kata_test_utils::{MockAgentBackend, MockResponse};
use serde_json::json;

/// Boot an `oci` stack whose scripted capsule worker is backed by a
/// caller-supplied mock, so a test can script a stage failure
/// (`MockResponse::Hang`) deterministically.
///
/// The returned stack must stay alive for the test: the executor's capsule
/// admission publishes `/work` through the node CAS that lives inside the
/// stack's tempdir — dropping the stack unmounts it mid-run.
fn boot_with_mock(mock: MockAgentBackend) -> ExecutorStack {
    boot_executor_with_backend(mock)
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn observe_surfaces_failure_reason_last_stage_and_terminal_detail_for_a_failed_run() {
    let stack = boot_with_mock(MockAgentBackend::with_responses(vec![MockResponse::Hang]));
    let executor = stack.executor.clone();
    let id = executor
        .submit_execution_program(compile_definition(tiny_definition("observe-failed")))
        .expect("submit succeeds with a live worker");
    let rec = wait_terminal(&executor, &id).await;
    assert_eq!(rec.status, ExecutionStatus::Failed, "sanity: run failed");

    let value = invoke_operation(&executor, Operation::Observe, json!({ "execution_id": id }))
        .await
        .expect("observe succeeds for a known execution");

    assert_eq!(value["status"], "failed");
    assert_eq!(value["terminal"], true);
    assert_eq!(
        value["last_stage"], "only",
        "last_stage names the (only) stage that ran, not just \"failed\""
    );
    assert!(
        value["failure_reason"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "failure_reason must be populated for a failed run, got {value}"
    );
    let terminal_detail = value["terminal_detail"]
        .as_str()
        .expect("terminal_detail is populated for a terminal execution");
    assert!(
        terminal_detail.starts_with("failed:"),
        "terminal_detail should summarize the failure, got {terminal_detail:?}"
    );
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn observe_surfaces_stage_outputs_and_terminal_detail_for_a_completed_run() {
    let stack = boot_executor();
    let executor = Arc::clone(&stack.executor);
    let id = executor
        .submit_execution_program(compile_definition(tiny_definition("observe-completed")))
        .expect("submit succeeds with a live worker");
    wait_terminal(&executor, &id).await;

    let value = invoke_operation(&executor, Operation::Observe, json!({ "execution_id": id }))
        .await
        .expect("observe succeeds for a known execution");

    assert_eq!(value["status"], "completed");
    assert_eq!(value["last_stage"], "only");
    assert!(value["failure_reason"].is_null());
    assert!(
        value["stage_outputs"].get("only").is_some(),
        "stage_outputs must carry the completed stage's output, got {value}"
    );
    let terminal_detail = value["terminal_detail"]
        .as_str()
        .expect("terminal_detail is populated for a terminal execution");
    assert!(
        terminal_detail.starts_with("completed with 1 stage output"),
        "terminal_detail should summarize the success, got {terminal_detail:?}"
    );
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn list_enumerates_recent_executions_most_recent_first_and_honors_limit() {
    let stack = boot_executor();
    let executor = Arc::clone(&stack.executor);
    let mut ids = Vec::new();
    for n in 0..3 {
        let id = executor
            .submit_execution_program(compile_definition(tiny_definition(&format!("list-op-{n}"))))
            .expect("submit succeeds with a live worker");
        wait_terminal(&executor, &id).await;
        ids.push(id);
    }

    let value = invoke_operation(&executor, Operation::List, json!({}))
        .await
        .expect("list succeeds");
    let executions = value["executions"]
        .as_array()
        .expect("executions is an array");
    assert!(
        executions.len() >= 3,
        "expected at least the 3 submitted executions, got {executions:?}"
    );
    // Most-recently-submitted first: an agent that lost its execution_id
    // recovers the newest run without scanning the whole history.
    let last_index = executions
        .iter()
        .position(|row| row["execution_id"] == *ids.last().unwrap())
        .expect("most recently submitted execution is present");
    let first_index = executions
        .iter()
        .position(|row| row["execution_id"] == ids[0])
        .expect("first submitted execution is present");
    assert!(
        last_index < first_index,
        "list must return most-recently-submitted first, got {executions:?}"
    );

    let limited = invoke_operation(&executor, Operation::List, json!({ "limit": 1 }))
        .await
        .expect("list with limit succeeds");
    assert_eq!(
        limited["executions"].as_array().unwrap().len(),
        1,
        "limit=1 caps the response to one execution"
    );
}

// ---------------------------------------------------------------------------
// Capsule-arm `observe` projections
// ---------------------------------------------------------------------------

const WAIT_PACK: &str = include_str!("../../../workflows/examples/durable-wait-signal.star");

/// `current_stage` names the unit genuinely blocking the run: a MAIN-RESOLVED
/// attempt parked in `awaiting_input` is in-flight work even though no capsule
/// is dispatched.
///
/// **Watched red:** the merge filtering `AttemptArm::Capsule` only — a parked
/// input wait answered `null` while the run sat blocked.
#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn observe_names_the_parked_input_wait_as_current_stage() {
    let stack = boot_executor();
    let executor = Arc::clone(&stack.executor);
    let program = compile_starlark_execution_program(WAIT_PACK, "durable-wait-signal.star", &[])
        .expect("the pack compiles under oci");
    let id = executor
        .submit_execution_program(program)
        .expect("submit succeeds");

    // The blocking request parks `decide` on an awaiting_input main wait.
    let execution = ulid::Ulid::from_string(&id).unwrap();
    let stage_id = {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let row: Option<String> = rusqlite::Connection::open(
                stack.op_path.as_ref().expect("stack keeps the op path"),
            )
            .unwrap()
            .query_row(
                "SELECT a.stage_id FROM attempts a JOIN attempt_projection p \
                   ON p.execution_id = a.execution_id AND p.stage_id = a.stage_id \
                  AND p.attempt_ordinal = a.attempt_ordinal \
                 WHERE p.execution_id = ?1 AND p.state = 'awaiting_input'",
                [execution.to_bytes().to_vec()],
                |row| row.get(0),
            )
            .ok();
            if let Some(stage_id) = row {
                break stage_id;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the blocking request never parked its target in awaiting_input"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    };

    let value = invoke_operation(&executor, Operation::Observe, json!({ "execution_id": id }))
        .await
        .expect("observe succeeds while the wait is parked");
    assert_eq!(
        value["current_stage"],
        serde_json::Value::String(stage_id.clone()),
        "the in-flight main-resolved wait is the current stage, got {value}"
    );
    assert_eq!(value["status"], "running", "{value}");
}

const LOOP_PACK: &str = r#"
implement = stage(
    id = "implement",
    agent = "default",
    prompt = "write code",
    outputs = {"n": "number"},
)
review = stage(
    id = "review",
    agent = "default",
    depends_on = ["implement"],
    prompt = "review",
    outputs = {"verdict": "string"},
)
loop(body = implement, gate = review, max_iterations = 2, on_exhaustion = "fail")
workflow("observe-loop-iteration", root = [implement])
"#;

/// `iteration` reports the LOOP iteration the occurrence path carries —
/// `child(N)` — never a fixed value. Iteration 1's last member answers 1, not
/// the outside-every-loop 0.
///
/// **Watched red:** the capsule attempt's iteration read as the
/// outside-every-loop value — every member of every iteration answered 0.
#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn observe_reports_the_occurrence_paths_loop_iteration() {
    let stack = boot_executor_with_backend(MockAgentBackend::with_responses(vec![
        MockResponse::Json(serde_json::json!({"n": 1})),
        MockResponse::Json(serde_json::json!({"verdict": "refine"})),
        MockResponse::Json(serde_json::json!({"n": 2})),
        MockResponse::Json(serde_json::json!({"verdict": "approve"})),
    ]));
    let executor = Arc::clone(&stack.executor);
    let program = compile_starlark_execution_program(LOOP_PACK, "observe-loop.star", &[])
        .expect("the pack compiles under oci");
    let id = executor
        .submit_execution_program(program)
        .expect("submit succeeds");
    wait_terminal(&executor, &id).await;

    let value = invoke_operation(&executor, Operation::Observe, json!({ "execution_id": id }))
        .await
        .expect("observe succeeds for a completed run");
    assert_eq!(value["status"], "completed", "{value}");
    assert_eq!(
        value["iteration"], 1,
        "the last capsule attempt is iteration 1's member: {value}"
    );
}

/// A PRESENT `token_usage.cost` (or nested metering) this build cannot
/// decode refuses the record read; only an absent key skips. A swallowed
/// decode meters the stage as zero-cost — the same lie no envelope tells.
///
/// **Watched red:** `.ok()` on the MeteredCost/MeteringSummary decode — the
/// corrupted stage reported `authoritative_stages: 0` instead of a refusal.
#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn an_undecodable_metering_field_refuses_the_record() {
    let stack = boot_executor();
    let executor = Arc::clone(&stack.executor);
    let id = executor
        .submit_execution_program(compile_definition(tiny_definition("metering-refusal")))
        .expect("submit succeeds");
    wait_terminal(&executor, &id).await;

    // Corrupt the durable envelope AFTER acceptance — the shape a future
    // frame this build predates could carry.
    let execution = ulid::Ulid::from_string(&id).unwrap();
    let conn = rusqlite::Connection::open(stack.op_path.as_ref().expect("stack keeps the op path"))
        .unwrap();
    let updated = conn
        .execute(
            "UPDATE transitions SET payload_json = \
               CAST(json_set(payload_json, '$.output.token_usage.cost', 'malformed') AS BLOB) \
             WHERE execution_id = ?1 AND resulting_state = 'completed' \
               AND json_extract(payload_json, '$.output.token_usage.cost') IS NOT NULL",
            [execution.to_bytes().to_vec()],
        )
        .expect("the update runs");
    assert!(
        updated >= 1,
        "premise: the accepted completion's envelope carried a token_usage.cost to corrupt"
    );

    let error = executor
        .try_get_execution(&id)
        .expect_err("a present-but-undecodable durable cost refuses the record");
    assert!(
        error.to_string().contains("token_usage.cost"),
        "the refusal names the undecodable field: {error}"
    );
}

/// A completed chain row with NO recorded output on either plane is
/// corruption: `try_get_stage_output` refuses, never answers `Completed(null)`.
///
/// **Watched red:** `accepted_stage_output` returning `Ok(None)` — the caller
/// unwrapped it to `Null` and a truncated/corrupt completed stage silently
/// answered an envelope nothing recorded.
#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn a_completed_stage_with_no_recorded_output_refuses() {
    let stack = boot_executor();
    let executor = Arc::clone(&stack.executor);
    let id = executor
        .submit_execution_program(compile_definition(tiny_definition("output-refusal")))
        .expect("submit succeeds");
    wait_terminal(&executor, &id).await;

    // Delete the accepting transition — the stage-scope fold still reads
    // `completed` at its seq, but the accepted-output scan now yields nothing.
    let execution = ulid::Ulid::from_string(&id).unwrap();
    let conn = rusqlite::Connection::open(stack.op_path.as_ref().expect("stack keeps the op path"))
        .unwrap();
    // The chain's FKs guard the delete; the corruption this cell simulates is
    // precisely a row gone missing — disable them on the test handle only.
    conn.execute_batch("PRAGMA foreign_keys = OFF")
        .expect("fk pragma applies");
    let deleted = conn
        .execute(
            "DELETE FROM transitions WHERE execution_id = ?1 AND resulting_state = 'completed' \
               AND json_extract(payload_json, '$.output') IS NOT NULL",
            [execution.to_bytes().to_vec()],
        )
        .expect("the delete runs");
    assert!(deleted >= 1, "premise: an accepting transition existed");

    let error = executor
        .try_get_stage_output(&id, "only")
        .expect_err("a completed stage whose envelope nothing recorded refuses");
    assert!(
        error.to_string().contains("completed") && error.to_string().contains("only"),
        "the refusal names the stage and its completed state: {error}"
    );
}

// ---------------------------------------------------------------------------
// Operator ergonomics: `stages`, `state_cursor`, `live_progress`, and the
// candidate commit / parked ref / changed files.
// ---------------------------------------------------------------------------

/// Observe `id` through the contract op, decoded into the typed response.
async fn observe_typed(
    executor: &Arc<kata_api::executor::WorkflowExecutor>,
    id: &str,
    compact: bool,
) -> kata_op_contract::responses::ObserveResponse {
    let value = invoke_operation(
        executor,
        Operation::Observe,
        json!({ "execution_id": id, "compact": compact }),
    )
    .await
    .expect("observe succeeds");
    serde_json::from_value(value).expect("observe decodes as the contract response")
}

/// A COMPACT OBSERVE STILL CARRIES ONE ROW PER STAGE. A completed two-stage run
/// observed with `compact = true` omits `stage_outputs` but reports each stage
/// (in stage-id order) with its status, iteration, elapsed time, the
/// `exit_code` its accepted output states and its token usage, plus a
/// `state_cursor` that is stable across two reads of the same state.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn compact_observe_reports_every_stage_and_a_stable_state_cursor() {
    let stack = boot_with_mock(MockAgentBackend::new());
    let executor = Arc::clone(&stack.executor);
    let program = compile_starlark_execution_program(
        r#"
first = stage(id = "first", agent = "shell", prompt = "echo one")
second = stage(id = "second", agent = "default", prompt = "say two", depends_on = [first])
workflow("observe-stage-rows", root = [first, second])
"#,
        "observe-stage-rows.star",
        &[],
    )
    .expect("the pack compiles");
    let id = executor.submit_execution_program(program).unwrap();
    let record = wait_terminal(&executor, &id).await;
    assert_eq!(record.status, ExecutionStatus::Completed, "{record:?}");

    let raw = invoke_operation(
        &executor,
        Operation::Observe,
        json!({ "execution_id": id, "compact": true }),
    )
    .await
    .unwrap();
    assert!(
        raw.get("stage_outputs").is_none(),
        "compact omits stage_outputs: {raw}"
    );
    let observed: kata_op_contract::responses::ObserveResponse =
        serde_json::from_value(raw).unwrap();
    let ids: Vec<&str> = observed.stages.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["first", "second"], "stage-id order: {observed:?}");
    for stage in &observed.stages {
        assert_eq!(stage.status, "completed", "{stage:?}");
        assert_eq!(stage.iteration, 0, "{stage:?}");
        assert!(
            stage.elapsed_ms.is_some(),
            "a finished attempt has an elapsed time: {stage:?}"
        );
        // The exit code is the one the accepted output states (the record's
        // own outputs, not observe's projection of them).
        let accepted = record.outputs.as_ref().unwrap()[&stage.id]
            .get("exit_code")
            .and_then(serde_json::Value::as_i64)
            .map(|code| i32::try_from(code).unwrap());
        assert_eq!(stage.exit_code, accepted, "{stage:?}");
    }
    assert_eq!(observed.stages[0].exit_code, Some(0));
    // The shell command states no usage at all; the agent turn bills (an
    // unpriced zero-token turn).
    assert!(observed.stages[0].token_usage.is_none(), "{observed:?}");
    let usage = observed.stages[1]
        .token_usage
        .as_ref()
        .expect("the agent stage reports its usage");
    assert_eq!(usage.cost_quality.as_deref(), Some("unavailable"));
    assert_eq!(usage.cost_micro_usd, None);

    let cursor = observed.state_cursor.clone().expect("a state cursor");
    assert_eq!(cursor.len(), 16, "a compact fingerprint: {cursor}");
    let again = observe_typed(&executor, &id, false).await;
    assert_eq!(again.state_cursor.as_deref(), Some(cursor.as_str()));
    assert_eq!(
        again.stages, observed.stages,
        "compact or not, the same rows"
    );
}

/// STAGE ROWS COME IN STAGE-ID ORDER, NOT DECLARATION ORDER. The compiled
/// program keys its stages in a sorted map and keeps no declaration order, so a
/// pack declaring `zeta` before `alpha` reports `alpha` first — the order the
/// contract states, pinned where the two orders differ.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn stage_rows_follow_stage_id_order_not_declaration_order() {
    let stack = boot_with_mock(MockAgentBackend::new());
    let executor = Arc::clone(&stack.executor);
    let program = compile_starlark_execution_program(
        r#"
zeta = stage(id = "zeta", agent = "shell", prompt = "echo zeta")
alpha = stage(id = "alpha", agent = "shell", prompt = "echo alpha", depends_on = [zeta])
workflow("observe-stage-id-order", root = [zeta, alpha])
"#,
        "observe-stage-id-order.star",
        &[],
    )
    .expect("the pack compiles");
    let id = executor.submit_execution_program(program).unwrap();
    let record = wait_terminal(&executor, &id).await;
    assert_eq!(record.status, ExecutionStatus::Completed, "{record:?}");
    let observed = observe_typed(&executor, &id, true).await;
    let ids: Vec<&str> = observed.stages.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["alpha", "zeta"], "{observed:?}");
}

/// The `token_usage` of the one terminal charge `execution` recorded, read RAW
/// off the operational file's transition chain through a second, read-only
/// SQLite handle.
fn raw_terminal_charge_usage(op_path: &std::path::Path, execution: &str) -> serde_json::Value {
    fn find_charge(value: &serde_json::Value) -> Option<&serde_json::Value> {
        match value {
            serde_json::Value::Object(map) => map
                .get("terminal_charge")
                .or_else(|| map.values().find_map(find_charge)),
            serde_json::Value::Array(items) => items.iter().find_map(find_charge),
            _ => None,
        }
    }
    let conn = rusqlite::Connection::open_with_flags(
        op_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    let mut statement = conn
        .prepare("SELECT payload_json FROM transitions WHERE execution_id = ?1 ORDER BY seq")
        .unwrap();
    let execution = ulid::Ulid::from_string(execution).unwrap().to_bytes();
    let charges: Vec<serde_json::Value> = statement
        .query_map([execution.as_slice()], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|payload| serde_json::from_slice::<serde_json::Value>(&payload.unwrap()).unwrap())
        .filter_map(|payload| find_charge(&payload).cloned())
        .filter(|charge| !charge.is_null())
        .collect();
    let [charge] = charges.as_slice() else {
        panic!("one recorded terminal charge: {charges:?}");
    };
    charge["token_usage"].clone()
}

/// A FAILED STAGE THAT BILLED REPORTS ITS BILL, AND NO EXIT CODE IT NEVER
/// STATED. The failed stage has no accepted output, so its usage is the
/// terminal charge its failure recorded — compared against that charge read
/// raw off the transition chain — and its `exit_code` stays absent even though
/// the failure prose is the only thing the run said.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn a_failed_stage_reports_its_terminal_charge_and_no_invented_exit_code() {
    let stack = boot_with_mock(MockAgentBackend::with_responses(vec![MockResponse::Hang]));
    let executor = Arc::clone(&stack.executor);
    let id = executor
        .submit_execution_program(compile_definition(tiny_definition(
            "observe-billed-failure",
        )))
        .unwrap();
    let record = wait_terminal(&executor, &id).await;
    assert_eq!(record.status, ExecutionStatus::Failed, "{record:?}");

    let observed = observe_typed(&executor, &id, true).await;
    let [stage] = observed.stages.as_slice() else {
        panic!("one stage row: {observed:?}");
    };
    assert_eq!(stage.id, "only");
    assert_eq!(stage.status, "failed");
    assert_eq!(stage.exit_code, None, "never parsed from prose: {stage:?}");
    let usage = stage
        .token_usage
        .as_ref()
        .expect("the billed failure reports its charge");
    let raw = raw_terminal_charge_usage(stack.op_path.as_deref().unwrap(), &id);
    assert_eq!(
        (
            usage.input,
            usage.output,
            usage.cache_read,
            usage.cache_write
        ),
        (
            raw["input"].as_u64().unwrap(),
            raw["output"].as_u64().unwrap(),
            raw["cache_read"].as_u64().unwrap(),
            raw["cache_write"].as_u64().unwrap(),
        ),
        "{usage:?} vs {raw}"
    );
    assert_eq!(
        usage.cost_micro_usd,
        raw["cost_micro_usd"].as_u64(),
        "{raw}"
    );
    assert_eq!(
        usage.cost_quality.as_deref(),
        Some("authoritative"),
        "{raw}"
    );
    assert!(
        observed.live_progress.is_none(),
        "terminal: no live progress"
    );
}

/// The pack the live-progress cells run: one agent stage at `visibility`.
fn progress_program(visibility: &str) -> kata_program::execution_program::ExecutionProgram {
    compile_starlark_execution_program(
        &format!(
            r#"
talk = stage(id = "talk", agent = "default", prompt = "say hi", progress_visibility = "{visibility}")
workflow("observe-live-{visibility}", root = talk)
"#
        ),
        "observe-live.star",
        &[],
    )
    .expect("the pack compiles")
}

/// The id of `execution`'s in-flight `talk` attempt, polled off the
/// operational database until the worker holds it.
async fn in_flight_talk_attempt(stack: &ExecutorStack, execution: &str) -> ulid::Ulid {
    let execution = ulid::Ulid::from_string(execution).unwrap();
    for _ in 0..500 {
        let attempts = stack.db.attempts_for_execution(execution).unwrap();
        if let Some(attempt) = attempts.iter().find(|attempt| {
            attempt.row.stage_id == "talk"
                && attempt
                    .state
                    .as_deref()
                    .is_some_and(|state| state == "running")
        }) {
            return attempt.row.attempt_id;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the talk attempt never ran");
}

fn progress_frame(
    execution: &str,
    attempt: ulid::Ulid,
    byte_offset: u64,
    preview: &str,
    at_ms: u64,
) -> kata_types::ledger::ProgressEvent {
    kata_types::ledger::ProgressEvent {
        execution_id: ulid::Ulid::from_string(execution).unwrap(),
        assignment_id: attempt,
        stage_name: smol_str::SmolStr::new("talk"),
        byte_offset,
        preview: preview.to_owned(),
        dropped: 2,
        at_ms,
    }
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// LIVE PROGRESS IS THE IN-FLIGHT ATTEMPT'S BOUNDED RING, AND ONLY WHILE IT
/// RUNS. A `summary` stage held mid-turn by a barrier: observe reports the
/// newest five previews (each cut at 512 bytes), the highest byte offset, the
/// drop count and the frame's age; once the turn is released and the run is
/// terminal, observe reports none.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn live_progress_reports_the_bounded_ring_until_terminal() {
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let stack = boot_with_mock(MockAgentBackend::with_responses(vec![
        MockResponse::Rendezvous(Arc::clone(&barrier)),
    ]));
    let executor = Arc::clone(&stack.executor);
    let id = executor
        .submit_execution_program(progress_program("summary"))
        .unwrap();
    let attempt = in_flight_talk_attempt(&stack, &id).await;
    assert!(
        observe_typed(&executor, &id, true)
            .await
            .live_progress
            .is_none(),
        "no frame yet, no progress"
    );

    let sent_at = now_ms().saturating_sub(250);
    for n in 0..7_u64 {
        let preview = if n == 6 {
            "x".repeat(700)
        } else {
            format!("preview {n}")
        };
        executor.emit_progress_for_test(progress_frame(
            &id,
            attempt,
            (n + 1) * 100,
            &preview,
            sent_at,
        ));
    }
    // A stale frame (lower offset) changes nothing.
    executor.emit_progress_for_test(progress_frame(&id, attempt, 50, "stale", sent_at));

    let observed = observe_typed(&executor, &id, true).await;
    let live = observed
        .live_progress
        .expect("the running attempt's progress");
    assert_eq!(live.stage_id, "talk");
    assert_eq!(live.attempt_id, attempt.to_string());
    assert_eq!(live.byte_offset, 700);
    assert_eq!(live.dropped, 2);
    assert!(live.last_event_age_ms >= 250, "{}", live.last_event_age_ms);
    assert_eq!(
        live.recent_previews,
        [
            "preview 2".to_owned(),
            "preview 3".to_owned(),
            "preview 4".to_owned(),
            "preview 5".to_owned(),
            "x".repeat(512),
        ]
    );
    let talk = observed.stages.iter().find(|s| s.id == "talk").unwrap();
    assert_eq!(talk.status, "running", "{talk:?}");
    let running_cursor = observed.state_cursor.expect("a running state cursor");

    barrier.wait().await;
    let record = wait_terminal(&executor, &id).await;
    assert_eq!(record.status, ExecutionStatus::Completed, "{record:?}");
    let observed = observe_typed(&executor, &id, true).await;
    assert!(observed.live_progress.is_none(), "terminal: {observed:?}");
    assert_ne!(
        observed.state_cursor.as_deref(),
        Some(running_cursor.as_str()),
        "the same execution's cursor moves from running to terminal"
    );
    assert!(
        executor.live_progress_for_attempt(attempt).is_none(),
        "the terminal event dropped the attempt's ring"
    );
}

/// A STAGE AUTHORED `progress_visibility = "off"` NEVER SHOWS PROGRESS, even
/// when a frame for its attempt reaches the ledger.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn live_progress_is_withheld_for_a_stage_with_visibility_off() {
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let stack = boot_with_mock(MockAgentBackend::with_responses(vec![
        MockResponse::Rendezvous(Arc::clone(&barrier)),
    ]));
    let executor = Arc::clone(&stack.executor);
    let id = executor
        .submit_execution_program(progress_program("off"))
        .unwrap();
    let attempt = in_flight_talk_attempt(&stack, &id).await;
    executor.emit_progress_for_test(progress_frame(&id, attempt, 10, "secret", now_ms()));
    assert!(
        executor.live_progress_for_attempt(attempt).is_some(),
        "the frame reached the ledger's ring"
    );
    let observed = observe_typed(&executor, &id, true).await;
    assert!(observed.live_progress.is_none(), "{observed:?}");
    barrier.wait().await;
    wait_terminal(&executor, &id).await;
}

/// `git <args>` in `repo`, asserted successful, stdout trimmed.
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
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// AN ISOLATED RUN'S CANDIDATE, PARK AND CHANGED FILES, READ OUT OF GIT. A
/// worktree-isolated run whose workspace committed two files is observed while
/// still in flight — the candidate is reported, but no VCS diff is spent on a
/// candidate that is still moving (the provider counts zero
/// `recorded_commit_diff` calls). It then fails and is closed out: the
/// closeout parks its candidate at `parked/<exec>`. Observe reports that ref,
/// the commit git says it names, and exactly the paths
/// `git diff --name-only <base> <candidate>` lists. A provider that then
/// refuses the diff leaves observe answering, with no changed files.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn an_isolated_run_reports_its_parked_candidate_and_changed_files() {
    use kata_effects_contract::{ExecutionWorkspaceKey, ExecutionWorkspaceProvider};
    use kata_vcs::VcsBackend as _;

    let tmp = tempfile::tempdir().unwrap();
    kata_test_utils::git::init_git_repo_at(tmp.path());
    let base = git(tmp.path(), &["rev-parse", "main"]);
    let backend = Arc::new(
        <kata_vcs::JjBackend as kata_vcs::VcsBackend>::open(tmp.path()).expect("open jj backend"),
    );
    let probe = Arc::new(diff_probe::DiffProbe::new(Arc::clone(&backend)));
    let provider: Arc<dyn ExecutionWorkspaceProvider> = probe.clone();
    let execution_id = ulid::Ulid::new();
    let key = ExecutionWorkspaceKey::execution(execution_id);
    let mut definition = tiny_definition("observe-isolated-candidate");
    definition.worktree_isolated = true;
    let program = compile_definition(definition);
    let op_dir = tempfile::tempdir().unwrap();
    let store = kata_workflow::execution_lifecycle::ExecutionLifecycleFace::open(
        op_dir.path().join("operational.db"),
    )
    .unwrap();
    store
        .put_current_program_with_target(
            execution_id,
            &program,
            kata_vcs::test_support::resolve_trunk_target(&*provider, &key).unwrap(),
        )
        .unwrap();
    let stack = boot_executor_with_custom_ledger(
        kata_core::InFlightLedger::in_memory(),
        Some(Arc::clone(&provider)),
        Some(store),
    );
    let executor = Arc::clone(&stack.executor);
    let attempt = seed_dispatched_capsule_attempt_on_authority(&executor, execution_id, "only")
        .expect("seed the claimed attempt");

    let path = kata_vcs::test_support::create_trunk_workspace(&*provider, &key)
        .expect("create the execution workspace")
        .path;
    std::fs::write(path.join("added.txt"), "added\n").unwrap();
    std::fs::create_dir_all(path.join("nested")).unwrap();
    std::fs::write(path.join("nested/also.txt"), "also\n").unwrap();
    backend
        .commit(&kata_types::AgentId(execution_id), "candidate")
        .unwrap();
    let candidate = provider
        .workspace_effect_candidate_commit(&key)
        .unwrap()
        .expect("the live workspace's @ reads");
    let seed = kata_core::work_tree::declare_empty_tree(&stack.db, stack.store.cas(), execution_id)
        .expect("the head's tree declares");
    stack
        .db
        .record_work_tree_head(execution_id, &base, seed.id().0.0, &candidate)
        .expect("the head row records");
    // The head has advanced past its seed (one accepted apply), so only the
    // execution's liveness keeps the in-flight observe off the VCS diff.
    // Written through a second handle: the advance door is crate-private.
    rusqlite::Connection::open(op_dir.path().join("operational.db"))
        .unwrap()
        .execute(
            "UPDATE execution_work_tree_heads SET head_seq = 1 WHERE execution_id = ?1",
            [execution_id.to_bytes().as_slice()],
        )
        .expect("advance the head's seq");
    assert_eq!(
        stack
            .db
            .execution_work_tree_head(execution_id)
            .unwrap()
            .expect("the head reads")
            .head_seq,
        1
    );
    let id = execution_id.to_string();

    // In flight: the candidate is named, but its diff is not read.
    let in_flight = observe_typed(&executor, &id, true).await;
    assert!(
        matches!(in_flight.status.as_str(), "running" | "pending"),
        "{in_flight:?}"
    );
    assert!(in_flight.pending_approvals.is_empty(), "{in_flight:?}");
    assert_eq!(
        in_flight.candidate_commit.as_deref(),
        Some(candidate.as_str())
    );
    assert!(in_flight.changed_files.is_empty(), "{in_flight:?}");
    assert_eq!(
        probe.diff_calls(),
        0,
        "no VCS diff while the execution is in flight"
    );

    executor
        .dispatcher_for_test()
        .mark_failed_and_fold_attempt(attempt, "injected stage failure")
        .expect("persist the failed stage");
    assert_eq!(executor.resume_in_flight_runs().unwrap(), [execution_id]);
    let record = wait_terminal(&executor, &id).await;
    assert_eq!(record.status, ExecutionStatus::Failed, "{record:?}");

    let observed = observe_typed(&executor, &id, true).await;
    let parked_ref = format!("parked/{execution_id}");
    assert_eq!(observed.parked_ref.as_deref(), Some(parked_ref.as_str()));
    let parked_commit = git(
        tmp.path(),
        &["rev-parse", "--verify", &format!("{parked_ref}^{{commit}}")],
    );
    assert_eq!(
        observed.candidate_commit.as_deref(),
        Some(parked_commit.as_str())
    );
    let git_paths: Vec<String> = git(tmp.path(), &["diff", "--name-only", &base, &parked_commit])
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        git_paths,
        ["added.txt", "nested/also.txt"],
        "the fixture's own write"
    );
    let mut observed_paths = observed.changed_files.clone();
    observed_paths.sort();
    assert_eq!(observed_paths, git_paths);
    let calls = probe.diff_calls();
    assert!(calls >= 1, "the settled execution's diff was read");

    // The provider refuses the diff: observe still answers, with no files.
    probe.fail_diff();
    let refused = observe_typed(&executor, &id, true).await;
    assert_eq!(probe.diff_calls(), calls + 1, "the refused diff was asked");
    assert!(refused.changed_files.is_empty(), "{refused:?}");
    assert_eq!(refused.parked_ref, observed.parked_ref);
    assert_eq!(refused.candidate_commit, observed.candidate_commit);
}

/// A workspace provider that delegates to a real [`kata_vcs::JjBackend`],
/// counting `recorded_commit_diff` calls and, once told to, refusing them.
mod diff_probe {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use kata_effects_contract::{
        AppliedCandidate, CommittedEffect, ExecutionLiveness, ExecutionWorkspaceBackend,
        ExecutionWorkspaceHandle, ExecutionWorkspaceKey, ExecutionWorkspaceProvider,
        ExecutionWorkspaceStatus, Forge, ParkedWorkspace, PromotedWorkspace, RecordedPathChange,
        RecordedTextDiff, RecordedWorkspaceStatus, RevsetQueryResult, TargetPinClaim,
        TargetPinSweep, TerminalWorkspaceReapPolicy, WorkApplyState, WorkspaceEffectClass,
    };
    use kata_types::error::{KataError, KataResult};
    use kata_types::execution::CandidateTreePin;
    use kata_types::primitives::ObjectId;
    use kata_types::target::{ExecutionTarget, TargetSpec};
    use kata_types::tree_artifact::{CommittedBaseGitView, CommittedBaseTree, WorkTreeInputBounds};
    use kata_types::tree_delta::TreeDelta;
    use kata_types::workflow::WorkspaceEffectOp;
    use kata_vcs::JjBackend;
    use ulid::Ulid;

    pub struct DiffProbe {
        inner: Arc<JjBackend>,
        diff_calls: AtomicUsize,
        fail_diff: AtomicBool,
    }

    impl DiffProbe {
        pub fn new(inner: Arc<JjBackend>) -> Self {
            Self {
                inner,
                diff_calls: AtomicUsize::new(0),
                fail_diff: AtomicBool::new(false),
            }
        }

        pub fn diff_calls(&self) -> usize {
            self.diff_calls.load(Ordering::SeqCst)
        }

        pub fn fail_diff(&self) {
            self.fail_diff.store(true, Ordering::SeqCst);
        }
    }

    impl ExecutionWorkspaceProvider for DiffProbe {
        fn backend(&self) -> ExecutionWorkspaceBackend {
            ExecutionWorkspaceProvider::backend(&*self.inner)
        }

        fn promotion_snapshots_dirty(&self) -> bool {
            ExecutionWorkspaceProvider::promotion_snapshots_dirty(&*self.inner)
        }

        fn resolve_target(
            &self,
            execution_id: Ulid,
            spec: &TargetSpec,
            forge: Option<&dyn Forge>,
        ) -> KataResult<ExecutionTarget> {
            ExecutionWorkspaceProvider::resolve_target(&*self.inner, execution_id, spec, forge)
        }

        fn release_target_pins(&self, execution_id: Ulid) -> KataResult<()> {
            ExecutionWorkspaceProvider::release_target_pins(&*self.inner, execution_id)
        }

        fn sweep_target_pins(
            &self,
            claim: &dyn Fn(Ulid) -> TargetPinClaim,
        ) -> KataResult<TargetPinSweep> {
            ExecutionWorkspaceProvider::sweep_target_pins(&*self.inner, claim)
        }

        fn create_workspace(
            &self,
            key: &ExecutionWorkspaceKey,
            target: &ExecutionTarget,
        ) -> KataResult<ExecutionWorkspaceHandle> {
            ExecutionWorkspaceProvider::create_workspace(&*self.inner, key, target)
        }

        fn refuse_unsupported_repository_features(
            &self,
            handle: &ExecutionWorkspaceHandle,
        ) -> KataResult<()> {
            ExecutionWorkspaceProvider::refuse_unsupported_repository_features(&*self.inner, handle)
        }

        fn committed_base_tree(
            &self,
            handle: &ExecutionWorkspaceHandle,
            bounds: WorkTreeInputBounds,
            put_member: &mut dyn FnMut(&[u8]) -> KataResult<ObjectId>,
        ) -> KataResult<CommittedBaseTree> {
            ExecutionWorkspaceProvider::committed_base_tree(
                &*self.inner,
                handle,
                bounds,
                put_member,
            )
        }

        fn committed_base_git_history(
            &self,
            handle: &ExecutionWorkspaceHandle,
            target: &ExecutionTarget,
            history_depth: Option<u32>,
            history_bytes_ceiling: u64,
            put_member: &mut dyn FnMut(&[u8]) -> KataResult<ObjectId>,
        ) -> KataResult<CommittedBaseGitView> {
            ExecutionWorkspaceProvider::committed_base_git_history(
                &*self.inner,
                handle,
                target,
                history_depth,
                history_bytes_ceiling,
                put_member,
            )
        }

        fn lookup_workspace(
            &self,
            key: &ExecutionWorkspaceKey,
        ) -> KataResult<Option<ExecutionWorkspaceHandle>> {
            ExecutionWorkspaceProvider::lookup_workspace(&*self.inner, key)
        }

        fn workspace_status(
            &self,
            key: &ExecutionWorkspaceKey,
        ) -> KataResult<Option<ExecutionWorkspaceStatus>> {
            ExecutionWorkspaceProvider::workspace_status(&*self.inner, key)
        }

        fn remove_workspace(&self, key: &ExecutionWorkspaceKey) -> KataResult<()> {
            ExecutionWorkspaceProvider::remove_workspace(&*self.inner, key)
        }

        fn reap_terminal_workspaces(
            &self,
            policy: TerminalWorkspaceReapPolicy,
            classify: &dyn Fn(Ulid) -> ExecutionLiveness,
        ) -> KataResult<usize> {
            ExecutionWorkspaceProvider::reap_terminal_workspaces(&*self.inner, policy, classify)
        }

        fn promote_workspace(
            &self,
            key: &ExecutionWorkspaceKey,
            pin: &CandidateTreePin,
            landing_branch: Option<&str>,
        ) -> KataResult<PromotedWorkspace> {
            ExecutionWorkspaceProvider::promote_workspace(&*self.inner, key, pin, landing_branch)
        }

        fn park_workspace(
            &self,
            key: &ExecutionWorkspaceKey,
            label: Option<&str>,
        ) -> KataResult<ParkedWorkspace> {
            ExecutionWorkspaceProvider::park_workspace(&*self.inner, key, label)
        }

        fn parked_ref_name(&self, key: &ExecutionWorkspaceKey, label: Option<&str>) -> String {
            ExecutionWorkspaceProvider::parked_ref_name(&*self.inner, key, label)
        }

        fn lookup_parked_workspace(
            &self,
            key: &ExecutionWorkspaceKey,
            ref_name: &str,
        ) -> KataResult<Option<ParkedWorkspace>> {
            ExecutionWorkspaceProvider::lookup_parked_workspace(&*self.inner, key, ref_name)
        }

        fn lookup_promoted_workspace(
            &self,
            key: &ExecutionWorkspaceKey,
            base_ref: &str,
            candidate_commit_sha: &str,
        ) -> KataResult<Option<PromotedWorkspace>> {
            ExecutionWorkspaceProvider::lookup_promoted_workspace(
                &*self.inner,
                key,
                base_ref,
                candidate_commit_sha,
            )
        }

        fn apply_work_delta(
            &self,
            handle: &ExecutionWorkspaceHandle,
            expected_wc_commit: &str,
            delta: &TreeDelta,
            members: &dyn Fn(ObjectId, u64) -> KataResult<Vec<u8>>,
            effect_tag: &str,
        ) -> KataResult<AppliedCandidate> {
            ExecutionWorkspaceProvider::apply_work_delta(
                &*self.inner,
                handle,
                expected_wc_commit,
                delta,
                members,
                effect_tag,
            )
        }

        fn classify_work_apply(
            &self,
            handle: &ExecutionWorkspaceHandle,
            recorded_head_commit: &str,
            effect_tag: &str,
            delta: &TreeDelta,
            since_ms: i64,
        ) -> KataResult<WorkApplyState> {
            ExecutionWorkspaceProvider::classify_work_apply(
                &*self.inner,
                handle,
                recorded_head_commit,
                effect_tag,
                delta,
                since_ms,
            )
        }

        fn repair_stale_checkout(&self, handle: &ExecutionWorkspaceHandle) -> KataResult<()> {
            ExecutionWorkspaceProvider::repair_stale_checkout(&*self.inner, handle)
        }

        fn commit_workspace_effect(
            &self,
            key: &ExecutionWorkspaceKey,
            expected_wc_commit: &str,
            effect_tag: &str,
        ) -> KataResult<CommittedEffect> {
            ExecutionWorkspaceProvider::commit_workspace_effect(
                &*self.inner,
                key,
                expected_wc_commit,
                effect_tag,
            )
        }

        fn park_workspace_effect(
            &self,
            key: &ExecutionWorkspaceKey,
            expected_wc_commit: &str,
            delivered_commit: &str,
            effect_tag: &str,
        ) -> KataResult<ParkedWorkspace> {
            ExecutionWorkspaceProvider::park_workspace_effect(
                &*self.inner,
                key,
                expected_wc_commit,
                delivered_commit,
                effect_tag,
            )
        }

        fn promote_workspace_effect(
            &self,
            key: &ExecutionWorkspaceKey,
            pin: &CandidateTreePin,
            expected_wc_commit: &str,
            delivered_commit: &str,
            effect_tag: &str,
            landing_branch: Option<&str>,
        ) -> KataResult<PromotedWorkspace> {
            ExecutionWorkspaceProvider::promote_workspace_effect(
                &*self.inner,
                key,
                pin,
                expected_wc_commit,
                delivered_commit,
                effect_tag,
                landing_branch,
            )
        }

        fn workspace_effect_delivered_commit(
            &self,
            op: WorkspaceEffectOp,
            candidate_commit: &str,
            committed_commit: &str,
        ) -> KataResult<String> {
            ExecutionWorkspaceProvider::workspace_effect_delivered_commit(
                &*self.inner,
                op,
                candidate_commit,
                committed_commit,
            )
        }

        fn require_clean_recorded_candidate(
            &self,
            key: &ExecutionWorkspaceKey,
            expected_wc_commit: &str,
        ) -> KataResult<ExecutionWorkspaceStatus> {
            ExecutionWorkspaceProvider::require_clean_recorded_candidate(
                &*self.inner,
                key,
                expected_wc_commit,
            )
        }

        fn classify_workspace_effect(
            &self,
            key: &ExecutionWorkspaceKey,
            handle: Option<&ExecutionWorkspaceHandle>,
            op: WorkspaceEffectOp,
            recorded_candidate: &str,
            delivered_commit: &str,
            landing_branch: Option<&str>,
        ) -> KataResult<WorkspaceEffectClass> {
            ExecutionWorkspaceProvider::classify_workspace_effect(
                &*self.inner,
                key,
                handle,
                op,
                recorded_candidate,
                delivered_commit,
                landing_branch,
            )
        }

        fn ensure_workspace_ref(
            &self,
            key: &ExecutionWorkspaceKey,
            ref_name: &str,
            commit_sha: &str,
            effect_tag: &str,
        ) -> KataResult<()> {
            ExecutionWorkspaceProvider::ensure_workspace_ref(
                &*self.inner,
                key,
                ref_name,
                commit_sha,
                effect_tag,
            )
        }

        fn teardown_workspace_effect(
            &self,
            key: &ExecutionWorkspaceKey,
            effect_tag: &str,
        ) -> KataResult<()> {
            ExecutionWorkspaceProvider::teardown_workspace_effect(&*self.inner, key, effect_tag)
        }

        fn write_workspace_effect_forge_ref(
            &self,
            key: &ExecutionWorkspaceKey,
            branch: &str,
            expected_wc_commit: &str,
            delivered_commit: &str,
            effect_tag: &str,
        ) -> KataResult<()> {
            ExecutionWorkspaceProvider::write_workspace_effect_forge_ref(
                &*self.inner,
                key,
                branch,
                expected_wc_commit,
                delivered_commit,
                effect_tag,
            )
        }

        fn push_workspace_effect_ref_expecting(
            &self,
            remote: &str,
            branch: &str,
            commit: &str,
            expected_remote: Option<&str>,
        ) -> KataResult<()> {
            ExecutionWorkspaceProvider::push_workspace_effect_ref_expecting(
                &*self.inner,
                remote,
                branch,
                commit,
                expected_remote,
            )
        }

        fn park_workspace_recorded(
            &self,
            key: &ExecutionWorkspaceKey,
            label: Option<&str>,
            expected_wc_commit: &str,
        ) -> KataResult<ParkedWorkspace> {
            ExecutionWorkspaceProvider::park_workspace_recorded(
                &*self.inner,
                key,
                label,
                expected_wc_commit,
            )
        }

        fn recorded_workspace_status(
            &self,
            key: &ExecutionWorkspaceKey,
        ) -> KataResult<Option<RecordedWorkspaceStatus>> {
            ExecutionWorkspaceProvider::recorded_workspace_status(&*self.inner, key)
        }

        fn recorded_commit_diff(
            &self,
            base_commit: &str,
            head_commit: &str,
        ) -> KataResult<Vec<RecordedPathChange>> {
            self.diff_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_diff.load(Ordering::SeqCst) {
                return Err(KataError::Internal(
                    "injected recorded_commit_diff refusal".into(),
                ));
            }
            ExecutionWorkspaceProvider::recorded_commit_diff(&*self.inner, base_commit, head_commit)
        }

        fn recorded_commit_text_diff(
            &self,
            base_commit: &str,
            head_commit: &str,
            max_bytes: usize,
            path: Option<&str>,
        ) -> KataResult<RecordedTextDiff> {
            ExecutionWorkspaceProvider::recorded_commit_text_diff(
                &*self.inner,
                base_commit,
                head_commit,
                max_bytes,
                path,
            )
        }

        fn workspace_effect_candidate_commit(
            &self,
            key: &ExecutionWorkspaceKey,
        ) -> KataResult<Option<String>> {
            ExecutionWorkspaceProvider::workspace_effect_candidate_commit(&*self.inner, key)
        }

        fn commit_tree_id(&self, commit_sha: &str) -> KataResult<String> {
            ExecutionWorkspaceProvider::commit_tree_id(&*self.inner, commit_sha)
        }

        fn workspace_effect_candidate_tree(
            &self,
            key: &ExecutionWorkspaceKey,
        ) -> KataResult<Option<String>> {
            ExecutionWorkspaceProvider::workspace_effect_candidate_tree(&*self.inner, key)
        }

        fn forge_export_remote(&self, branch: &str) -> KataResult<String> {
            ExecutionWorkspaceProvider::forge_export_remote(&*self.inner, branch)
        }

        fn forge_export_repository(&self, remote: &str) -> KataResult<String> {
            ExecutionWorkspaceProvider::forge_export_repository(&*self.inner, remote)
        }

        fn forge_remote_head(
            &self,
            remote: &str,
            branch: &str,
            timeout: Duration,
        ) -> KataResult<Option<String>> {
            ExecutionWorkspaceProvider::forge_remote_head(&*self.inner, remote, branch, timeout)
        }

        fn query_revset(
            &self,
            worktree: &Path,
            revset: &str,
            limit: usize,
        ) -> KataResult<RevsetQueryResult> {
            ExecutionWorkspaceProvider::query_revset(&*self.inner, worktree, revset, limit)
        }
    }
}
