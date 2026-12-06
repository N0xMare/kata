//! `wait` — the multi-run `select` operation
//! (`kata_op_contract::Operation::Wait`) dispatched through
//! `kata_api::op_dispatch::invoke_operation`.
//!
//! The wakes are read against the run's own record (`wait_terminal`) and the
//! operational plane through a second raw handle, not against the wait's answer.

#![allow(clippy::large_futures)]

mod common;
use common::*;

use std::sync::Arc;
use std::time::{Duration, Instant};

use kata_api::executor::{ExecutionStatus, WorkflowExecutor};
use kata_api::op_dispatch::invoke_operation;
use kata_op_contract::Operation;
use kata_op_contract::responses::WaitResponse;
use kata_program::execution_program::compile_starlark_execution_program;
use kata_types::approval::ApprovalPrincipal;
use kata_types::execution::ExecutionHumanRequestAnswerRequest;
use serde_json::{Value, json};
use ulid::Ulid;

const WAIT_PACK: &str = include_str!("../../../workflows/examples/durable-wait-signal.star");

/// Submit the shipped `durable-wait-signal` pack and return once its blocking
/// request has parked `decide` — read off the operational plane through a
/// second raw handle.
async fn submit_parked(stack: &ExecutorStack) -> String {
    let program = compile_starlark_execution_program(WAIT_PACK, "durable-wait-signal.star", &[])
        .expect("the pack compiles under oci");
    let id = stack
        .executor
        .submit_execution_program(program)
        .expect("submit succeeds");
    let execution = Ulid::from_string(&id).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let parked: i64 = rusqlite::Connection::open_with_flags(
            stack.op_path.as_ref().expect("stack keeps the op path"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
        .query_row(
            "SELECT count(*) FROM attempt_projection WHERE execution_id = ?1 \
               AND state = 'awaiting_input'",
            [execution.to_bytes().to_vec()],
            |row| row.get(0),
        )
        .unwrap();
        if parked == 1 {
            return id;
        }
        assert!(
            Instant::now() < deadline,
            "the blocking request never parked"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_op(executor: &Arc<WorkflowExecutor>, args: Value) -> WaitResponse {
    let value = invoke_operation(executor, Operation::Wait, args)
        .await
        .expect("wait succeeds");
    serde_json::from_value(value).expect("wait decodes as the contract response")
}

async fn observe_cursor(executor: &Arc<WorkflowExecutor>, id: &str) -> String {
    let value = invoke_operation(
        executor,
        Operation::Observe,
        json!({ "execution_id": id, "compact": true }),
    )
    .await
    .expect("observe succeeds");
    value["state_cursor"]
        .as_str()
        .expect("observe carries a state cursor")
        .to_owned()
}

/// A MULTI-RUN SELECT: watching two parked runs under `wake_on = terminal`
/// parks until one settles mid-wait — naming only that run — and answers both
/// compact snapshots in request order.
#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn a_terminal_wait_wakes_on_the_first_run_to_settle() {
    let stack = boot_executor();
    let executor = Arc::clone(&stack.executor);
    let parked_a = submit_parked(&stack).await;
    let parked_b = submit_parked(&stack).await;

    let waiter = {
        let executor = Arc::clone(&executor);
        let a = parked_a.clone();
        let b = parked_b.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let waited = wait_op(
                &executor,
                json!({
                    "execution_ids": [a, b],
                    "wake_on": "terminal",
                    "timeout_secs": 60,
                }),
            )
            .await;
            (waited, started.elapsed())
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !waiter.is_finished(),
        "both runs are non-terminal, so the terminal wait must park before any answer"
    );

    // Pausing `parked_a` moves its state_cursor WITHOUT making it terminal:
    // a `wake_on = terminal` wait must stay parked.
    executor
        .pause(
            Ulid::from_string(&parked_a).unwrap(),
            Some("non-terminal move".to_owned()),
        )
        .expect("pause succeeds");
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !waiter.is_finished(),
        "a non-terminal pause must NOT wake a `wake_on = terminal` wait"
    );

    // Unblock `parked_b` so it settles to `completed` mid-wait.
    stack.mock.push(kata_test_utils::MockResponse::Json(json!({
        "decided": true,
        "answer": "proceed",
        "source": "operator",
    })));
    executor
        .answer_human_request(
            Ulid::from_string(&parked_b).unwrap(),
            ExecutionHumanRequestAnswerRequest {
                request_id: "proceed_q".to_owned(),
                answer_summary: "proceed".to_owned(),
                answered_by_steering_id: None,
            },
            Some(&ApprovalPrincipal::UnauthenticatedLoopback),
        )
        .expect("answer unblocks parked_b");

    let (waited, elapsed) = waiter.await.unwrap();
    assert!(
        elapsed < Duration::from_secs(30),
        "the settle woke the wait, not its bound"
    );
    // The witness: `parked_b`'s own record is terminal.
    let record = wait_terminal(&executor, &parked_b).await;
    assert_eq!(record.status, ExecutionStatus::Completed, "{record:?}");

    assert!(!waited.timed_out, "{waited:?}");
    assert_eq!(waited.woken_ids, [parked_b.as_str()], "{waited:?}");
    let ids: Vec<&str> = waited
        .executions
        .iter()
        .map(|e| e.execution_id.as_str())
        .collect();
    assert_eq!(ids, [parked_a.as_str(), parked_b.as_str()], "request order");
    assert!(!waited.executions[0].terminal, "{waited:?}");
    assert!(waited.executions[0].paused, "{waited:?}");
    assert!(waited.executions[1].terminal, "{waited:?}");
    assert_eq!(waited.executions[1].status, "completed", "{waited:?}");
    assert!(
        waited.executions.iter().all(|e| e.stage_outputs.is_empty()),
        "the snapshots are compact: {waited:?}"
    );
}

/// `wake_on = stage_change`: a stale `known_states` cursor wakes at entry; a
/// current cursor OR matching status string parks; a NON-TERMINAL mid-wait
/// transition (pause/resume) wakes the wait via `OperationalDb::liveness()`
/// with `terminal == false` and a moved `state_cursor` (proving the
/// `StageChange` loop clause is non-vacuous); and `known_states` is ignored
/// under `wake_on = terminal`.
#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn a_stage_change_wait_wakes_on_a_stale_cursor_and_on_a_transition() {
    let stack = boot_executor();
    let executor = Arc::clone(&stack.executor);
    let id = submit_parked(&stack).await;
    let cursor = observe_cursor(&executor, &id).await;

    // A stale cursor wakes at once under stage_change.
    let started = Instant::now();
    let stale = wait_op(
        &executor,
        json!({
            "execution_ids": [id],
            "timeout_secs": 30,
            "known_states": { id.clone(): "0000000000000000" },
        }),
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(5), "{stale:?}");
    assert!(!stale.timed_out, "{stale:?}");
    assert_eq!(stale.woken_ids, [id.as_str()], "{stale:?}");

    // Stale known_states is ignored under `wake_on = terminal`.
    let started = Instant::now();
    let ignored_under_terminal = wait_op(
        &executor,
        json!({
            "execution_ids": [id],
            "wake_on": "terminal",
            "timeout_secs": 1,
            "known_states": { id.clone(): "0000000000000000" },
        }),
    )
    .await;
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert!(
        ignored_under_terminal.timed_out,
        "terminal wait ignores stale known_states: {ignored_under_terminal:?}"
    );
    assert!(ignored_under_terminal.woken_ids.is_empty());

    // Both the current cursor AND the matching status string ("running") park
    // until timeout when nothing moves.
    for known in [cursor.as_str(), "running"] {
        let started = Instant::now();
        let quiet = wait_op(
            &executor,
            json!({
                "execution_ids": [id],
                "timeout_secs": 1,
                "known_states": { id.clone(): known },
            }),
        )
        .await;
        assert!(started.elapsed() >= Duration::from_secs(1), "{quiet:?}");
        assert!(quiet.timed_out, "known={known}: {quiet:?}");
        assert!(quiet.woken_ids.is_empty(), "known={known}: {quiet:?}");
        assert_eq!(
            quiet.executions[0].state_cursor.as_deref(),
            Some(cursor.as_str())
        );
    }

    // A NON-TERMINAL mid-wait transition (pausing the parked run) must wake
    // `wake_on = stage_change` with `terminal == false` and a new cursor.
    // Deleting the `StageChange` loop clause would leave this parked until timeout.
    let waiter = {
        let executor = Arc::clone(&executor);
        let id = id.clone();
        let cursor = cursor.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let waited = wait_op(
                &executor,
                json!({
                    "execution_ids": [id],
                    "wake_on": "stage_change",
                    "timeout_secs": 120,
                    "known_states": { id.clone(): cursor },
                }),
            )
            .await;
            (waited, started.elapsed())
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!waiter.is_finished(), "the wait parks while nothing moves");
    executor
        .pause(
            Ulid::from_string(&id).unwrap(),
            Some("mid-wait stage_change witness".to_owned()),
        )
        .expect("pause moves the cursor without terminating");
    let (waited, elapsed) = waiter.await.unwrap();
    assert!(elapsed < Duration::from_secs(30), "woken, not timed out");
    assert!(!waited.timed_out, "{waited:?}");
    assert_eq!(waited.woken_ids, [id.as_str()], "{waited:?}");
    assert!(
        !waited.executions[0].terminal,
        "non-terminal wake proves the StageChange loop clause fired, not `*terminal`: {waited:?}"
    );
    assert!(waited.executions[0].paused, "{waited:?}");
    assert_ne!(
        waited.executions[0].state_cursor.as_deref(),
        Some(cursor.as_str()),
        "{waited:?}"
    );
}

/// Every malformed request is refused `usage` — a bound is never clamped and
/// duplicate ids are refused — and an id naming no execution is `not_found`.
#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn malformed_waits_are_refused() {
    let stack = boot_executor();
    let executor = Arc::clone(&stack.executor);
    let id = executor
        .submit_execution_program(compile_definition(tiny_definition("wait-refusals")))
        .expect("submit succeeds");
    wait_terminal(&executor, &id).await;

    let too_many: Vec<String> = (0..=kata_op_contract::requests::MAX_WAIT_EXECUTION_IDS)
        .map(|_| Ulid::new().to_string())
        .collect();
    for (args, code) in [
        (json!({ "execution_ids": [] }), "usage"),
        (json!({ "execution_ids": too_many }), "usage"),
        (json!({ "execution_ids": [id, id] }), "usage"),
        (json!({ "execution_ids": [id, "  "] }), "usage"),
        (json!({ "execution_ids": [id], "timeout_secs": 0 }), "usage"),
        (
            json!({ "execution_ids": [id], "timeout_secs": 601 }),
            "usage",
        ),
        (
            json!({ "execution_ids": [id, Ulid::new().to_string()] }),
            "not_found",
        ),
        (json!({ "execution_ids": ["not-a-ulid"] }), "not_found"),
    ] {
        let error = invoke_operation(&executor, Operation::Wait, args.clone())
            .await
            .expect_err("refused");
        assert_eq!(error.code.as_str(), code, "{args}: {error:?}");
    }
}

/// The wait loop must spend ZERO VCS `recorded_commit_diff` calls while parked
/// and rechecking on liveness wakes (even when watching a paused isolated run
/// whose candidate has changed files), calling it at most once on return.
#[kata_test_utils::kata_timeout]
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_runs_zero_vcs_diffs_while_parked_and_one_on_return() {
    use kata_effects_contract::{ExecutionWorkspaceKey, ExecutionWorkspaceProvider};
    use kata_vcs::VcsBackend as _;

    let tmp = tempfile::tempdir().unwrap();
    kata_test_utils::git::init_git_repo_at(tmp.path());
    let base = String::from_utf8(
        std::process::Command::new("git")
            .args(["-C", tmp.path().to_str().unwrap(), "rev-parse", "main"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_owned();
    let backend = Arc::new(
        <kata_vcs::JjBackend as kata_vcs::VcsBackend>::open(tmp.path()).expect("open jj backend"),
    );
    let counting = Arc::new(diff_probe::DiffProbe::new(Arc::clone(&backend)));
    let provider: Arc<dyn ExecutionWorkspaceProvider> = counting.clone();

    let execution_id = Ulid::new();
    let key = ExecutionWorkspaceKey::execution(execution_id);
    let mut def = tiny_definition("wait-zero-vcs-in-loop");
    def.worktree_isolated = true;
    let program = compile_definition(def);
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
    let _attempt = seed_dispatched_capsule_attempt_on_authority(&executor, execution_id, "only")
        .expect("seed attempt");
    let ws = kata_vcs::test_support::create_trunk_workspace(&*provider, &key)
        .expect("create workspace")
        .path;
    std::fs::write(ws.join("loop_delta.txt"), "hello\n").unwrap();
    backend
        .commit(&kata_types::AgentId(execution_id), "candidate")
        .unwrap();
    let candidate = provider
        .workspace_effect_candidate_commit(&key)
        .unwrap()
        .expect("candidate commit");
    let seed = kata_core::work_tree::declare_empty_tree(&stack.db, stack.store.cas(), execution_id)
        .expect("declare empty tree");
    stack
        .db
        .record_work_tree_head(execution_id, &base, seed.id().0.0, &candidate)
        .expect("record head");
    rusqlite::Connection::open(op_dir.path().join("operational.db"))
        .unwrap()
        .execute(
            "UPDATE execution_work_tree_heads SET head_seq = 1 WHERE execution_id = ?1",
            [execution_id.to_bytes().as_slice()],
        )
        .unwrap();
    // Pause the isolated run so `observe_changed_files` WILL run once on return,
    // while the wait loop itself must NOT call `recorded_commit_diff` across
    // multiple liveness wakes.
    executor
        .pause(execution_id, Some("paused-isolated".to_owned()))
        .expect("pause isolated");
    let id = execution_id.to_string();

    let waiter = {
        let executor = Arc::clone(&executor);
        let id = id.clone();
        tokio::spawn(async move {
            wait_op(
                &executor,
                json!({
                    "execution_ids": [id],
                    "wake_on": "terminal",
                    "timeout_secs": 2,
                }),
            )
            .await
        })
    };
    // Trigger several unrelated liveness commits while `wait` is parked so
    // `wait_reads` re-runs multiple times inside the loop.
    for n in 0..3 {
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            counting.diff_calls(),
            0,
            "wait loop must spend 0 VCS diff calls while parked (wake {n})"
        );
        let noise = executor
            .submit_execution_program(compile_definition(tiny_definition(&format!(
                "wait-noise-{n}"
            ))))
            .expect("submit noise");
        wait_terminal(&executor, &noise).await;
    }
    let waited = waiter.await.unwrap();
    assert!(waited.timed_out, "{waited:?}");
    assert_eq!(
        counting.diff_calls(),
        1,
        "exactly one VCS diff call on return for the paused isolated run"
    );
    assert_eq!(waited.executions[0].changed_files, ["loop_delta.txt"]);
}
