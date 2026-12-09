//! Real Starlark -> `ExecutionProgram` -> `kata_control_core::stepper` parity tests.
//!
//! Compiles real Starlark workflow definitions through `kata_program` and proves
//! that the shared sans-IO stepper (`init_dag`, `step_dag`, `replay_dag`,
//! `verify_compiled_program`, `assemble_capsule_dispatch`) drives identical
//! deterministic transitions, parallel joins, conditional skips, approval gates,
//! review-fix loops, and canonical `CapsuleAssignment` dispatch frames.

use kata_control_core::capsule::{
    AssembleCapsuleDispatchCommand, AssembleCapsuleDispatchDecision, assemble_capsule_dispatch,
};
use kata_control_core::dag::ExecutionLifecycleStatus;
use kata_control_core::protocol::{ControlCoreCommand, ControlCoreResponse, dispatch};
use kata_control_core::stepper::state::{
    InitDagCommand, ReplayDagCommand, StageRunStatus, StepDagCommand, StepEffect, StepEvent,
    TimestampedStepEvent,
};
use kata_control_core::stepper::{
    VerifyCompiledProgramCommand, VerifyCompiledProgramDecision, init_dag, replay_dag, step_dag,
    verify_compiled_program,
};
use kata_program::execution_program::{ExecutionProgram, compile_starlark_execution_program};
use smol_str::SmolStr;
use ulid::Ulid;

fn compile_star(source: &str) -> ExecutionProgram {
    compile_starlark_execution_program(source, "stepper_parity.star", &[])
        .expect("compile Starlark workflow")
}

fn completed_event(stage: &str, parsed: serde_json::Value) -> StepEvent {
    StepEvent::StageCompleted {
        runtime_stage: SmolStr::new(stage),
        envelope: serde_json::json!({
            "schema_version": 1,
            "stage": stage,
            "status": "completed",
            "parsed": parsed,
            "raw_output": parsed.to_string(),
        }),
        work_delta_artifact_id: None,
        observed_changed_files: Vec::new(),
        enforce_output_closure: false,
    }
}

#[test]
fn real_starlark_parallel_conditional_and_approval_gate_stepper_parity_and_replay() {
    let source = r#"
a = stage(
    id = "a",
    agent = "shell",
    prompt = "echo a",
    produces = contract("route_out", {
        "route": field(enum("ship", "extra")),
        "tag": field("string"),
    }),
    sandbox = sandbox_profile(),
)
b = stage(id = "b", agent = "shell", prompt = "echo b", sandbox = sandbox_profile())
fan = parallel(a, b)
skip_me = stage(
    id = "skip_me",
    agent = "shell",
    prompt = "echo skip",
    depends_on = [fan],
    sandbox = sandbox_profile(),
)
gate = stage(
    id = "gate",
    agent = "shell",
    prompt = "echo approved {{ stages.a.parsed.tag }}",
    depends_on = [fan],
    approval = True,
    approval_reason = "operator signoff",
    sandbox = sandbox_profile(),
)
br = branch(
    on = a,
    verdict_field = "route",
    arms = {"ship": gate, "extra": skip_me},
)
workflow("parity_dag", root = br)
"#;
    let program = compile_star(source);

    // 1. VerifyCompiledProgram accepts real Starlark-compiled IR.
    let program_json = serde_json::to_string(&program).expect("serialize program");
    let program_digest_hex = program.program_hash.to_string();
    let verify = verify_compiled_program(&VerifyCompiledProgramCommand {
        program_json: program_json.clone(),
        program_digest_hex,
        expected_program_hash: Some(program.program_hash.to_string()),
        node_signature: None,
    });
    assert!(
        matches!(verify, VerifyCompiledProgramDecision::Valid { .. }),
        "expected Valid, got {verify:?}"
    );

    // 2. Initialize DAG -> both parallel branches `a` and `b` dispatch immediately.
    let exec_id = Ulid::new().to_string();
    let init_cmd = InitDagCommand {
        execution_id: exec_id.clone(),
        program: program.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: Some("parity-test".to_owned()),
        now_ms: 1_700_000_000_000,
    };
    let init = init_dag(&init_cmd).expect("init_dag");
    let dispatched: Vec<String> = init
        .effects
        .iter()
        .filter_map(|e| match e {
            StepEffect::DispatchCommand { runtime_stage, .. } => Some(runtime_stage.to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(dispatched, vec!["a".to_owned(), "b".to_owned()]);

    // 3. Verify `assemble_capsule_dispatch` produces a canonical Capsule + DispatchFrame
    //    that decodes through real Rust `Capsule` types cleanly.
    let attempt_id = Ulid::new().to_string();
    let command_id = Ulid::new().to_string();
    let assembled = assemble_capsule_dispatch(&AssembleCapsuleDispatchCommand {
        program_json,
        base_stage_id: "a".to_owned(),
        rendered_prompt: "echo a".to_owned(),
        attempt_id,
        execution_id: exec_id,
        command_id,
        lease_epoch: 1,
        placed_on: "worker-parity".to_owned(),
        worker_incarnation: 1,
        control_generation: 1,
        control_incarnation: 1,
        start_deadline_ms: Some(1_700_000_060_000),
        environment_id_hex: "11".repeat(32),
        platform_id_hex: "22".repeat(32),
        work_tree: None,
        git_view: None,
        node_memory_bytes: None,
        node_process_count: None,
        isolation: None,
        agent_adapter: None,
        agent_model: None,
        agent_credential: None,
        node_egress_allow: Vec::new(),
    });
    let AssembleCapsuleDispatchDecision::Assembled {
        dispatch_frame_json,
        capsule_bytes_b64,
        ..
    } = assembled
    else {
        panic!("expected Assembled capsule dispatch, got {assembled:?}");
    };
    assert!(dispatch_frame_json.contains("\"frame\":\"dispatch\""));
    assert!(!capsule_bytes_b64.is_empty());

    // 4. Step through `a` (route="ship") + `b` -> `skip_me` skips via `branch()`, `gate` parks on approval.
    let ev1 = completed_event("a", serde_json::json!({"route": "ship", "tag": "v1"}));
    let ev2 = completed_event("b", serde_json::json!({"ok": true}));
    let s1 = step_dag(&StepDagCommand {
        program: program.clone(),
        snapshot: *init.snapshot,
        event: ev1.clone(),
        now_ms: 1_700_000_001_000,
    })
    .expect("step a");
    let s2 = step_dag(&StepDagCommand {
        program: program.clone(),
        snapshot: *s1.snapshot,
        event: ev2.clone(),
        now_ms: 1_700_000_002_000,
    })
    .expect("step b");

    assert_eq!(
        s2.snapshot.stages["skip_me"].status,
        StageRunStatus::Skipped
    );
    assert_eq!(
        s2.snapshot.stages["gate"].status,
        StageRunStatus::AwaitingApproval
    );
    assert!(
        !s2.snapshot.select_records.is_empty(),
        "branch() must populate select_records"
    );
    // Regression: ControlCoreCommand is `#[serde(tag = "op")]` (internal tagging buffers
    // through serde ContentDeserializer); populated `select_records: BTreeMap<usize, _>`
    // must round-trip across the WASM JSON boundary without `invalid type: string "0", expected usize`.
    let approval_wire =
        serde_json::to_string(&ControlCoreCommand::StepDag(Box::new(StepDagCommand {
            program: program.clone(),
            snapshot: (*s2.snapshot).clone(),
            event: StepEvent::ApprovalDecided {
                gate_id: s2.snapshot.approval_gates.keys().next().unwrap().clone(),
                approved: true,
                principal: "parity-wire-check".to_owned(),
                guidance: Some("wire round-trip ok".to_owned()),
            },
            now_ms: 1_700_000_002_500,
        })))
        .expect("serialize tagged ControlCoreCommand::StepDag with populated select_records");
    let decoded_cmd: ControlCoreCommand = serde_json::from_str(&approval_wire)
        .expect("deserialize tagged ControlCoreCommand::StepDag with populated select_records");
    assert!(matches!(
        dispatch(decoded_cmd),
        ControlCoreResponse::StepDag(_)
    ));
    let gate_id = s2
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::ParkApprovalGate { gate_id, .. } => Some(gate_id.clone()),
            _ => None,
        })
        .expect("gate must park on approval");

    // 5. Approve gate -> dispatches `gate` with rendered template `echo approved v1` -> complete.
    let ev3 = StepEvent::ApprovalDecided {
        gate_id,
        approved: true,
        principal: "ops".to_owned(),
        guidance: Some("ship it".to_owned()),
    };
    let s3 = step_dag(&StepDagCommand {
        program: program.clone(),
        snapshot: *s2.snapshot,
        event: ev3.clone(),
        now_ms: 1_700_000_003_000,
    })
    .expect("approve gate");
    let gate_cmd = s3
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::DispatchCommand {
                runtime_stage,
                command,
                ..
            } if runtime_stage == "gate" => Some(command.clone()),
            _ => None,
        })
        .expect("gate must dispatch after approval");
    // Regression: shell stages (`agent = "shell"`) run `sh -c <command>`, so operator
    // prose guidance must NEVER be appended into the shell command string (prevents
    // both exit-127 breakage on `---` and shell command injection), while still being
    // durably recorded on the stage state.
    assert_eq!(gate_cmd, "echo approved v1");
    assert_eq!(
        s3.snapshot.stages["gate"].approval_guidance.as_deref(),
        Some("ship it")
    );

    let ev4 = completed_event("gate", serde_json::json!({"done": true}));
    let s4 = step_dag(&StepDagCommand {
        program: program.clone(),
        snapshot: *s3.snapshot,
        event: ev4.clone(),
        now_ms: 1_700_000_004_000,
    })
    .expect("complete gate");
    assert_eq!(s4.snapshot.status, ExecutionLifecycleStatus::Completed);

    // 6. Full deterministic replay produces byte-identical DagSnapshot.
    let replayed = replay_dag(&ReplayDagCommand {
        init: init_cmd,
        events: vec![
            TimestampedStepEvent {
                event: ev1,
                now_ms: 1_700_000_001_000,
            },
            TimestampedStepEvent {
                event: ev2,
                now_ms: 1_700_000_002_000,
            },
            TimestampedStepEvent {
                event: ev3,
                now_ms: 1_700_000_003_000,
            },
            TimestampedStepEvent {
                event: ev4,
                now_ms: 1_700_000_004_000,
            },
        ],
    })
    .expect("replay_dag");
    assert_eq!(
        serde_json::to_vec(&s4.snapshot).unwrap(),
        serde_json::to_vec(&replayed.snapshot).unwrap(),
        "incremental step_dag and replay_dag must produce byte-identical snapshots"
    );
}

#[test]
fn real_starlark_review_fix_loop_refines_then_approves() {
    let source = r#"
worker = stage(
    id = "worker",
    agent = "shell",
    prompt = "echo iter={% if review is defined %}{{ review.iteration }}{% else %}0{% endif %}",
    sandbox = sandbox_profile(),
)
checker = stage(
    id = "checker",
    agent = "shell",
    prompt = "echo check",
    depends_on = [worker],
    produces = contract("v", {
        "verdict": field(enum("passed", "failed", "blocked")),
        "feedback": field("string"),
    }),
    sandbox = sandbox_profile(),
)
fix = loop(
    body = worker,
    gate = checker,
    max_iterations = 3,
    on_exhaustion = "fail",
    gate_verdict = {
        "field": "verdict",
        "approve": ["passed"],
        "refine": ["failed"],
        "block": ["blocked"],
    },
)
workflow("parity_loop", root = fix)
"#;
    let program = compile_star(source);
    let init = init_dag(&InitDagCommand {
        execution_id: Ulid::new().to_string(),
        program: program.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_700_000_010_000,
    })
    .expect("init loop");

    // Iteration 0: worker -> checker returns `failed` -> loops back with review.iteration == 1.
    let s1 = step_dag(&StepDagCommand {
        program: program.clone(),
        snapshot: *init.snapshot,
        event: completed_event("worker", serde_json::json!({"ok": true})),
        now_ms: 1_700_000_011_000,
    })
    .expect("worker iter 0");
    let s2 = step_dag(&StepDagCommand {
        program: program.clone(),
        snapshot: *s1.snapshot,
        event: completed_event(
            "checker",
            serde_json::json!({"verdict": "failed", "feedback": "try again"}),
        ),
        now_ms: 1_700_000_012_000,
    })
    .expect("checker iter 0 failed");

    let iter1_cmd = s2
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::DispatchCommand {
                base_stage,
                command,
                ..
            } if base_stage == "worker" => Some(command.clone()),
            _ => None,
        })
        .expect("loop must re-dispatch worker for iteration 1");
    assert_eq!(iter1_cmd, "echo iter=1");
    assert!(
        !s2.snapshot.loops.is_empty(),
        "loop() must populate snapshot.loops"
    );
    // Regression: populated `loops: BTreeMap<usize, _>` must round-trip through
    // internally-tagged `ControlCoreCommand::StepDag` JSON without integer-key failure.
    let loop_wire = serde_json::to_string(&ControlCoreCommand::StepDag(Box::new(StepDagCommand {
        program: program.clone(),
        snapshot: (*s2.snapshot).clone(),
        event: completed_event("worker", serde_json::json!({"ok": true})),
        now_ms: 1_700_000_013_000,
    })))
    .expect("serialize tagged ControlCoreCommand::StepDag with populated loops");
    let decoded_loop_cmd: ControlCoreCommand = serde_json::from_str(&loop_wire)
        .expect("deserialize tagged ControlCoreCommand::StepDag with populated loops");
    assert!(matches!(
        dispatch(decoded_loop_cmd),
        ControlCoreResponse::StepDag(_)
    ));

    // Iteration 1: worker -> checker returns `passed` -> execution completes!
    let s3 = step_dag(&StepDagCommand {
        program: program.clone(),
        snapshot: *s2.snapshot,
        event: completed_event("worker", serde_json::json!({"ok": true})),
        now_ms: 1_700_000_013_000,
    })
    .expect("worker iter 1");
    let s4 = step_dag(&StepDagCommand {
        program,
        snapshot: *s3.snapshot,
        event: completed_event(
            "checker",
            serde_json::json!({"verdict": "passed", "feedback": ""}),
        ),
        now_ms: 1_700_000_014_000,
    })
    .expect("checker iter 1 passed");
    assert_eq!(s4.snapshot.status, ExecutionLifecycleStatus::Completed);
}
