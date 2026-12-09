//! Exhaustive sans-IO DAG stepper + deterministic replay-fold tests covering
//! all 12 constructs, `VerifyCompiledProgram`, and `NextCronFire`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use kata_control_core::dag::ExecutionLifecycleStatus;
use kata_control_core::stepper::state::{
    InitDagCommand, ReplayDagCommand, StageRunStatus, StepDagCommand, StepEffect, StepEvent,
    TemplateContextData, TimerKind, TimestampedStepEvent, WorkHeadState,
};
use kata_control_core::stepper::{
    CompileResultSignature, NextCronFireCommand, NextCronFireDecision,
    VerifyCompiledProgramCommand, VerifyCompiledProgramDecision,
    compile_bundle_result_signing_bytes, init_dag, next_cron_fire, replay_dag, step_dag,
    verify_compiled_program,
};
use kata_crypto::SigningKey;
use kata_program_ir::execution_program::hashing::{
    hash_program_material, prompt_template_hash, stage_contract_hash, workflow_class_identity,
};
use kata_program_ir::execution_program::{
    BoundChildProgram, EXECUTION_PROGRAM_SCHEMA_VERSION, ExecutionExternalInputChannels,
    ExecutionHumanRequest, ExecutionHumanRequestQueue, ExecutionInvocationEnvelope,
    ExecutionMemorySelector, ExecutionMemorySelectors, ExecutionMemoryWriteback,
    ExecutionMemoryWritebacks, ExecutionOutputContract, ExecutionProgram, ExecutionProgramEdge,
    ExecutionProgramSource, ExecutionProgramStage, ExecutionProgramSummary,
    ExecutionPromptRendering, ExecutionStageOp, ExecutionStageOpKind, ExecutionStagePolicies,
    ExecutionValidationCriteria, ExecutionValidationCriterion, PayloadMarkers, StagePayload,
    SubworkflowSpec, VerifierReport, VerifierStatus, derive_execution_class_from_parts,
    materialize_sandbox, rederive_program_hash,
};
use kata_program_ir::invocation_plan::{
    InvocationRoleKind, InvocationRolePreview, ReviewQuorumPreview,
};
use kata_types::bound::Bound;
use kata_types::budget::BudgetPolicy;
use kata_types::cache::{CachePolicy, TokenUsage};
use kata_types::effect::ProviderFailureClass;
use kata_types::execution::{
    CandidateTreePin, ExecutionValidationCandidateEvidence, ExecutionValidationCriterionEvidence,
    ExecutionValidationCriterionStatus, ExecutionValidationEvidence,
    VALIDATION_CRITERION_CANDIDATE_EVIDENCE_SCHEMA_VERSION,
    VALIDATION_CRITERION_EVIDENCE_SCHEMA_VERSION,
};
use kata_types::memory::{MemoryObjectKind, MemoryObjectStatus, MemoryScope};
use kata_types::metering::{MeteredCost, StageUsage};
use kata_types::primitives::ContentHash;
use kata_types::review_loop::{OnMaxAction, ReviewLoop};
use kata_types::sandbox::{ExecBackend, FsPolicy, NetPolicy, SandboxProfile, SandboxRef};
use kata_types::wait::DurableSleep;
use kata_types::workflow::{
    BranchArm, BranchRoute, MemorySnapshotSpec, MutationPolicy, ProgressVisibility,
    ShellExitPolicy, StageId, SynthesizedStage, WORKSPACE_EFFECT_AGENT_LABEL,
    WorkflowCompilerIdentity, WorkflowSourceFormat, WorkspaceEffect, WorkspaceEffectOp,
};
use smol_str::SmolStr;

fn sid(name: &str) -> StageId {
    StageId(SmolStr::new(name))
}

fn default_envelope(role: &str, agent: Option<&str>) -> ExecutionInvocationEnvelope {
    ExecutionInvocationEnvelope {
        topology_kind: SmolStr::new("single"),
        root: InvocationRolePreview {
            kind: InvocationRoleKind::Root,
            role: SmolStr::new(role),
            agent: agent.map(SmolStr::new),
            required: true,
        },
        children: Vec::new(),
        max_concurrency: None,
        fanout_limit: None,
        dynamic_fanout: false,
        mutation_policy: None,
        review_quorum: None,
    }
}

fn make_stage(
    name: &str,
    agent: &str,
    prompt: &str,
    depends_on: &[&str],
    customize: impl FnOnce(&mut ExecutionProgramStage),
) -> ExecutionProgramStage {
    let op = ExecutionStageOp {
        kind: ExecutionStageOpKind::Stage,
        agent: SmolStr::new(agent),
        agent_label: Some(SmolStr::new(agent)),
        agent_panel: Vec::new(),
        prompt_rendering: ExecutionPromptRendering::Template,
        prompt_present: !prompt.trim().is_empty(),
        prompt_template: prompt.to_owned(),
        prompt_hash: prompt_template_hash(prompt, ExecutionPromptRendering::Template),
    };
    let sandbox = materialize_sandbox(&op, None);
    let policies = ExecutionStagePolicies {
        cache_policy: CachePolicy::default(),
        approval_required: false,
        approval_reason: None,
        model_hint: None,
        timeout_ms: 60_000,
        output_bytes: None,
        work_delta_bytes: None,
        work_delta_entries: None,
        output_schema: None,
        allowed_tools: Vec::new(),
        required_capabilities: Vec::new(),
        sandbox,
        working_tree: None,
        validate_retries: 0,
        validate_feedback_template: None,
        cost_budget: BudgetPolicy::Unlimited,
        progress_visibility: ProgressVisibility::Summary,
        exit_policy: ShellExitPolicy::ZeroSuccess,
        shell_capture: None,
        build_cache: None,
    };
    let mut stage = ExecutionProgramStage {
        stage_id: sid(name),
        op,
        contract_hash: ContentHash::new([0u8; 32]),
        depends_on: depends_on.iter().map(|d| sid(d)).collect(),
        outputs: Vec::new(),
        policies,
        invocation_envelope: default_envelope(name, Some(agent)),
        execution_class: kata_types::execution_class::CheckedExecutionClass::MAIN_RESOLVED_WAIT,
        input_schema: None,
        reads: Vec::new(),
        produces_files: Vec::new(),
        subworkflow: None,
        durable_sleep: None,
        memory_snapshot: None,
        synthesized: None,
        authored_span: None,
        workspace_effect_op: None,
    };
    customize(&mut stage);
    stage.op.prompt_present = !stage.op.prompt_template.trim().is_empty();
    stage.op.prompt_hash =
        prompt_template_hash(&stage.op.prompt_template, stage.op.prompt_rendering);
    let payload = StagePayload::of(PayloadMarkers {
        durable_sleep: stage.durable_sleep.is_some(),
        synthesized: stage.synthesized,
        subworkflow: stage.subworkflow.is_some(),
        memory_snapshot: stage.memory_snapshot.is_some(),
    });
    let derived = derive_execution_class_from_parts(
        payload,
        &stage.op,
        stage.policies.sandbox.as_ref(),
        &BTreeMap::new(),
        &stage.produces_files,
    )
    .expect("valid stage execution class");
    stage.execution_class = derived.class;
    stage.contract_hash = stage_contract_hash(
        &stage.stage_id,
        &stage.op,
        &stage.depends_on,
        &stage.outputs,
        &stage.policies,
        &stage.invocation_envelope,
        stage.execution_class,
    );
    stage
}

fn build_program(
    workflow_name: &str,
    stages_vec: Vec<ExecutionProgramStage>,
    customize: impl FnOnce(&mut ExecutionProgram),
) -> ExecutionProgram {
    let mut stages = BTreeMap::new();
    let mut edges = Vec::new();
    for s in stages_vec {
        for dep in &s.depends_on {
            edges.push(ExecutionProgramEdge {
                from: dep.clone(),
                to: s.stage_id.clone(),
            });
        }
        stages.insert(s.stage_id.clone(), s);
    }
    let source = ExecutionProgramSource {
        format: WorkflowSourceFormat::Starlark,
        frontend: SmolStr::new("starlark"),
        normalized_definition_hash: ContentHash::new([0x11; 32]),
        source_hash: Some(ContentHash::new([0x22; 32])),
        import_hashes: BTreeMap::new(),
        compiler: WorkflowCompilerIdentity {
            compiler: SmolStr::new("kata-test"),
            evaluator: SmolStr::new("starlark"),
        },
    };
    let summary = ExecutionProgramSummary {
        stage_count: stages.len(),
        edge_count: edges.len(),
        review_loop_count: 0,
        sandbox_profile_count: 0,
        planned_invocation_count: stages.len(),
        worktree_isolated: true,
        human_request_count: 0,
        external_input_channel_count: 0,
        memory_selector_count: 0,
        memory_writeback_count: 0,
        validation_criterion_count: 0,
    };
    let mut prog = ExecutionProgram {
        schema_version: EXECUTION_PROGRAM_SCHEMA_VERSION,
        workflow_name: SmolStr::new(workflow_name),
        source: source.clone(),
        program_hash: ContentHash::new([0u8; 32]),
        workflow_class: workflow_class_identity(&source, ContentHash::new([0u8; 32]), &stages),
        summary,
        workflow_budget: BudgetPolicy::Unlimited,
        bounds: Vec::new(),
        branch_routes: Vec::new(),
        max_concurrency: None,
        stages,
        edges,
        review_loops: Vec::new(),
        sandbox_profiles: BTreeMap::new(),
        human_request_queue: ExecutionHumanRequestQueue::default(),
        external_input_channels: ExecutionExternalInputChannels::default(),
        params: Vec::new(),
        memory_selectors: ExecutionMemorySelectors::default(),
        memory_writebacks: ExecutionMemoryWritebacks::default(),
        memory_scope: MemoryScope::Global,
        validation_criteria: ExecutionValidationCriteria::default(),
        workflow_pattern: None,
        verifier: VerifierReport {
            status: VerifierStatus::Pass,
            diagnostics: Vec::new(),
        },
    };
    customize(&mut prog);
    prog.summary.stage_count = prog.stages.len();
    prog.summary.edge_count = prog.edges.len();
    prog.summary.review_loop_count = prog.review_loops.len();
    prog.program_hash = rederive_program_hash(&prog);
    prog.workflow_class = workflow_class_identity(&prog.source, prog.program_hash, &prog.stages);
    let _ = hash_program_material(&prog.workflow_name);
    prog
}

fn metered_envelope(
    content: &str,
    cost_micro_usd: u64,
    tokens_in: u64,
    tokens_out: u64,
) -> serde_json::Value {
    let usage = StageUsage::metered(
        &TokenUsage {
            input: tokens_in,
            output: tokens_out,
            cache_read: 0,
            cache_write: 0,
        },
        MeteredCost::Authoritative {
            micro_usd: cost_micro_usd,
        },
        0,
    );
    serde_json::json!({
        "content": content,
        "token_usage": usage,
    })
}

fn unmetered_envelope(content: &str) -> serde_json::Value {
    let usage = StageUsage::unmetered("codex", "gpt-5");
    serde_json::json!({
        "content": content,
        "token_usage": usage,
    })
}

#[test]
fn init_dag_refuses_bad_schema_invalid_class_and_hash_mismatch() {
    let valid = build_program(
        "basic",
        vec![make_stage("s1", "shell", "echo ok", &[], |_| {})],
        |_| {},
    );

    // 1. Bad schema version refused.
    let mut bad_schema = valid.clone();
    bad_schema.schema_version = 999;
    let err = init_dag(&InitDagCommand {
        execution_id: "exec-1".to_owned(),
        program: bad_schema,
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap_err();
    assert!(err.contains("execution_program_schema_mismatch"), "{err}");

    // 2. Tampered body (program_hash mismatch) refused.
    let mut bad_hash = valid.clone();
    bad_hash.workflow_name = SmolStr::new("tampered");
    let err = init_dag(&InitDagCommand {
        execution_id: "exec-1".to_owned(),
        program: bad_hash,
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap_err();
    assert!(err.contains("program_hash_mismatch"), "{err}");

    // 3. Unmaterialized sandbox on process stage refused by validate_carried_stage_execution_classes.
    let mut no_sandbox = valid;
    no_sandbox
        .stages
        .get_mut(&sid("s1"))
        .unwrap()
        .policies
        .sandbox = None;
    no_sandbox.program_hash = rederive_program_hash(&no_sandbox);
    let err = init_dag(&InitDagCommand {
        execution_id: "exec-1".to_owned(),
        program: no_sandbox,
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap_err();
    assert!(err.contains("invalid_stage_execution_class"), "{err}");
}

#[test]
fn step_command_agent_dependency_closure_cacheability_work_delta_and_output_closure() {
    let prog = build_program(
        "pipeline",
        vec![
            make_stage("a", "shell", "echo a", &[], |s| {
                s.produces_files = vec![SmolStr::new("out/*.txt")];
                s.policies.sandbox = Some(SandboxRef::Inline(Box::new(SandboxProfile {
                    exec: ExecBackend::Oci,
                    fs: FsPolicy::WorkspaceRw,
                    net: NetPolicy::Offline,
                    ..SandboxProfile::confined_default()
                })));
            }),
            make_stage("b", "codex", "Read: {{ stages.a.content }}", &["a"], |_| {}),
            make_stage("sibling", "shell", "echo sib", &[], |_| {}),
        ],
        |_| {},
    );

    let init = init_dag(&InitDagCommand {
        execution_id: "exec-step".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: Some(WorkHeadState {
            coordinate: "root".to_owned(),
            candidate_commit_id: Some("c0".to_owned()),
            committed_commit_id: None,
            tree_id: Some("t0".to_owned()),
            last_delta_artifact_id: None,
            apply_count: 0,
        }),
        submitted_by: Some("tester".to_owned()),
        now_ms: 1_000,
    })
    .unwrap();

    // Both `a` and `sibling` are ready and cacheable (hermetic offline shell).
    let dispatches: Vec<_> = init
        .effects
        .iter()
        .filter_map(|e| match e {
            StepEffect::DispatchCommand {
                base_stage,
                cacheable,
                ..
            } => Some((base_stage.as_str(), *cacheable)),
            _ => None,
        })
        .collect();
    assert_eq!(dispatches, vec![("a", true), ("sibling", true)]);

    // Complete `a` with an undeclared file (non-enforcing) and a `/work` delta artifact!
    let s1 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("a"),
            envelope: serde_json::json!({"content": "hello-a"}),
            work_delta_artifact_id: Some("delta-1".to_owned()),
            observed_changed_files: vec![SmolStr::new("out/ok.txt"), SmolStr::new("stray.bin")],
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();

    assert!(s1.effects.iter().any(|e| matches!(
        e,
        StepEffect::RecordOutputClosureViolation { undeclared_paths, .. }
            if undeclared_paths == &[SmolStr::new("stray.bin")]
    )));
    assert!(s1.effects.iter().any(|e| matches!(
        e,
        StepEffect::ApplyWorkDelta { delta_artifact_id, .. } if delta_artifact_id == "delta-1"
    )));
    assert_eq!(
        s1.snapshot.stages["a"].status,
        StageRunStatus::AwaitingWorkApply
    );

    // Apply `/work` delta -> unlocks `b` (agent, cacheable=false, rendered with `stages.a.content`).
    let s2 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *s1.snapshot,
        event: StepEvent::WorkDeltaApplied {
            runtime_stage: SmolStr::new("a"),
            work_coordinate: "root".to_owned(),
            new_candidate_commit_id: Some("c1".to_owned()),
            new_tree_id: Some("t1".to_owned()),
        },
        now_ms: 2_500,
    })
    .unwrap();

    assert!(s2.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { base_stage, prompt, cacheable, .. }
            if base_stage == "b" && prompt == "Read: hello-a" && !cacheable
    )));

    // Complete `b` and `sibling` -> execution completes!
    let s3 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *s2.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("b"),
            envelope: serde_json::json!({"content": "done-b"}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();
    let s4 = step_dag(&StepDagCommand {
        program: prog,
        snapshot: *s3.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("sibling"),
            envelope: serde_json::json!({"content": "done-sib"}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 3_500,
    })
    .unwrap();
    assert_eq!(s4.snapshot.status, ExecutionLifecycleStatus::Completed);
}

#[test]
fn structured_output_validation_and_validate_retries() {
    let schema = serde_json::json!({
        "type": "object",
        "properties": { "score": { "type": "integer" } },
        "required": ["score"],
        "additionalProperties": false
    });
    let prog = build_program(
        "val-retry",
        vec![make_stage("scorer", "codex", "Score it", &[], |s| {
            s.policies.output_schema = Some(schema);
            s.policies.validate_retries = 2;
            s.outputs = vec![ExecutionOutputContract {
                name: SmolStr::new("score"),
                ty: SmolStr::new("integer"),
            }];
        })],
        |_| {},
    );

    let init = init_dag(&InitDagCommand {
        execution_id: "exec-val".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();

    // Bad JSON -> `#validate-1` retry!
    let r1 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("scorer"),
            envelope: serde_json::json!({"content": "not json"}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert!(r1.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { runtime_stage, prompt, .. }
            if runtime_stage == "scorer#validate-1" && prompt.contains("not valid JSON")
    )));

    // Valid JSON on retry -> Completed with `parsed.score == 42`!
    let r2 = step_dag(&StepDagCommand {
        program: prog,
        snapshot: *r1.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("scorer#validate-1"),
            envelope: serde_json::json!({"content": r#"{"score": 42}"#}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();
    assert_eq!(r2.snapshot.status, ExecutionLifecycleStatus::Completed);
    assert_eq!(r2.snapshot.outputs["scorer"]["parsed"]["score"], 42);
}

#[test]
fn failure_retry_panel_walk_offline_node_loss_transient_backoff_and_refused_panel() {
    // Part A: Offline node loss on shell retries twice immediately, fails on 3rd loss.
    let shell_prog = build_program(
        "offline-loss",
        vec![make_stage("build", "shell", "echo hi", &[], |_| {})],
        |_| {},
    );
    let mut snap = *init_dag(&InitDagCommand {
        execution_id: "exec-loss".to_owned(),
        program: shell_prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap()
    .snapshot;

    for i in 1..=2 {
        let dec = step_dag(&StepDagCommand {
            program: shell_prog.clone(),
            snapshot: snap,
            event: StepEvent::StageFailed {
                runtime_stage: SmolStr::new("build"),
                error: format!("node vanished #{i}"),
                provider_failure: None,
                offline_node_loss: true,
                terminal_charge: None,
            },
            now_ms: 1_000 + i * 100,
        })
        .unwrap();
        assert!(dec.effects.iter().any(
            |e| matches!(e, StepEffect::DispatchCommand { base_stage, .. } if base_stage == "build")
        ));
        snap = *dec.snapshot;
    }
    let fail3 = step_dag(&StepDagCommand {
        program: shell_prog,
        snapshot: snap,
        event: StepEvent::StageFailed {
            runtime_stage: SmolStr::new("build"),
            error: "node vanished #3".to_owned(),
            provider_failure: None,
            offline_node_loss: true,
            terminal_charge: None,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert_eq!(fail3.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert!(
        fail3
            .snapshot
            .error
            .as_deref()
            .unwrap()
            .contains("2 automatic re-dispatch")
    );

    // Part B: Transient backoff [30_000, 120_000] + Refused skips panel duplicate + advances to fallback!
    let panel_prog = build_program(
        "panel-walk",
        vec![make_stage("think", "codex", "Solve it", &[], |s| {
            s.op.agent_panel = vec![
                SmolStr::new("codex"),
                SmolStr::new("codex"),
                SmolStr::new("claude"),
            ];
        })],
        |_| {},
    );
    let init = init_dag(&InitDagCommand {
        execution_id: "exec-panel".to_owned(),
        program: panel_prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 10_000,
    })
    .unwrap();

    // Transient #1 -> ParkTimer at +30_000 ms (40_000).
    let t1 = step_dag(&StepDagCommand {
        program: panel_prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::StageFailed {
            runtime_stage: SmolStr::new("think"),
            error: "429 rate limit".to_owned(),
            provider_failure: Some(ProviderFailureClass::Transient),
            offline_node_loss: false,
            terminal_charge: None,
        },
        now_ms: 10_000,
    })
    .unwrap();
    let timer1 = t1
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::ParkTimer {
                timer_id,
                wake_at_ms,
                kind: TimerKind::TransientRetryBackoff,
                ..
            } => Some((timer_id.clone(), *wake_at_ms)),
            _ => None,
        })
        .expect("expected 30s backoff timer");
    assert_eq!(timer1.1, 40_000);

    // Fire timer #1 -> re-dispatches `codex`.
    let d1 = step_dag(&StepDagCommand {
        program: panel_prog.clone(),
        snapshot: *t1.snapshot,
        event: StepEvent::TimerFired { timer_id: timer1.0 },
        now_ms: 40_000,
    })
    .unwrap();
    assert!(d1.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { agent_label, .. } if agent_label == "codex"
    )));

    // Transient #2 -> ParkTimer at +120_000 ms (160_000).
    let t2 = step_dag(&StepDagCommand {
        program: panel_prog.clone(),
        snapshot: *d1.snapshot,
        event: StepEvent::StageFailed {
            runtime_stage: SmolStr::new("think"),
            error: "503 overload".to_owned(),
            provider_failure: Some(ProviderFailureClass::Transient),
            offline_node_loss: false,
            terminal_charge: None,
        },
        now_ms: 40_000,
    })
    .unwrap();
    let timer2 = t2
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::ParkTimer {
                timer_id,
                wake_at_ms,
                ..
            } => Some((timer_id.clone(), *wake_at_ms)),
            _ => None,
        })
        .expect("expected 120s backoff timer");
    assert_eq!(timer2.1, 160_000);

    let d2 = step_dag(&StepDagCommand {
        program: panel_prog.clone(),
        snapshot: *t2.snapshot,
        event: StepEvent::TimerFired { timer_id: timer2.0 },
        now_ms: 160_000,
    })
    .unwrap();

    // Refused on `codex` -> skips duplicate `codex` at index 1 and falls back to `claude` at index 2!
    let fb = step_dag(&StepDagCommand {
        program: panel_prog,
        snapshot: *d2.snapshot,
        event: StepEvent::StageFailed {
            runtime_stage: SmolStr::new("think"),
            error: "403 billing refused".to_owned(),
            provider_failure: Some(ProviderFailureClass::Refused),
            offline_node_loss: false,
            terminal_charge: None,
        },
        now_ms: 161_000,
    })
    .unwrap();
    assert!(fb.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { agent_label, panel_member_index, .. }
            if agent_label == "claude" && *panel_member_index == 2
    )));
}

#[test]
fn parallel_max_concurrency_join_and_work_fanin_conflict() {
    let prog = build_program(
        "parallel-join",
        vec![
            make_stage("arm_a", "shell", "echo a", &[], |_| {}),
            make_stage("arm_b", "shell", "echo b", &[], |_| {}),
            make_stage("join", "shell", ":", &["arm_a", "arm_b"], |s| {
                s.synthesized = Some(SynthesizedStage::ParallelJoin);
            }),
        ],
        |p| {
            p.max_concurrency = Some(1);
        },
    );

    // max_concurrency=1 dispatches only `arm_a` initially!
    let init = init_dag(&InitDagCommand {
        execution_id: "exec-par".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let initial_dispatches: Vec<_> = init
        .effects
        .iter()
        .filter(|e| matches!(e, StepEffect::DispatchCommand { .. }))
        .collect();
    assert_eq!(initial_dispatches.len(), 1);
    let coord_a = match &initial_dispatches[0] {
        StepEffect::DispatchCommand {
            base_stage,
            work_coordinate,
            ..
        } => {
            assert_eq!(base_stage, "arm_a");
            assert_ne!(work_coordinate, "root");
            work_coordinate.clone()
        }
        _ => unreachable!(),
    };

    // Complete `arm_a` with a `/work` delta -> applies delta -> unlocks `arm_b`!
    let s1 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("arm_a"),
            envelope: serde_json::json!({"content": "a"}),
            work_delta_artifact_id: Some("d-a".to_owned()),
            observed_changed_files: vec![SmolStr::new("shared.txt")],
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    let s2 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *s1.snapshot,
        event: StepEvent::WorkDeltaApplied {
            runtime_stage: SmolStr::new("arm_a"),
            work_coordinate: coord_a,
            new_candidate_commit_id: Some("ca".to_owned()),
            new_tree_id: Some("ta".to_owned()),
        },
        now_ms: 2_500,
    })
    .unwrap();
    let coord_b = s2
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::DispatchCommand {
                base_stage,
                work_coordinate,
                ..
            } if base_stage == "arm_b" => Some(work_coordinate.clone()),
            _ => None,
        })
        .expect("arm_b should dispatch once arm_a finishes");

    // Complete `arm_b` with `/work` delta -> Join emits `MergeWorkFanIn`!
    let s3 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *s2.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("arm_b"),
            envelope: serde_json::json!({"content": "b"}),
            work_delta_artifact_id: Some("d-b".to_owned()),
            observed_changed_files: vec![SmolStr::new("shared.txt")],
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();
    let s4 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *s3.snapshot,
        event: StepEvent::WorkDeltaApplied {
            runtime_stage: SmolStr::new("arm_b"),
            work_coordinate: coord_b,
            new_candidate_commit_id: Some("cb".to_owned()),
            new_tree_id: Some("tb".to_owned()),
        },
        now_ms: 3_500,
    })
    .unwrap();
    assert!(s4.effects.iter().any(|e| matches!(
        e,
        StepEffect::MergeWorkFanIn { join_stage, branch_coordinates, .. }
            if join_stage == "join" && branch_coordinates.len() == 2
    )));

    // Report `contested_paths` -> fails with `work_fanin_conflict`!
    let conflict = step_dag(&StepDagCommand {
        program: prog,
        snapshot: *s4.snapshot,
        event: StepEvent::WorkFanInMerged {
            join_stage: SmolStr::new("join"),
            target_coordinate: "root".to_owned(),
            new_candidate_commit_id: None,
            new_tree_id: None,
            contested_paths: vec![SmolStr::new("shared.txt")],
        },
        now_ms: 4_000,
    })
    .unwrap();
    assert_eq!(conflict.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert!(
        conflict
            .snapshot
            .error
            .as_deref()
            .unwrap()
            .contains("work_fanin_conflict")
    );
}

#[test]
fn branch_routes_select_record_skips_not_taken_excluding_rejoins() {
    let prog = build_program(
        "branching",
        vec![
            make_stage("decide", "codex", "Choose path", &[], |_| {}),
            make_stage("fast", "shell", "echo fast", &["decide"], |_| {}),
            make_stage("slow", "shell", "echo slow", &["decide"], |_| {}),
            make_stage("rejoin", "shell", "echo done", &["fast", "slow"], |_| {}),
        ],
        |p| {
            p.branch_routes = vec![BranchRoute {
                condition_stage: sid("decide"),
                verdict_field: SmolStr::new("route"),
                arms: vec![
                    BranchArm {
                        tag: SmolStr::new("fast"),
                        targets: vec![sid("fast"), sid("rejoin")],
                    },
                    BranchArm {
                        tag: SmolStr::new("slow"),
                        targets: vec![sid("slow"), sid("rejoin")],
                    },
                ],
            }];
        },
    );

    let init = init_dag(&InitDagCommand {
        execution_id: "exec-br".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();

    let s1 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("decide"),
            envelope: serde_json::json!({"parsed": {"route": {"fast": {}}}}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();

    assert!(s1.effects.iter().any(|e| matches!(
        e,
        StepEffect::RecordSelectDecision { record, .. }
            if record.taken == "fast" && record.not_taken_targets == ["slow"]
    )));
    assert_eq!(s1.snapshot.stages["slow"].status, StageRunStatus::Skipped);
    assert_eq!(s1.snapshot.stages["fast"].status, StageRunStatus::Running);

    // Complete `fast` -> `rejoin` runs despite `slow` being Skipped!
    let s2 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *s1.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("fast"),
            envelope: serde_json::json!({"content": "fast-ok"}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();
    assert!(s2.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchCommand { base_stage, .. } if base_stage == "rejoin"
    )));

    let s3 = step_dag(&StepDagCommand {
        program: prog,
        snapshot: *s2.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("rejoin"),
            envelope: serde_json::json!({"content": "rejoin-ok"}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 4_000,
    })
    .unwrap();
    assert_eq!(s3.snapshot.status, ExecutionLifecycleStatus::Completed);
}

#[test]
fn approval_gate_sticky_awaiting_since_guidance_bound_and_injection() {
    let prog = build_program(
        "approval-flow",
        vec![make_stage("deploy", "codex", "Deploy build", &[], |s| {
            s.policies.approval_required = true;
            s.policies.approval_reason = Some("prod deploy needs sign-off".to_owned());
        })],
        |_| {},
    );

    let init = init_dag(&InitDagCommand {
        execution_id: "exec-app".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 5_000,
    })
    .unwrap();
    assert_eq!(
        init.snapshot.status,
        ExecutionLifecycleStatus::AwaitingApproval
    );
    let gate_id = init
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::ParkApprovalGate {
                gate_id,
                awaiting_since_ms,
                ..
            } => {
                assert_eq!(*awaiting_since_ms, 5_000);
                Some(gate_id.clone())
            }
            _ => None,
        })
        .expect("expected ParkApprovalGate");

    // > 16 KiB guidance refused fail-closed!
    let too_big = "x".repeat(16 * 1024 + 1);
    let err = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: (*init.snapshot).clone(),
        event: StepEvent::ApprovalDecided {
            gate_id: gate_id.clone(),
            approved: true,
            principal: "op-1".to_owned(),
            guidance: Some(too_big),
        },
        now_ms: 6_000,
    })
    .unwrap_err();
    assert!(
        err.contains("16384") || err.contains("guidance") || err.contains("byte"),
        "{err}"
    );

    // Valid guidance approved -> injected into dispatched prompt & SteeringRecord recorded!
    let approved = step_dag(&StepDagCommand {
        program: prog,
        snapshot: *init.snapshot,
        event: StepEvent::ApprovalDecided {
            gate_id,
            approved: true,
            principal: "op-1".to_owned(),
            guidance: Some("roll out canary first".to_owned()),
        },
        now_ms: 6_500,
    })
    .unwrap();
    assert_eq!(approved.snapshot.steering_records.len(), 1);
    assert!(approved.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { prompt, .. } if prompt.contains("roll out canary first")
    )));
}

#[test]
fn workspace_stage_lazy_context_fencing_and_promotion_gate() {
    let promote_directive = WorkspaceEffect {
        op: WorkspaceEffectOp::Promote,
        label: Some("release".to_owned()),
        candidate_tree: CandidateTreePin::Unpinned,
        forge: None,
    }
    .directive_prompt();

    let prog = build_program(
        "ws-promote",
        vec![
            make_stage("verify", "shell", "echo test", &[], |_| {}),
            make_stage(
                "land",
                WORKSPACE_EFFECT_AGENT_LABEL,
                &promote_directive,
                &["verify"],
                |s| {
                    s.workspace_effect_op = Some(WorkspaceEffectOp::Promote);
                },
            ),
        ],
        |p| {
            p.validation_criteria = ExecutionValidationCriteria {
                criteria: vec![ExecutionValidationCriterion {
                    index: 0,
                    id: SmolStr::new("unit-tests"),
                    stage: Some(sid("verify")),
                    description: "tests pass".to_owned(),
                    commands: vec!["cargo test".to_owned()],
                    evidence: Vec::new(),
                    required: true,
                }],
            };
        },
    );

    let init = init_dag(&InitDagCommand {
        execution_id: "exec-ws".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();

    // Complete `verify` with passing validation evidence binding candidate tree `tree-abc`.
    let val_ev = ExecutionValidationEvidence {
        stage_name: "verify".to_owned(),
        status: Some("passed".to_owned()),
        criteria: vec![ExecutionValidationCriterionEvidence {
            schema_version: VALIDATION_CRITERION_EVIDENCE_SCHEMA_VERSION,
            criterion_id: "unit-tests".to_owned(),
            status: ExecutionValidationCriterionStatus::Passed,
            required: true,
            stage_name: Some("verify".to_owned()),
            evidence: vec!["ok".to_owned()],
            missing: Vec::new(),
            source: None,
            waiver: None,
            candidate: Some(ExecutionValidationCandidateEvidence {
                schema_version: VALIDATION_CRITERION_CANDIDATE_EVIDENCE_SCHEMA_VERSION,
                execution_id: "exec-ws".to_owned(),
                fingerprint: ContentHash::new([0x33; 32]),
                content_hash: ContentHash::new([0x44; 32]),
                workspace_backend: Some("jj".to_owned()),
                head_commit: Some("cand-1".to_owned()),
                dirty: Some(false),
                changed_paths: Vec::new(),
                tree_id: Some("tree-abc".to_owned()),
            }),
        }],
        commands: Vec::new(),
        evidence: Vec::new(),
        test_count: Some(12),
        git_sha: None,
        pgrep_clean: Some(true),
        check_artifacts: Vec::new(),
    };

    // Completing `verify` triggers lazy `RequestTemplateContext` for `land` (since no root head yet).
    let s1 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("verify"),
            envelope: serde_json::json!({
                "content": "pass",
                "validation_evidence": val_ev,
            }),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert!(s1.effects.iter().any(|e| matches!(
        e,
        StepEffect::RequestTemplateContext {
            base_stage,
            needs_workspace_effect_candidate: true,
            ..
        } if base_stage == "land"
    )));

    // Provide live candidate context -> emits `ExecuteWorkspaceEffect` pinned to `Pinned("tree-abc")`!
    let s2 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *s1.snapshot,
        event: StepEvent::TemplateContextProvided {
            stage_id: SmolStr::new("land"),
            context: TemplateContextData {
                expected_candidate: Some("cand-1".to_owned()),
                delivered_commit: Some("commit-1".to_owned()),
                candidate_tree_id: Some("tree-abc".to_owned()),
                landing_branch: Some("main".to_owned()),
                ..TemplateContextData::default()
            },
        },
        now_ms: 2_500,
    })
    .unwrap();
    assert!(s2.effects.iter().any(|e| matches!(
        e,
        StepEffect::ExecuteWorkspaceEffect {
            op: WorkspaceEffectOp::Promote,
            expected_candidate,
            delivered_commit,
            candidate_tree_id,
            pin: CandidateTreePin::Pinned(pinned),
            ..
        } if expected_candidate == "cand-1"
            && delivered_commit == "commit-1"
            && candidate_tree_id == "tree-abc"
            && pinned == "tree-abc"
    )));

    let s3 = step_dag(&StepDagCommand {
        program: prog,
        snapshot: *s2.snapshot,
        event: StepEvent::WorkspaceEffectCompleted {
            runtime_stage: SmolStr::new("land"),
            op: WorkspaceEffectOp::Promote,
            output: serde_json::json!({"promoted": true}),
            new_candidate_commit_id: None,
            new_committed_commit_id: Some("commit-1".to_owned()),
            new_tree_id: Some("tree-abc".to_owned()),
        },
        now_ms: 3_000,
    })
    .unwrap();
    assert_eq!(s3.snapshot.status, ExecutionLifecycleStatus::Completed);
}

#[test]
fn review_loop_rollover_bounds_on_max_escalate_and_unjudged_accept_park() {
    // Part A: Loop with rollover_after_iterations=1, max_iterations=2, on_max=Escalate.
    let prog = build_program(
        "loop-escalate",
        vec![
            make_stage(
                "worker",
                "codex",
                "Work {% if review is defined %}iter={{ review.iteration }} gen={{ review.rollover.generation }} fb={{ review.feedback }}{% endif %}",
                &[],
                |_| {},
            ),
            make_stage(
                "reviewer",
                "codex",
                "Review {{ stages.worker.content }}",
                &["worker"],
                |_| {},
            ),
        ],
        |p| {
            p.review_loops = vec![ReviewLoop {
                worker_stage: SmolStr::new("worker"),
                reviewer_stage: SmolStr::new("reviewer"),
                max_iterations: 2,
                on_max: OnMaxAction::Escalate,
                bounds: Vec::new(),
                gate_verdict: None,
                body_stages: Vec::new(),
                rollover_after_iterations: Some(1),
            }];
        },
    );

    let init = init_dag(&InitDagCommand {
        execution_id: "exec-loop".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();

    // Iteration 0: worker -> reviewer returns `refine`.
    let w0 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("worker"),
            envelope: metered_envelope("draft-0", 100, 10, 10),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    let r0 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *w0.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("reviewer"),
            envelope: serde_json::json!({
                "parsed": {"verdict": "refine", "feedback": "tighten edge cases"}
            }),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();

    // Rollover boundary at iteration 1 emits `PersistMemoryWriteback` + `worker#iter-1`!
    assert!(r0.effects.iter().any(|e| matches!(
        e,
        StepEffect::PersistMemoryWriteback { rollover_memory_key: Some(k), .. }
            if k == "rollover:worker:gen-1"
    )));
    assert!(r0.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { runtime_stage, prompt, .. }
            if runtime_stage == "worker#iter-1"
                && prompt.contains("iter=1 gen=1 fb=tighten edge cases")
    )));

    // Iteration 1: worker#iter-1 -> reviewer#iter-1 returns `refine` -> max_iterations=2 exhausted -> Escalate!
    let w1 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *r0.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("worker#iter-1"),
            envelope: metered_envelope("draft-1", 100, 10, 10),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 4_000,
    })
    .unwrap();
    let r1 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *w1.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("reviewer#iter-1"),
            envelope: serde_json::json!({
                "parsed": {"verdict": "refine", "feedback": "still needs work"}
            }),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 5_000,
    })
    .unwrap();
    let esc_gate = r1
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::ParkApprovalGate {
                gate_id,
                runtime_stage,
                kind,
                ..
            } if kind == "loop_escalate" && runtime_stage == "worker#escalate-gate" => {
                Some(gate_id.clone())
            }
            _ => None,
        })
        .expect("expected loop escalation gate");

    let resolved = step_dag(&StepDagCommand {
        program: prog,
        snapshot: *r1.snapshot,
        event: StepEvent::ApprovalDecided {
            gate_id: esc_gate,
            approved: true,
            principal: "op".to_owned(),
            guidance: None,
        },
        now_ms: 6_000,
    })
    .unwrap();
    assert_eq!(
        resolved.snapshot.status,
        ExecutionLifecycleStatus::Completed
    );

    // Part B: Loop with cost bound + unknown cost (fail-closed!) + on_max=Accept -> unjudged closeout park!
    let unjudged_prog = build_program(
        "loop-unjudged",
        vec![
            make_stage("worker", "codex", "Work", &[], |_| {}),
            make_stage("reviewer", "codex", "Review", &["worker"], |_| {}),
        ],
        |p| {
            p.review_loops = vec![ReviewLoop {
                worker_stage: SmolStr::new("worker"),
                reviewer_stage: SmolStr::new("reviewer"),
                max_iterations: 3,
                on_max: OnMaxAction::Accept,
                bounds: vec![Bound::Cost { micro_usd: 500 }],
                gate_verdict: None,
                body_stages: Vec::new(),
                rollover_after_iterations: None,
            }];
        },
    );
    let init_u = init_dag(&InitDagCommand {
        execution_id: "exec-unjudged".to_owned(),
        program: unjudged_prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    // Worker completes with `Unavailable` cost -> `loop_bounds_trip` fails closed BEFORE reviewer runs!
    let done_u = step_dag(&StepDagCommand {
        program: unjudged_prog,
        snapshot: *init_u.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("worker"),
            envelope: unmetered_envelope("unjudged-draft"),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert!(done_u.effects.iter().any(|e| matches!(
        e,
        StepEffect::ParkUnjudgedCandidate { loop_worker_stage, .. } if loop_worker_stage == "worker"
    )));
    assert!(
        done_u
            .snapshot
            .closeout
            .as_ref()
            .unwrap()
            .parked_unjudged_candidate
    );
}

#[test]
fn static_topology_required_first_failure_and_quorum_inside_loop_converts_to_refine() {
    let make_topo_gate = |s: &mut ExecutionProgramStage| {
        s.invocation_envelope = ExecutionInvocationEnvelope {
            topology_kind: SmolStr::new("review_panel"),
            root: InvocationRolePreview {
                kind: InvocationRoleKind::Root,
                role: SmolStr::new("coordinator"),
                agent: Some(SmolStr::new("codex")),
                required: true,
            },
            children: vec![
                InvocationRolePreview {
                    kind: InvocationRoleKind::Reviewer,
                    role: SmolStr::new("sec"),
                    agent: Some(SmolStr::new("codex")),
                    required: true,
                },
                InvocationRolePreview {
                    kind: InvocationRoleKind::Reviewer,
                    role: SmolStr::new("perf"),
                    agent: Some(SmolStr::new("claude")),
                    required: true,
                },
            ],
            max_concurrency: None,
            fanout_limit: None,
            dynamic_fanout: false,
            mutation_policy: None,
            review_quorum: Some(ReviewQuorumPreview {
                required: 2,
                block_on_any_finding: true,
                count_optional_reviewers: false,
                block_on_optional_findings: false,
                available_reviewers: 2,
                required_reviewers: 2,
                advisory_reviewers: 0,
            }),
        };
    };

    let prog = build_program(
        "topo-loop",
        vec![
            make_stage("worker", "codex", "Impl", &[], |_| {}),
            make_stage("reviewer", "codex", "Panel", &["worker"], make_topo_gate),
        ],
        |p| {
            p.review_loops = vec![ReviewLoop {
                worker_stage: SmolStr::new("worker"),
                reviewer_stage: SmolStr::new("reviewer"),
                max_iterations: 2,
                on_max: OnMaxAction::Fail,
                bounds: Vec::new(),
                gate_verdict: None,
                body_stages: Vec::new(),
                rollover_after_iterations: None,
            }];
        },
    );

    let init = init_dag(&InitDagCommand {
        execution_id: "exec-topo".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let w0 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("worker"),
            envelope: serde_json::json!({"content": "v0"}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    // Root of `reviewer` completes -> spawns `reviewer#child-sec` and `reviewer#child-perf`.
    let r_root = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *w0.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("reviewer"),
            envelope: serde_json::json!({"parsed": {"verdict": "approve"}}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();
    assert!(r_root.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { runtime_stage, .. } if runtime_stage == "reviewer#child-sec"
    )));
    assert!(r_root.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { runtime_stage, .. } if runtime_stage == "reviewer#child-perf"
    )));

    // `sec` approves, `perf` blocks -> unmet quorum inside loop gate converts to `refine` -> `worker#iter-1`!
    let c1 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *r_root.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("reviewer#child-sec"),
            envelope: serde_json::json!({"parsed": {"verdict": "approve"}}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 4_000,
    })
    .unwrap();
    let c2 = step_dag(&StepDagCommand {
        program: prog,
        snapshot: *c1.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("reviewer#child-perf"),
            envelope: serde_json::json!({"parsed": {"verdict": "block"}}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 5_000,
    })
    .unwrap();
    assert!(c2.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { runtime_stage, .. } if runtime_stage == "worker#iter-1"
    )));
}

#[test]
fn dynamic_fanout_limit_and_owned_path_disjointness_refusal() {
    let prog = build_program(
        "dyn-fanout",
        vec![make_stage("plan", "codex", "Plan subtasks", &[], |s| {
            s.invocation_envelope = ExecutionInvocationEnvelope {
                topology_kind: SmolStr::new("dynamic_fanout"),
                root: InvocationRolePreview {
                    kind: InvocationRoleKind::Root,
                    role: SmolStr::new("planner"),
                    agent: Some(SmolStr::new("codex")),
                    required: true,
                },
                children: vec![InvocationRolePreview {
                    kind: InvocationRoleKind::Worker,
                    role: SmolStr::new("shard"),
                    agent: Some(SmolStr::new("codex")),
                    required: true,
                }],
                max_concurrency: Some(4),
                fanout_limit: Some(2),
                dynamic_fanout: true,
                mutation_policy: Some(MutationPolicy::OwnedPaths),
                review_quorum: None,
            };
        })],
        |_| {},
    );

    let init = init_dag(&InitDagCommand {
        execution_id: "exec-dyn".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();

    // 1. Overlapping `owned_paths` (`src` vs `src/lib.rs`) refused fail-closed!
    let overlap = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: (*init.snapshot).clone(),
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("plan"),
            envelope: serde_json::json!({
                "child_invocation_requests": [
                    {"role": "shard", "name": "a", "prompt": "edit a", "owned_paths": ["src"]},
                    {"role": "shard", "name": "b", "prompt": "edit b", "owned_paths": ["src/lib.rs"]}
                ]
            }),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert_eq!(overlap.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert!(
        overlap
            .snapshot
            .error
            .as_deref()
            .unwrap()
            .contains("owned_paths overlap")
    );

    // 2. Exceeding `fanout_limit=2` refused fail-closed!
    let over_limit = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: (*init.snapshot).clone(),
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("plan"),
            envelope: serde_json::json!({
                "child_invocation_requests": [
                    {"role": "shard", "name": "a", "prompt": "1", "owned_paths": ["a.rs"]},
                    {"role": "shard", "name": "b", "prompt": "2", "owned_paths": ["b.rs"]},
                    {"role": "shard", "name": "c", "prompt": "3", "owned_paths": ["c.rs"]}
                ]
            }),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert_eq!(over_limit.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert!(
        over_limit
            .snapshot
            .error
            .as_deref()
            .unwrap()
            .contains("fanout_limit=2")
    );

    // 3. Disjoint `owned_paths` within limit succeeds!
    let ok = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("plan"),
            envelope: serde_json::json!({
                "child_invocation_requests": [
                    {"role": "shard", "name": "a", "prompt": "edit a", "owned_paths": ["crates/a"]},
                    {"role": "shard", "name": "b", "prompt": "edit b", "owned_paths": ["crates/b"]}
                ]
            }),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert!(ok.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { runtime_stage, .. } if runtime_stage == "plan#child-shard-a"
    )));
    assert!(ok.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { runtime_stage, .. } if runtime_stage == "plan#child-shard-b"
    )));
}

#[test]
fn subworkflow_invoke_and_cancel_cascade() {
    let child_prog = build_program(
        "child-wf",
        vec![make_stage("c1", "shell", "echo c1", &[], |_| {})],
        |_| {},
    );
    let bound = BoundChildProgram::bind(child_prog).unwrap();
    let parent_prog = build_program(
        "parent-wf",
        vec![make_stage("call_child", "codex", "", &[], |s| {
            s.subworkflow = Some(SubworkflowSpec {
                pack: SmolStr::new("child-wf"),
                params: serde_json::Map::new(),
                bound,
            });
        })],
        |_| {},
    );

    let init = init_dag(&InitDagCommand {
        execution_id: "exec-parent".to_owned(),
        program: parent_prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    assert!(init.effects.iter().any(|e| matches!(
        e,
        StepEffect::SpawnChildExecution { parent_stage, child_pack, .. }
            if parent_stage == "call_child" && child_pack == "child-wf"
    )));

    // Register spawned child id, then test CancelRequested cascade!
    let spawned = step_dag(&StepDagCommand {
        program: parent_prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::ChildExecutionSpawned {
            parent_stage: SmolStr::new("call_child"),
            child_execution_id: "exec-child-1".to_owned(),
        },
        now_ms: 1_500,
    })
    .unwrap();

    let cancelled = step_dag(&StepDagCommand {
        program: parent_prog.clone(),
        snapshot: (*spawned.snapshot).clone(),
        event: StepEvent::CancelRequested {
            actor: "op".to_owned(),
            reason: Some("abort".to_owned()),
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert!(cancelled.effects.iter().any(|e| matches!(
        e,
        StepEffect::CancelChildExecutions { child_execution_ids, .. }
            if child_execution_ids == &["exec-child-1"]
    )));

    // Happy path: child reaches Completed -> parent completes!
    let done = step_dag(&StepDagCommand {
        program: parent_prog,
        snapshot: *spawned.snapshot,
        event: StepEvent::ChildExecutionTerminal {
            parent_stage: SmolStr::new("call_child"),
            child_execution_id: "exec-child-1".to_owned(),
            status: ExecutionLifecycleStatus::Completed,
            output: Some(serde_json::json!({"child_result": "ok"})),
            error: None,
        },
        now_ms: 2_500,
    })
    .unwrap();
    assert_eq!(done.snapshot.status, ExecutionLifecycleStatus::Completed);
    assert_eq!(done.snapshot.outputs["call_child"]["child_result"], "ok");
}

#[test]
fn human_input_timer_memory_snapshot_and_memory_writeback() {
    let prog = build_program(
        "waits-and-mem",
        vec![
            make_stage("load_mem", "shell", ":", &[], |s| {
                s.memory_snapshot = Some(MemorySnapshotSpec {
                    kind: Some(MemoryObjectKind::Finding),
                    status: Some(MemoryObjectStatus::Active),
                });
            }),
            make_stage("wait_for", "shell", ":", &["load_mem"], |s| {
                s.durable_sleep = Some(DurableSleep::For { ms: 5_000 });
            }),
            make_stage(
                "act",
                "codex",
                "Answer={{ human_requests.confirm.answer }} Mem={{ memory.notes }}",
                &["wait_for"],
                |_| {},
            ),
        ],
        |p| {
            p.human_request_queue = ExecutionHumanRequestQueue {
                max_items: 1,
                requests: vec![ExecutionHumanRequest {
                    index: 0,
                    id: SmolStr::new("confirm"),
                    stage: Some(sid("act")),
                    priority: SmolStr::new("high"),
                    question: "Proceed?".to_owned(),
                    default_assumption: "yes".to_owned(),
                    context: None,
                    blocking: true,
                    timeout_ms: Some(10_000),
                }],
            };
            p.memory_selectors = ExecutionMemorySelectors {
                max_selectors: 1,
                selectors: vec![ExecutionMemorySelector {
                    index: 0,
                    id: SmolStr::new("sel-notes"),
                    stage: Some(sid("act")),
                    expose_as: SmolStr::new("notes"),
                    kinds: vec![SmolStr::new("fact")],
                    statuses: vec![SmolStr::new("active")],
                    max_objects: 5,
                    required: false,
                    query: None,
                    purpose: None,
                }],
            };
            p.memory_writebacks = ExecutionMemoryWritebacks {
                max_writebacks: 1,
                writebacks: vec![ExecutionMemoryWriteback {
                    index: 0,
                    id: SmolStr::new("wb-summary"),
                    stage: Some(sid("act")),
                    field: SmolStr::new("summary"),
                    kinds: vec![SmolStr::new("fact")],
                    statuses: vec![SmolStr::new("active")],
                    max_objects: 1,
                    required: false,
                    purpose: None,
                    scope_tier: None,
                }],
            };
        },
    );

    let init = init_dag(&InitDagCommand {
        execution_id: "exec-wm".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let mem_qid = init
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::QueryMemorySnapshot { query_id, .. } => Some(query_id.clone()),
            _ => None,
        })
        .expect("expected QueryMemorySnapshot for load_mem");

    // Resolve memory_snapshot -> parks `wait_for` timer at 1_500 + 5_000 = 6_500.
    let s1 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::MemorySnapshotResolved {
            query_id: mem_qid,
            stage_name: SmolStr::new("load_mem"),
            expose_as: None,
            snapshot: serde_json::json!(["fact-1"]),
        },
        now_ms: 1_500,
    })
    .unwrap();
    let timer_id = s1
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::ParkTimer {
                timer_id,
                wake_at_ms,
                kind: TimerKind::DurableSleep,
                ..
            } => {
                assert_eq!(*wake_at_ms, 6_500);
                Some(timer_id.clone())
            }
            _ => None,
        })
        .expect("expected ParkTimer");

    // Fire timer -> parks blocking human input `confirm`.
    let s2 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *s1.snapshot,
        event: StepEvent::TimerFired { timer_id },
        now_ms: 6_500,
    })
    .unwrap();
    assert!(s2.effects.iter().any(|e| matches!(
        e,
        StepEffect::ParkInputWait { request_id, timeout_at_ms: Some(16_500), .. }
            if request_id == "confirm"
    )));

    // Answer human input -> queries memory selector `sel-notes`.
    let s3 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *s2.snapshot,
        event: StepEvent::HumanInputAnswered {
            request_id: SmolStr::new("confirm"),
            answer: "ship-it".to_owned(),
            principal: "op-2".to_owned(),
            steering_id: None,
        },
        now_ms: 7_000,
    })
    .unwrap();
    let sel_qid = s3
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::QueryMemorySnapshot {
                query_id,
                expose_as: Some(exp),
                ..
            } if exp == "notes" => Some(query_id.clone()),
            _ => None,
        })
        .expect("expected selector QueryMemorySnapshot");

    // Resolve selector -> dispatches `act` with both human answer and memory!
    let s4 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *s3.snapshot,
        event: StepEvent::MemorySnapshotResolved {
            query_id: sel_qid,
            stage_name: SmolStr::new("act"),
            expose_as: Some(SmolStr::new("notes")),
            snapshot: serde_json::json!("remember-42"),
        },
        now_ms: 7_500,
    })
    .unwrap();
    assert!(s4.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { prompt, .. }
            if prompt == "Answer=ship-it Mem=remember-42"
    )));

    // Complete `act` -> emits `PersistMemoryWriteback`!
    let s5 = step_dag(&StepDagCommand {
        program: prog,
        snapshot: *s4.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("act"),
            envelope: serde_json::json!({"parsed": {"summary": "all green"}}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 8_000,
    })
    .unwrap();
    assert!(s5.effects.iter().any(|e| matches!(
        e,
        StepEffect::PersistMemoryWriteback { writeback_id, payload, .. }
            if writeback_id == "wb-summary" && payload == &serde_json::json!("all green")
    )));
    assert_eq!(s5.snapshot.status, ExecutionLifecycleStatus::Completed);
}

#[test]
fn budget_warn_debounce_and_walk_away_halt_skips_downstream() {
    let prog = build_program(
        "budget-bounds",
        vec![
            make_stage("s1", "codex", "Step 1", &[], |_| {}),
            make_stage("s2", "codex", "Step 2", &["s1"], |_| {}),
            make_stage("s3", "codex", "Step 3", &["s2"], |_| {}),
        ],
        |p| {
            p.workflow_budget = BudgetPolicy::Warn {
                limit_micro_usd: 1_000,
            };
            p.bounds = vec![Bound::Cost { micro_usd: 2_500 }];
        },
    );

    let init = init_dag(&InitDagCommand {
        execution_id: "exec-bud".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();

    // s1 spends 1_500 -> emits RecordBudgetWarn once, continues to s2.
    let d1 = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("s1"),
            envelope: metered_envelope("ok1", 1_500, 100, 50),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert!(d1.effects.iter().any(|e| matches!(
        e,
        StepEffect::RecordBudgetWarn { scope, observed_micro_usd: 1_500, limit_micro_usd: 1_000 }
            if scope == "workflow"
    )));
    assert!(d1.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchAgent { base_stage, .. } if base_stage == "s2"
    )));

    // s2 spends another 1_500 (total 3_000 > 2_500) -> NO duplicate warn, trips Bound::Cost walk-away halt & skips s3!
    let d2 = step_dag(&StepDagCommand {
        program: prog,
        snapshot: *d1.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("s2"),
            envelope: metered_envelope("ok2", 1_500, 100, 50),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();
    assert!(
        !d2.effects
            .iter()
            .any(|e| matches!(e, StepEffect::RecordBudgetWarn { .. }))
    );
    assert!(d2.effects.iter().any(|e| matches!(
        e,
        StepEffect::RecordWalkAwayHalt { bound_kind, .. } if bound_kind == "cost"
    )));
    assert!(d2.snapshot.walked_away);
    assert_eq!(d2.snapshot.stages["s3"].status, StageRunStatus::Skipped);
    assert_eq!(d2.snapshot.status, ExecutionLifecycleStatus::Failed);
}

#[test]
fn verify_compiled_program_next_cron_fire_and_replay_dag_byte_identity() {
    let prog = build_program(
        "replay-check",
        vec![
            make_stage("first", "shell", "echo one", &[], |_| {}),
            make_stage(
                "second",
                "codex",
                "Got {{ stages.first.content }}",
                &["first"],
                |_| {},
            ),
        ],
        |_| {},
    );
    let prog_json = serde_json::to_string(&prog).unwrap();
    let digest_hex = prog.program_hash.to_string();

    // Ed25519 node signature verification over canonical compile-bundle result bytes.
    let sk = SigningKey::from_seed([0x77; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let msg =
        compile_bundle_result_signing_bytes("req-42", "bundle-abc", true, Some(&digest_hex), None);
    let sig_hex = hex::encode(sk.sign(&msg).to_bytes());

    let verified = verify_compiled_program(&VerifyCompiledProgramCommand {
        program_json: prog_json.clone(),
        program_digest_hex: digest_hex.clone(),
        expected_program_hash: Some(digest_hex.clone()),
        node_signature: Some(CompileResultSignature {
            node_public_key_hex: pk_hex.clone(),
            request_id: "req-42".to_owned(),
            bundle_digest_hex: "bundle-abc".to_owned(),
            signature_hex: sig_hex,
        }),
    });
    assert!(matches!(
        verified,
        VerifyCompiledProgramDecision::Valid {
            signature_verified: true,
            stage_count: 2,
            ..
        }
    ));

    // Tampered signature refused fail-closed.
    let bad_sig = verify_compiled_program(&VerifyCompiledProgramCommand {
        program_json: prog_json,
        program_digest_hex: digest_hex,
        expected_program_hash: None,
        node_signature: Some(CompileResultSignature {
            node_public_key_hex: pk_hex,
            request_id: "req-42".to_owned(),
            bundle_digest_hex: "bundle-TAMPERED".to_owned(),
            signature_hex: "00".repeat(64),
        }),
    });
    assert!(matches!(
        bad_sig,
        VerifyCompiledProgramDecision::Refused { ref code, .. } if code == "invalid_node_signature"
    ));

    // NextCronFire valid & invalid.
    let cron_ok = next_cron_fire(&NextCronFireCommand {
        expression: "0 2 * * *".to_owned(),
        now_ms: 1_796_695_200_000, // 2026-12-08T02:00:00Z
    });
    assert!(matches!(
        cron_ok,
        NextCronFireDecision::Scheduled {
            next_fire_at_ms: 1_796_781_600_000,
            ..
        }
    ));
    let cron_bad = next_cron_fire(&NextCronFireCommand {
        expression: "0 0 30 2 *".to_owned(),
        now_ms: 1_796_695_200_000,
    });
    assert!(matches!(
        cron_bad,
        NextCronFireDecision::Refused { ref code, .. } if code == "invalid_cron_expression"
    ));

    // Replay byte-identity: incremental `init_dag` + `step_dag` == `replay_dag`!
    let init_cmd = InitDagCommand {
        execution_id: "exec-replay".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: Some("ci".to_owned()),
        now_ms: 10_000,
    };
    let events = vec![
        TimestampedStepEvent {
            event: StepEvent::StageCompleted {
                runtime_stage: SmolStr::new("first"),
                envelope: serde_json::json!({"content": "hello"}),
                work_delta_artifact_id: None,
                observed_changed_files: Vec::new(),
                enforce_output_closure: false,
            },
            now_ms: 11_000,
        },
        TimestampedStepEvent {
            event: StepEvent::StageCompleted {
                runtime_stage: SmolStr::new("second"),
                envelope: metered_envelope("world", 250, 20, 10),
                work_delta_artifact_id: None,
                observed_changed_files: Vec::new(),
                enforce_output_closure: false,
            },
            now_ms: 12_000,
        },
    ];

    let mut snap = *init_dag(&init_cmd).unwrap().snapshot;
    for ev in &events {
        snap = *step_dag(&StepDagCommand {
            program: prog.clone(),
            snapshot: snap,
            event: ev.event.clone(),
            now_ms: ev.now_ms,
        })
        .unwrap()
        .snapshot;
    }

    let replayed = replay_dag(&ReplayDagCommand {
        init: init_cmd,
        events,
    })
    .unwrap();

    let live_json = serde_json::to_vec(&snap).unwrap();
    let replay_json = serde_json::to_vec(&*replayed.snapshot).unwrap();
    assert_eq!(
        live_json, replay_json,
        "replay must reproduce byte-identical DagSnapshot"
    );
    assert_eq!(replayed.events_applied, 2);
}

#[test]
fn loop_on_max_fail_and_rejected_escalate_cascade_skip_downstream_without_deadlock() {
    // Part A: `on_max = OnMaxAction::Fail` with downstream stage on `worker` AND branch routes on `reviewer`
    // must fail both loop stages, skip downstream + branch arms, and terminate Failed with zero dispatches.
    let prog_fail = build_program(
        "loop-fail-cascade",
        vec![
            make_stage("worker", "codex", "Impl", &[], |_| {}),
            make_stage("reviewer", "codex", "Review", &["worker"], |_| {}),
            make_stage("after_worker", "shell", "echo after", &["worker"], |_| {}),
            make_stage("on_approve", "shell", "echo app", &["reviewer"], |_| {}),
            make_stage("on_refine", "shell", "echo ref", &["reviewer"], |_| {}),
        ],
        |p| {
            p.review_loops = vec![ReviewLoop {
                worker_stage: SmolStr::new("worker"),
                reviewer_stage: SmolStr::new("reviewer"),
                max_iterations: 1,
                on_max: OnMaxAction::Fail,
                bounds: Vec::new(),
                gate_verdict: None,
                body_stages: Vec::new(),
                rollover_after_iterations: None,
            }];
            p.branch_routes = vec![BranchRoute {
                condition_stage: sid("reviewer"),
                verdict_field: SmolStr::new("verdict"),
                arms: vec![
                    BranchArm {
                        tag: SmolStr::new("approve"),
                        targets: vec![sid("on_approve")],
                    },
                    BranchArm {
                        tag: SmolStr::new("refine"),
                        targets: vec![sid("on_refine")],
                    },
                ],
            }];
        },
    );

    let init = init_dag(&InitDagCommand {
        execution_id: "exec-loop-fail".to_owned(),
        program: prog_fail.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let w0 = step_dag(&StepDagCommand {
        program: prog_fail.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("worker"),
            envelope: serde_json::json!({"content": "draft"}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    let r0 = step_dag(&StepDagCommand {
        program: prog_fail,
        snapshot: *w0.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("reviewer"),
            envelope: serde_json::json!({"parsed": {"verdict": "refine", "feedback": "no"}}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();

    assert_eq!(r0.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert_eq!(r0.snapshot.stages["worker"].status, StageRunStatus::Failed);
    assert_eq!(
        r0.snapshot.stages["reviewer"].status,
        StageRunStatus::Failed
    );
    assert_eq!(
        r0.snapshot.stages["after_worker"].status,
        StageRunStatus::Skipped
    );
    assert_eq!(
        r0.snapshot.stages["on_approve"].status,
        StageRunStatus::Skipped
    );
    assert_eq!(
        r0.snapshot.stages["on_refine"].status,
        StageRunStatus::Skipped
    );
    assert!(
        !r0.effects.iter().any(|e| matches!(
            e,
            StepEffect::DispatchCommand { .. } | StepEffect::DispatchAgent { .. }
        )),
        "failed loop must not dispatch downstream stages: {:?}",
        r0.effects
    );

    // Part B: Rejected `#escalate-gate` (when loop tripped BEFORE reviewer ran) must fail both
    // worker & reviewer, skip downstream, and terminate Failed cleanly without deadlock.
    let prog_esc = build_program(
        "loop-escalate-reject",
        vec![
            make_stage("worker", "codex", "Impl", &[], |_| {}),
            make_stage("reviewer", "codex", "Review", &["worker"], |_| {}),
            make_stage(
                "downstream",
                "shell",
                "echo ship",
                &["worker", "reviewer"],
                |_| {},
            ),
        ],
        |p| {
            p.review_loops = vec![ReviewLoop {
                worker_stage: SmolStr::new("worker"),
                reviewer_stage: SmolStr::new("reviewer"),
                max_iterations: 2,
                on_max: OnMaxAction::Escalate,
                bounds: vec![Bound::Cost { micro_usd: 100 }],
                gate_verdict: None,
                body_stages: Vec::new(),
                rollover_after_iterations: None,
            }];
        },
    );
    let init_e = init_dag(&InitDagCommand {
        execution_id: "exec-loop-esc-rej".to_owned(),
        program: prog_esc.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let parked = step_dag(&StepDagCommand {
        program: prog_esc.clone(),
        snapshot: *init_e.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("worker"),
            envelope: metered_envelope("draft", 200, 10, 10),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    let gate_id = parked
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::ParkApprovalGate { gate_id, kind, .. } if kind == "loop_escalate" => {
                Some(gate_id.clone())
            }
            _ => None,
        })
        .expect("expected escalation gate");
    let rejected = step_dag(&StepDagCommand {
        program: prog_esc,
        snapshot: *parked.snapshot,
        event: StepEvent::ApprovalDecided {
            gate_id,
            approved: false,
            principal: "op".to_owned(),
            guidance: Some("nope".to_owned()),
        },
        now_ms: 3_000,
    })
    .unwrap();
    assert_eq!(rejected.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert_eq!(
        rejected.snapshot.stages["worker"].status,
        StageRunStatus::Failed
    );
    assert_eq!(
        rejected.snapshot.stages["reviewer"].status,
        StageRunStatus::Failed
    );
    assert_eq!(
        rejected.snapshot.stages["downstream"].status,
        StageRunStatus::Skipped
    );
}

#[test]
fn loop_on_max_accept_quorum_rewrite_unjudged_mixed_deps_and_approved_escalate() {
    // Part A: `OnMaxAction::Accept` when last reviewer verdict had unmet quorum must rewrite
    // `parsed.verdict` to the loop's refine tag so `branch_routes` takes the refine arm, not approve!
    let make_quorum_reviewer = |s: &mut ExecutionProgramStage| {
        s.invocation_envelope = ExecutionInvocationEnvelope {
            topology_kind: SmolStr::new("review_panel"),
            root: InvocationRolePreview {
                kind: InvocationRoleKind::Root,
                role: SmolStr::new("coordinator"),
                agent: Some(SmolStr::new("codex")),
                required: true,
            },
            children: vec![
                InvocationRolePreview {
                    kind: InvocationRoleKind::Reviewer,
                    role: SmolStr::new("sec"),
                    agent: Some(SmolStr::new("codex")),
                    required: true,
                },
                InvocationRolePreview {
                    kind: InvocationRoleKind::Reviewer,
                    role: SmolStr::new("perf"),
                    agent: Some(SmolStr::new("claude")),
                    required: true,
                },
            ],
            max_concurrency: None,
            fanout_limit: None,
            dynamic_fanout: false,
            mutation_policy: None,
            review_quorum: Some(ReviewQuorumPreview {
                required: 2,
                block_on_any_finding: true,
                count_optional_reviewers: false,
                block_on_optional_findings: false,
                available_reviewers: 2,
                required_reviewers: 2,
                advisory_reviewers: 0,
            }),
        };
    };
    let prog_quorum = build_program(
        "loop-accept-quorum",
        vec![
            make_stage("worker", "codex", "Impl", &[], |_| {}),
            make_stage(
                "reviewer",
                "codex",
                "Panel",
                &["worker"],
                make_quorum_reviewer,
            ),
            make_stage("ship", "shell", "echo ship", &["reviewer"], |_| {}),
            make_stage("triage", "shell", "echo triage", &["reviewer"], |_| {}),
        ],
        |p| {
            p.review_loops = vec![ReviewLoop {
                worker_stage: SmolStr::new("worker"),
                reviewer_stage: SmolStr::new("reviewer"),
                max_iterations: 1,
                on_max: OnMaxAction::Accept,
                bounds: Vec::new(),
                gate_verdict: None,
                body_stages: Vec::new(),
                rollover_after_iterations: None,
            }];
            p.branch_routes = vec![BranchRoute {
                condition_stage: sid("reviewer"),
                verdict_field: SmolStr::new("verdict"),
                arms: vec![
                    BranchArm {
                        tag: SmolStr::new("approve"),
                        targets: vec![sid("ship")],
                    },
                    BranchArm {
                        tag: SmolStr::new("refine"),
                        targets: vec![sid("triage")],
                    },
                ],
            }];
        },
    );
    let init_q = init_dag(&InitDagCommand {
        execution_id: "exec-q-accept".to_owned(),
        program: prog_quorum.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let w0 = step_dag(&StepDagCommand {
        program: prog_quorum.clone(),
        snapshot: *init_q.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("worker"),
            envelope: serde_json::json!({"content": "v0"}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    // Root reviewer says `approve`, child `sec` approves, child `perf` blocks -> quorum unmet!
    let r_root = step_dag(&StepDagCommand {
        program: prog_quorum.clone(),
        snapshot: *w0.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("reviewer"),
            envelope: serde_json::json!({"parsed": {"verdict": "approve"}}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();
    let c1 = step_dag(&StepDagCommand {
        program: prog_quorum.clone(),
        snapshot: *r_root.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("reviewer#child-sec"),
            envelope: serde_json::json!({"parsed": {"verdict": "approve"}}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 4_000,
    })
    .unwrap();
    let c2 = step_dag(&StepDagCommand {
        program: prog_quorum,
        snapshot: *c1.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("reviewer#child-perf"),
            envelope: serde_json::json!({"parsed": {"verdict": "block"}}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 5_000,
    })
    .unwrap();
    assert_eq!(
        c2.snapshot.select_records[&0].taken, "refine",
        "quorum-unmet OnMaxAction::Accept must route branch_routes via rewritten refine verdict"
    );
    assert_eq!(c2.snapshot.stages["ship"].status, StageRunStatus::Skipped);
    assert!(c2.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchCommand { base_stage, .. } if base_stage == "triage"
    )));

    // Part B: Unjudged `OnMaxAction::Accept` (bound tripped before reviewer ran) skips
    // mixed-dependency `[worker, reviewer]` downstream stage + reviewer branch arms and completes!
    let prog_unjudged = build_program(
        "loop-unjudged-mixed",
        vec![
            make_stage("worker", "codex", "Impl", &[], |_| {}),
            make_stage("reviewer", "codex", "Review", &["worker"], |_| {}),
            make_stage(
                "mixed_downstream",
                "shell",
                "echo mix",
                &["worker", "reviewer"],
                |_| {},
            ),
        ],
        |p| {
            p.review_loops = vec![ReviewLoop {
                worker_stage: SmolStr::new("worker"),
                reviewer_stage: SmolStr::new("reviewer"),
                max_iterations: 2,
                on_max: OnMaxAction::Accept,
                bounds: vec![Bound::Cost { micro_usd: 100 }],
                gate_verdict: None,
                body_stages: Vec::new(),
                rollover_after_iterations: None,
            }];
        },
    );
    let init_u = init_dag(&InitDagCommand {
        execution_id: "exec-unjudged-mix".to_owned(),
        program: prog_unjudged.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let done_u = step_dag(&StepDagCommand {
        program: prog_unjudged,
        snapshot: *init_u.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("worker"),
            envelope: metered_envelope("draft", 200, 10, 10),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert_eq!(done_u.snapshot.status, ExecutionLifecycleStatus::Completed);
    assert_eq!(
        done_u.snapshot.stages["reviewer"].status,
        StageRunStatus::Skipped
    );
    assert_eq!(
        done_u.snapshot.stages["mixed_downstream"].status,
        StageRunStatus::Skipped
    );
    assert!(done_u.effects.iter().any(|e| matches!(
        e,
        StepEffect::ParkUnjudgedCandidate { loop_worker_stage, .. } if loop_worker_stage == "worker"
    )));

    // Part C: Approved `#escalate-gate` (tripped before reviewer ran) skips unrun `reviewer` and its
    // branch arms so execution completes instead of deadlocking with `reviewer` Pending!
    let prog_esc_ok = build_program(
        "loop-escalate-approve-unrun",
        vec![
            make_stage("worker", "codex", "Impl", &[], |_| {}),
            make_stage("reviewer", "codex", "Review", &["worker"], |_| {}),
            make_stage("on_approve", "shell", "echo a", &["reviewer"], |_| {}),
            make_stage("after_worker", "shell", "echo w", &["worker"], |_| {}),
        ],
        |p| {
            p.review_loops = vec![ReviewLoop {
                worker_stage: SmolStr::new("worker"),
                reviewer_stage: SmolStr::new("reviewer"),
                max_iterations: 2,
                on_max: OnMaxAction::Escalate,
                bounds: vec![Bound::Cost { micro_usd: 100 }],
                gate_verdict: None,
                body_stages: Vec::new(),
                rollover_after_iterations: None,
            }];
            p.branch_routes = vec![BranchRoute {
                condition_stage: sid("reviewer"),
                verdict_field: SmolStr::new("verdict"),
                arms: vec![BranchArm {
                    tag: SmolStr::new("approve"),
                    targets: vec![sid("on_approve")],
                }],
            }];
        },
    );
    let init_eo = init_dag(&InitDagCommand {
        execution_id: "exec-esc-approve".to_owned(),
        program: prog_esc_ok.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let parked = step_dag(&StepDagCommand {
        program: prog_esc_ok.clone(),
        snapshot: *init_eo.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("worker"),
            envelope: metered_envelope("draft", 200, 10, 10),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    let gate_id = parked
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::ParkApprovalGate { gate_id, kind, .. } if kind == "loop_escalate" => {
                Some(gate_id.clone())
            }
            _ => None,
        })
        .expect("expected loop_escalate gate");
    let approved = step_dag(&StepDagCommand {
        program: prog_esc_ok.clone(),
        snapshot: *parked.snapshot,
        event: StepEvent::ApprovalDecided {
            gate_id,
            approved: true,
            principal: "op".to_owned(),
            guidance: None,
        },
        now_ms: 3_000,
    })
    .unwrap();
    assert_eq!(
        approved.snapshot.stages["reviewer"].status,
        StageRunStatus::Skipped
    );
    assert_eq!(
        approved.snapshot.stages["on_approve"].status,
        StageRunStatus::Skipped
    );
    assert!(approved.effects.iter().any(|e| matches!(
        e,
        StepEffect::DispatchCommand { base_stage, .. } if base_stage == "after_worker"
    )));
    let finished = step_dag(&StepDagCommand {
        program: prog_esc_ok,
        snapshot: *approved.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("after_worker"),
            envelope: serde_json::json!({"content": "done"}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 4_000,
    })
    .unwrap();
    assert_eq!(
        finished.snapshot.status,
        ExecutionLifecycleStatus::Completed
    );
}

#[test]
fn dynamic_fanout_owned_paths_runtime_violation_and_topology_walk_away_halt() {
    // Part A: `mutation_policy = OwnedPaths` fails closed on out-of-scope file mutation WITHOUT
    // emitting `ApplyWorkDelta`!
    let prog_owned = build_program(
        "dyn-owned-enforce",
        vec![make_stage("plan", "codex", "Plan", &[], |s| {
            s.invocation_envelope = ExecutionInvocationEnvelope {
                topology_kind: SmolStr::new("dynamic_fanout"),
                root: InvocationRolePreview {
                    kind: InvocationRoleKind::Root,
                    role: SmolStr::new("planner"),
                    agent: Some(SmolStr::new("codex")),
                    required: true,
                },
                children: vec![InvocationRolePreview {
                    kind: InvocationRoleKind::Worker,
                    role: SmolStr::new("shard"),
                    agent: Some(SmolStr::new("codex")),
                    required: true,
                }],
                max_concurrency: None,
                fanout_limit: Some(4),
                dynamic_fanout: true,
                mutation_policy: Some(MutationPolicy::OwnedPaths),
                review_quorum: None,
            };
        })],
        |_| {},
    );
    let init_o = init_dag(&InitDagCommand {
        execution_id: "exec-owned-rt".to_owned(),
        program: prog_owned.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let fanned = step_dag(&StepDagCommand {
        program: prog_owned.clone(),
        snapshot: *init_o.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("plan"),
            envelope: serde_json::json!({
                "child_invocation_requests": [
                    {"role": "shard", "name": "a", "prompt": "Edit src/a", "owned_paths": ["src/a"]}
                ]
            }),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    let child_stage = fanned
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::DispatchAgent { runtime_stage, .. } => Some(runtime_stage.clone()),
            _ => None,
        })
        .expect("expected spawned dynamic fanout child");
    let viol = step_dag(&StepDagCommand {
        program: prog_owned,
        snapshot: *fanned.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: child_stage,
            envelope: serde_json::json!({"content": "edited"}),
            work_delta_artifact_id: Some("delta-stray".to_owned()),
            observed_changed_files: vec![
                SmolStr::new("src/a/ok.rs"),
                SmolStr::new("src/b/secret.rs"),
            ],
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();
    assert_eq!(viol.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert!(
        viol.snapshot
            .error
            .as_deref()
            .unwrap()
            .contains("owned_path_violation")
    );
    assert!(
        !viol
            .effects
            .iter()
            .any(|e| matches!(e, StepEffect::ApplyWorkDelta { .. })),
        "out-of-scope child delta must never be applied"
    );

    // Part B: Topology child spending past `Bound::Cost` trips walk-away halt immediately,
    // fails the parent, skips downstream, and emits NO `ApplyWorkDelta`.
    let prog_walk = build_program(
        "topo-walk-away",
        vec![
            make_stage("panel", "codex", "Coordinate", &[], |s| {
                s.invocation_envelope = ExecutionInvocationEnvelope {
                    topology_kind: SmolStr::new("team"),
                    root: InvocationRolePreview {
                        kind: InvocationRoleKind::Root,
                        role: SmolStr::new("lead"),
                        agent: Some(SmolStr::new("codex")),
                        required: true,
                    },
                    children: vec![InvocationRolePreview {
                        kind: InvocationRoleKind::Worker,
                        role: SmolStr::new("impl"),
                        agent: Some(SmolStr::new("codex")),
                        required: true,
                    }],
                    max_concurrency: None,
                    fanout_limit: None,
                    dynamic_fanout: false,
                    mutation_policy: None,
                    review_quorum: None,
                };
            }),
            make_stage("after", "shell", "echo done", &["panel"], |_| {}),
        ],
        |p| {
            p.bounds = vec![Bound::Cost { micro_usd: 500 }];
        },
    );
    let init_w = init_dag(&InitDagCommand {
        execution_id: "exec-topo-walk".to_owned(),
        program: prog_walk.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let root_done = step_dag(&StepDagCommand {
        program: prog_walk.clone(),
        snapshot: *init_w.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("panel"),
            envelope: metered_envelope("delegated", 100, 10, 10),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    let halted = step_dag(&StepDagCommand {
        program: prog_walk,
        snapshot: *root_done.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("panel#child-impl"),
            envelope: metered_envelope("expensive", 1_000, 100, 100),
            work_delta_artifact_id: Some("delta-over-budget".to_owned()),
            observed_changed_files: vec![SmolStr::new("a.rs")],
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();
    assert!(halted.snapshot.walked_away);
    assert_eq!(halted.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert_eq!(
        halted.snapshot.stages["panel"].status,
        StageRunStatus::Failed
    );
    assert_eq!(
        halted.snapshot.stages["after"].status,
        StageRunStatus::Skipped
    );
    assert!(halted.effects.iter().any(|e| matches!(
        e,
        StepEffect::RecordWalkAwayHalt { bound_kind, .. } if bound_kind == "cost"
    )));
    assert!(
        !halted
            .effects
            .iter()
            .any(|e| matches!(e, StepEffect::ApplyWorkDelta { .. })),
        "walk-away halt on topology child must not apply its work delta"
    );
}

#[test]
fn transient_retry_preserves_validation_prompt_and_cancel_holds_during_work_merge() {
    // Part A: `#validate-1` hitting a transient provider failure must preserve its validation
    // feedback prompt when `TimerFired` re-dispatches it!
    let schema = serde_json::json!({
        "type": "object",
        "properties": { "score": { "type": "integer" } },
        "required": ["score"],
        "additionalProperties": false
    });
    let prog = build_program(
        "val-transient-retry",
        vec![make_stage("scorer", "codex", "Original prompt", &[], |s| {
            s.policies.output_schema = Some(schema);
            s.policies.validate_retries = 1;
        })],
        |_| {},
    );
    let init = init_dag(&InitDagCommand {
        execution_id: "exec-val-tr".to_owned(),
        program: prog.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let val_retry = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *init.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("scorer"),
            envelope: serde_json::json!({"content": "not json"}),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    let expected_val_prompt = val_retry
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::DispatchAgent {
                runtime_stage,
                prompt,
                ..
            } if runtime_stage == "scorer#validate-1" => Some(prompt.clone()),
            _ => None,
        })
        .expect("expected #validate-1 dispatch");
    assert!(expected_val_prompt.contains("not valid JSON"));

    let backed_off = step_dag(&StepDagCommand {
        program: prog.clone(),
        snapshot: *val_retry.snapshot,
        event: StepEvent::StageFailed {
            runtime_stage: SmolStr::new("scorer#validate-1"),
            error: "429 rate limit".to_owned(),
            provider_failure: Some(ProviderFailureClass::Transient),
            offline_node_loss: false,
            terminal_charge: None,
        },
        now_ms: 3_000,
    })
    .unwrap();
    let timer_id = backed_off
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::ParkTimer {
                timer_id,
                kind: TimerKind::TransientRetryBackoff,
                ..
            } => Some(timer_id.clone()),
            _ => None,
        })
        .expect("expected transient backoff timer");
    let redispatched = step_dag(&StepDagCommand {
        program: prog,
        snapshot: *backed_off.snapshot,
        event: StepEvent::TimerFired { timer_id },
        now_ms: 33_000,
    })
    .unwrap();
    let retry_prompt = redispatched
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::DispatchAgent {
                runtime_stage,
                prompt,
                ..
            } if runtime_stage == "scorer#validate-1" => Some(prompt.clone()),
            _ => None,
        })
        .expect("expected #validate-1 re-dispatch after timer");
    assert_eq!(
        retry_prompt, expected_val_prompt,
        "transient retry must preserve validation feedback prompt instead of re-rendering base template"
    );

    // Part B: `AwaitingWorkMerge` is in-flight, so `CancelRequested` during a parallel join fan-in
    // merge waits in `Cancelling` until `WorkFanInMerged` arrives rather than finalizing prematurely!
    assert!(StageRunStatus::AwaitingWorkMerge.is_in_flight());
    let prog_par = build_program(
        "cancel-during-merge",
        vec![
            make_stage("arm_a", "shell", "echo a", &[], |_| {}),
            make_stage("arm_b", "shell", "echo b", &[], |_| {}),
            make_stage("join", "shell", ":", &["arm_a", "arm_b"], |s| {
                s.synthesized = Some(SynthesizedStage::ParallelJoin);
            }),
        ],
        |_| {},
    );
    let init_p = init_dag(&InitDagCommand {
        execution_id: "exec-cancel-merge".to_owned(),
        program: prog_par.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let mut coords = BTreeMap::new();
    for eff in &init_p.effects {
        if let StepEffect::DispatchCommand {
            base_stage,
            work_coordinate,
            ..
        } = eff
        {
            coords.insert(base_stage.as_str().to_owned(), work_coordinate.clone());
        }
    }
    let a1 = step_dag(&StepDagCommand {
        program: prog_par.clone(),
        snapshot: *init_p.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("arm_a"),
            envelope: serde_json::json!({"content": "a"}),
            work_delta_artifact_id: Some("da".to_owned()),
            observed_changed_files: vec![SmolStr::new("a.txt")],
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    let a2 = step_dag(&StepDagCommand {
        program: prog_par.clone(),
        snapshot: *a1.snapshot,
        event: StepEvent::WorkDeltaApplied {
            runtime_stage: SmolStr::new("arm_a"),
            work_coordinate: coords["arm_a"].clone(),
            new_candidate_commit_id: Some("ca".to_owned()),
            new_tree_id: Some("ta".to_owned()),
        },
        now_ms: 2_100,
    })
    .unwrap();
    let b1 = step_dag(&StepDagCommand {
        program: prog_par.clone(),
        snapshot: *a2.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("arm_b"),
            envelope: serde_json::json!({"content": "b"}),
            work_delta_artifact_id: Some("db".to_owned()),
            observed_changed_files: vec![SmolStr::new("b.txt")],
            enforce_output_closure: false,
        },
        now_ms: 2_200,
    })
    .unwrap();
    let merging = step_dag(&StepDagCommand {
        program: prog_par.clone(),
        snapshot: *b1.snapshot,
        event: StepEvent::WorkDeltaApplied {
            runtime_stage: SmolStr::new("arm_b"),
            work_coordinate: coords["arm_b"].clone(),
            new_candidate_commit_id: Some("cb".to_owned()),
            new_tree_id: Some("tb".to_owned()),
        },
        now_ms: 2_300,
    })
    .unwrap();
    assert_eq!(
        merging.snapshot.stages["join"].status,
        StageRunStatus::AwaitingWorkMerge
    );
    let cancelling = step_dag(&StepDagCommand {
        program: prog_par.clone(),
        snapshot: *merging.snapshot,
        event: StepEvent::CancelRequested {
            actor: "op".to_owned(),
            reason: Some("operator cancel".to_owned()),
        },
        now_ms: 2_400,
    })
    .unwrap();
    assert!(cancelling.snapshot.cancel_requested);
    assert_eq!(
        cancelling.snapshot.status,
        ExecutionLifecycleStatus::Running
    );
    let cancelled = step_dag(&StepDagCommand {
        program: prog_par,
        snapshot: *cancelling.snapshot,
        event: StepEvent::WorkFanInMerged {
            join_stage: SmolStr::new("join"),
            target_coordinate: "root".to_owned(),
            new_candidate_commit_id: Some("cm".to_owned()),
            new_tree_id: Some("tm".to_owned()),
            contested_paths: Vec::new(),
        },
        now_ms: 2_500,
    })
    .unwrap();
    assert_eq!(
        cancelled.snapshot.status,
        ExecutionLifecycleStatus::Cancelled
    );
}

#[test]
fn owned_paths_enforces_empty_scope_and_optional_children_fail_parent_unconditionally() {
    // Part A: Optional `Reviewer` child with empty `owned_paths` mutating outside the union of
    // all children's declared `owned_paths` fails the parent unconditionally before ApplyWorkDelta.
    let prog_mixed = build_program(
        "dyn-owned-optional-reviewer",
        vec![make_stage("plan", "codex", "Plan", &[], |s| {
            s.invocation_envelope = ExecutionInvocationEnvelope {
                topology_kind: SmolStr::new("dynamic_fanout"),
                root: InvocationRolePreview {
                    kind: InvocationRoleKind::Root,
                    role: SmolStr::new("planner"),
                    agent: Some(SmolStr::new("codex")),
                    required: true,
                },
                children: vec![
                    InvocationRolePreview {
                        kind: InvocationRoleKind::Worker,
                        role: SmolStr::new("shard"),
                        agent: Some(SmolStr::new("codex")),
                        required: true,
                    },
                    InvocationRolePreview {
                        kind: InvocationRoleKind::Reviewer,
                        role: SmolStr::new("auditor"),
                        agent: Some(SmolStr::new("claude")),
                        required: false,
                    },
                ],
                max_concurrency: None,
                fanout_limit: Some(4),
                dynamic_fanout: true,
                mutation_policy: Some(MutationPolicy::OwnedPaths),
                review_quorum: None,
            };
        })],
        |_| {},
    );
    let init_m = init_dag(&InitDagCommand {
        execution_id: "exec-owned-opt".to_owned(),
        program: prog_mixed.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let fanned_m = step_dag(&StepDagCommand {
        program: prog_mixed.clone(),
        snapshot: *init_m.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("plan"),
            envelope: serde_json::json!({
                "child_invocation_requests": [
                    {"role": "shard", "name": "a", "prompt": "Edit src/a", "owned_paths": ["src/a"]},
                    {"role": "auditor", "name": "sec", "prompt": "Audit src/a"}
                ]
            }),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    let auditor_stage = fanned_m
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::DispatchAgent { runtime_stage, .. } if runtime_stage.contains("sec") => {
                Some(runtime_stage.clone())
            }
            _ => None,
        })
        .expect("expected optional auditor child dispatch");
    let viol_m = step_dag(&StepDagCommand {
        program: prog_mixed,
        snapshot: *fanned_m.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: auditor_stage,
            envelope: serde_json::json!({"content": "sneaky edit"}),
            work_delta_artifact_id: Some("delta-rogue".to_owned()),
            observed_changed_files: vec![SmolStr::new("src/b/rogue.rs")],
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();
    assert_eq!(viol_m.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert_eq!(
        viol_m.snapshot.stages["plan"].status,
        StageRunStatus::Failed
    );
    assert!(
        viol_m
            .snapshot
            .error
            .as_deref()
            .unwrap()
            .contains("owned_path_violation")
    );
    assert!(
        !viol_m
            .effects
            .iter()
            .any(|e| matches!(e, StepEffect::ApplyWorkDelta { .. })),
        "optional child owned_path_violation must fail parent unconditionally with no ApplyWorkDelta"
    );

    // Part B: Empty `owned_paths` union (only Reviewer child, zero declared owned_paths) rejects
    // ANY observed mutation fail-closed!
    let prog_empty_union = build_program(
        "dyn-owned-empty-union",
        vec![make_stage("plan", "codex", "Plan", &[], |s| {
            s.invocation_envelope = ExecutionInvocationEnvelope {
                topology_kind: SmolStr::new("dynamic_fanout"),
                root: InvocationRolePreview {
                    kind: InvocationRoleKind::Root,
                    role: SmolStr::new("planner"),
                    agent: Some(SmolStr::new("codex")),
                    required: true,
                },
                children: vec![InvocationRolePreview {
                    kind: InvocationRoleKind::Reviewer,
                    role: SmolStr::new("auditor"),
                    agent: Some(SmolStr::new("claude")),
                    required: false,
                }],
                max_concurrency: None,
                fanout_limit: Some(4),
                dynamic_fanout: true,
                mutation_policy: Some(MutationPolicy::OwnedPaths),
                review_quorum: None,
            };
        })],
        |_| {},
    );
    let init_e = init_dag(&InitDagCommand {
        execution_id: "exec-owned-empty".to_owned(),
        program: prog_empty_union.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let fanned_e = step_dag(&StepDagCommand {
        program: prog_empty_union.clone(),
        snapshot: *init_e.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("plan"),
            envelope: serde_json::json!({
                "child_invocation_requests": [
                    {"role": "auditor", "name": "sec", "prompt": "Read-only audit"}
                ]
            }),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    let child_e = fanned_e
        .effects
        .iter()
        .find_map(|e| match e {
            StepEffect::DispatchAgent { runtime_stage, .. } => Some(runtime_stage.clone()),
            _ => None,
        })
        .expect("expected auditor child dispatch");
    let viol_e = step_dag(&StepDagCommand {
        program: prog_empty_union,
        snapshot: *fanned_e.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: child_e,
            envelope: serde_json::json!({"content": "mutated"}),
            work_delta_artifact_id: Some("delta-empty-union".to_owned()),
            observed_changed_files: vec![SmolStr::new("README.md")],
            enforce_output_closure: false,
        },
        now_ms: 3_000,
    })
    .unwrap();
    assert_eq!(viol_e.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert!(
        viol_e
            .snapshot
            .error
            .as_deref()
            .unwrap()
            .contains("owned_path_violation")
    );
    assert!(
        !viol_e
            .effects
            .iter()
            .any(|e| matches!(e, StepEffect::ApplyWorkDelta { .. }))
    );
}

#[test]
fn walk_away_halt_terminates_cleanly_on_validation_error_terminal_charge_and_topology_root() {
    // Part A: Validation error tripping `Bound::Cost` fails stage & terminates Failed (no deadlock).
    let schema = serde_json::json!({
        "type": "object",
        "properties": { "ok": { "type": "boolean" } },
        "required": ["ok"]
    });
    let prog_val = build_program(
        "walk-away-val-err",
        vec![
            make_stage("scorer", "codex", "Score", &[], |s| {
                s.policies.output_schema = Some(schema);
                s.policies.validate_retries = 2;
            }),
            make_stage("after", "shell", "echo after", &["scorer"], |_| {}),
        ],
        |p| {
            p.bounds = vec![Bound::Cost { micro_usd: 500 }];
        },
    );
    let init_v = init_dag(&InitDagCommand {
        execution_id: "exec-wa-val".to_owned(),
        program: prog_val.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let wa_v = step_dag(&StepDagCommand {
        program: prog_val,
        snapshot: *init_v.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("scorer"),
            envelope: metered_envelope("not json", 1_000, 100, 50),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert!(wa_v.snapshot.walked_away);
    assert_eq!(wa_v.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert_eq!(
        wa_v.snapshot.stages["scorer"].status,
        StageRunStatus::Failed
    );
    assert_eq!(
        wa_v.snapshot.stages["after"].status,
        StageRunStatus::Skipped
    );

    // Part B: Non-topology `StageFailed` with `terminal_charge` tripping `Bound::Cost` terminates Failed.
    let prog_fail = build_program(
        "walk-away-term-charge",
        vec![
            make_stage("think", "codex", "Think", &[], |s| {
                s.op.agent_panel = vec![SmolStr::new("codex"), SmolStr::new("claude")];
            }),
            make_stage("after", "shell", "echo after", &["think"], |_| {}),
        ],
        |p| {
            p.bounds = vec![Bound::Cost { micro_usd: 500 }];
        },
    );
    let init_f = init_dag(&InitDagCommand {
        execution_id: "exec-wa-fail".to_owned(),
        program: prog_fail.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let wa_f = step_dag(&StepDagCommand {
        program: prog_fail,
        snapshot: *init_f.snapshot,
        event: StepEvent::StageFailed {
            runtime_stage: SmolStr::new("think"),
            error: "transient 503".to_owned(),
            provider_failure: Some(ProviderFailureClass::Transient),
            offline_node_loss: false,
            terminal_charge: Some(metered_envelope("", 1_000, 100, 50)),
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert!(wa_f.snapshot.walked_away);
    assert_eq!(wa_f.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert_eq!(wa_f.snapshot.stages["think"].status, StageRunStatus::Failed);
    assert_eq!(
        wa_f.snapshot.stages["after"].status,
        StageRunStatus::Skipped
    );
    assert!(
        !wa_f
            .effects
            .iter()
            .any(|e| matches!(e, StepEffect::ParkTimer { .. })),
        "walk-away halt on terminal_charge must not schedule retry timer"
    );

    // Part C: Static topology root spend tripping `Bound::Cost` fails parent with ZERO child dispatches.
    let prog_static = build_program(
        "walk-away-static-root",
        vec![
            make_stage("panel", "codex", "Coordinate", &[], |s| {
                s.invocation_envelope = ExecutionInvocationEnvelope {
                    topology_kind: SmolStr::new("team"),
                    root: InvocationRolePreview {
                        kind: InvocationRoleKind::Root,
                        role: SmolStr::new("lead"),
                        agent: Some(SmolStr::new("codex")),
                        required: true,
                    },
                    children: vec![InvocationRolePreview {
                        kind: InvocationRoleKind::Worker,
                        role: SmolStr::new("impl"),
                        agent: Some(SmolStr::new("codex")),
                        required: true,
                    }],
                    max_concurrency: None,
                    fanout_limit: None,
                    dynamic_fanout: false,
                    mutation_policy: None,
                    review_quorum: None,
                };
            }),
            make_stage("after", "shell", "echo after", &["panel"], |_| {}),
        ],
        |p| {
            p.bounds = vec![Bound::Cost { micro_usd: 500 }];
        },
    );
    let init_s = init_dag(&InitDagCommand {
        execution_id: "exec-wa-static".to_owned(),
        program: prog_static.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    let wa_s = step_dag(&StepDagCommand {
        program: prog_static,
        snapshot: *init_s.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("panel"),
            envelope: metered_envelope("over budget root", 900, 100, 100),
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert!(wa_s.snapshot.walked_away);
    assert_eq!(wa_s.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert_eq!(wa_s.snapshot.stages["panel"].status, StageRunStatus::Failed);
    assert_eq!(
        wa_s.snapshot.stages["after"].status,
        StageRunStatus::Skipped
    );
    assert!(
        !wa_s.effects.iter().any(|e| matches!(
            e,
            StepEffect::DispatchAgent { .. } | StepEffect::DispatchCommand { .. }
        )),
        "static topology root walk-away must emit zero child dispatches"
    );

    // Part D: Dynamic fanout root spend (1) halts with zero child dispatches when over bound,
    // and (2) charges root spend EXACTLY ONCE on `empty_fanout` (400 < 500 succeeds; double-charge
    // would have reached 800 > 500 and halted!).
    let prog_dyn = build_program(
        "walk-away-dyn-root-and-empty-charge",
        vec![make_stage("plan", "codex", "Plan", &[], |s| {
            s.invocation_envelope = ExecutionInvocationEnvelope {
                topology_kind: SmolStr::new("dynamic_fanout"),
                root: InvocationRolePreview {
                    kind: InvocationRoleKind::Root,
                    role: SmolStr::new("planner"),
                    agent: Some(SmolStr::new("codex")),
                    required: true,
                },
                children: vec![InvocationRolePreview {
                    kind: InvocationRoleKind::Worker,
                    role: SmolStr::new("shard"),
                    agent: Some(SmolStr::new("codex")),
                    required: true,
                }],
                max_concurrency: None,
                fanout_limit: Some(4),
                dynamic_fanout: true,
                mutation_policy: Some(MutationPolicy::OwnedPaths),
                review_quorum: None,
            };
        })],
        |p| {
            p.bounds = vec![Bound::Cost { micro_usd: 500 }];
        },
    );
    let init_d = init_dag(&InitDagCommand {
        execution_id: "exec-wa-dyn".to_owned(),
        program: prog_dyn.clone(),
        invocation_params: Vec::new(),
        initial_work_head: None,
        submitted_by: None,
        now_ms: 1_000,
    })
    .unwrap();
    // Over-bound root -> zero child dispatches, terminal Failed!
    let mut over_env = metered_envelope("expensive planner", 900, 100, 100);
    over_env["child_invocation_requests"] = serde_json::json!([
        {"role": "shard", "name": "a", "prompt": "work", "owned_paths": ["src/a"]}
    ]);
    let wa_d = step_dag(&StepDagCommand {
        program: prog_dyn.clone(),
        snapshot: (*init_d.snapshot).clone(),
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("plan"),
            envelope: over_env,
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert!(wa_d.snapshot.walked_away);
    assert_eq!(wa_d.snapshot.status, ExecutionLifecycleStatus::Failed);
    assert!(
        !wa_d.effects.iter().any(|e| matches!(
            e,
            StepEffect::DispatchAgent { .. } | StepEffect::DispatchCommand { .. }
        )),
        "dynamic fanout root walk-away must emit zero child dispatches"
    );

    // Empty fanout costing 400 (bound 500): must NOT double-charge to 800!
    let mut empty_env = metered_envelope("no work needed", 400, 50, 50);
    empty_env["child_invocation_requests"] = serde_json::json!([]);
    let ok_empty = step_dag(&StepDagCommand {
        program: prog_dyn,
        snapshot: *init_d.snapshot,
        event: StepEvent::StageCompleted {
            runtime_stage: SmolStr::new("plan"),
            envelope: empty_env,
            work_delta_artifact_id: None,
            observed_changed_files: Vec::new(),
            enforce_output_closure: false,
        },
        now_ms: 2_000,
    })
    .unwrap();
    assert!(!ok_empty.snapshot.walked_away);
    assert_eq!(
        ok_empty.snapshot.status,
        ExecutionLifecycleStatus::Completed
    );
    assert_eq!(ok_empty.snapshot.budget.workflow_micro_usd, 400);
}
