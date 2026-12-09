//! Deterministic event fold and fixed-point DAG advancement loop for the
//! sans-IO DAG stepper (ADR 0009 Wave 2).
//!
//! Covers all 12 constructs: Step (Command & Agent), Parallel & Join, Branch,
//! ApprovalGate, WorkspaceStage, Loop (`review_loops`), ChildInvocation
//! (static `topology(..)`, `dynamic_fanout`, subworkflow `Invoke`),
//! HumanInput & Wait (`For | Until`), BudgetScope & Bounds, `ab_eval`
//! (Parallel + Join), Memory (`QueryMemorySnapshot`, `PersistMemoryWriteback`),
//! and Closeout (`ParkUnjudgedCandidate`, `validation_criteria` evidence,
//! terminal transition).

use std::collections::{BTreeMap, BTreeSet};

use kata_program_ir::capsule_rules::{is_agent_class, is_shell_class};
use kata_program_ir::execution_program::expansion::{
    ExpansionMember, ExpansionOnMax, ExpansionRecord, ExpansionResolution, ExpansionVerdict,
};
use kata_program_ir::execution_program::input_wait::InputWaitRecord;
use kata_program_ir::execution_program::select::{SelectRecord, select_decision};
use kata_program_ir::execution_program::{
    ExecutionProgram, ExecutionProgramStage, plans_dynamic_fanout, plans_static_topology,
    work_head_coordinate,
};
use kata_program_ir::loops::{iteration_stage_name, loop_bounds_trip, rollover_context_for};
use kata_types::approval::ApprovalPrincipal;
use kata_types::execution::{
    CandidateTreePin, ExecutionValidationCriterionEvidence, ExecutionValidationCriterionStatus,
    ExecutionValidationEvidence,
};
use kata_types::execution_contract::child_invocation_stage_name;
use kata_types::review_loop::{LoopVerdictAction, OnMaxAction};
use kata_types::steering::{SteeringKind, steering_guidance_digest, validate_steering_guidance};
use kata_types::wait::DurableSleep;
use kata_types::workflow::{
    MutationPolicy, StageId, SynthesizedStage, WorkspaceEffect, WorkspaceEffectOp,
};
use smol_str::SmolStr;

use crate::dag::{
    ApprovalGateState, ApprovalGateStatus, ExecutionLifecycleStatus, ExecutionTransition,
    SteeringRecord,
};
use crate::stepper::budget::record_stage_charge;
use crate::stepper::expansion::{
    build_loop_expansion_record, check_owned_path_mutation_scope, classify_loop_verdict,
    downstream_ran_after_loop, loop_index_for_participant, loop_index_for_reviewer,
    parse_dynamic_child_requests, settle_topology_outcome, to_expansion_on_max,
};
use crate::stepper::render::{
    ReviewRenderInput, build_validation_retry_prompt, render_stage_payload,
    template_references_target, template_references_workspace,
};
use crate::stepper::retry::{
    ChainStep, check_stage_output_closure, effective_agent_label, format_failure_exhaustion_reason,
    panel_walk_after_failure, validate_and_augment_stage_output, validate_retry_stage_name,
};
use crate::stepper::state::{
    CloseoutState, DagSnapshot, InputWaitRuntimeState, LoopRuntimeState, StageRunStatus,
    StepEffect, StepEvent, SubworkflowRuntimeState, TimerKind, TimerRuntimeState,
    TopologyMemberState, TopologyRuntimeState, WorkHeadState,
};

/// Record a lifecycle transition on `snapshot` if `to_status` differs from the
/// current status.
pub fn record_transition(
    snapshot: &mut DagSnapshot,
    to_status: ExecutionLifecycleStatus,
    reason: Option<String>,
    actor: Option<String>,
    now_ms: u64,
) {
    if snapshot.status == to_status {
        return;
    }
    let from = snapshot.status;
    snapshot.status = to_status;
    let seq = snapshot.next_transition_seq;
    snapshot.next_transition_seq = seq.saturating_add(1);
    snapshot.transitions.push(ExecutionTransition {
        execution_id: snapshot.execution_id.clone(),
        seq,
        from_status: from,
        to_status,
        reason,
        actor,
        recorded_at_ms: now_ms,
    });
}

/// Apply one [`StepEvent`] at `now_ms`, then advance the DAG to its next
/// quiescent frontier, returning all emitted [`StepEffect`]s.
pub fn apply_step_event(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    event: StepEvent,
    now_ms: u64,
) -> Result<Vec<StepEffect>, String> {
    if snapshot.status.is_terminal() {
        return Err(format!(
            "execution {} is already terminal ({})",
            snapshot.execution_id,
            snapshot.status.as_str()
        ));
    }

    let mut effects = Vec::new();

    match event {
        StepEvent::TemplateContextProvided { stage_id, context } => {
            snapshot.template_contexts.insert(stage_id.clone(), context);
            if let Some(st) = snapshot.stages.get_mut(&stage_id)
                && st.status == StageRunStatus::AwaitingContext
            {
                st.status = StageRunStatus::Pending;
            }
        }
        StepEvent::StageCompleted {
            runtime_stage,
            envelope,
            work_delta_artifact_id,
            observed_changed_files,
            enforce_output_closure,
        } => {
            handle_stage_completed(
                program,
                snapshot,
                &runtime_stage,
                envelope,
                work_delta_artifact_id,
                &observed_changed_files,
                enforce_output_closure,
                now_ms,
                &mut effects,
            )?;
        }
        StepEvent::StageFailed {
            runtime_stage,
            error,
            provider_failure,
            offline_node_loss,
            terminal_charge,
        } => {
            handle_stage_failed(
                program,
                snapshot,
                &runtime_stage,
                error,
                provider_failure,
                offline_node_loss,
                terminal_charge.as_ref(),
                now_ms,
                &mut effects,
            )?;
        }
        StepEvent::WorkDeltaApplied {
            runtime_stage,
            work_coordinate,
            new_candidate_commit_id,
            new_tree_id,
        } => {
            let head = snapshot
                .work_heads
                .entry(work_coordinate.clone())
                .or_insert_with(|| WorkHeadState {
                    coordinate: work_coordinate.clone(),
                    ..WorkHeadState::default()
                });
            if let Some(cid) = new_candidate_commit_id {
                head.candidate_commit_id = Some(cid);
            }
            if let Some(tid) = new_tree_id {
                head.tree_id = Some(tid);
            }
            head.apply_count = head.apply_count.saturating_add(1);

            handle_work_delta_applied(program, snapshot, &runtime_stage, now_ms, &mut effects)?;
        }
        StepEvent::WorkFanInMerged {
            join_stage,
            target_coordinate,
            new_candidate_commit_id,
            new_tree_id,
            contested_paths,
        } => {
            handle_work_fanin_merged(
                program,
                snapshot,
                &join_stage,
                &target_coordinate,
                new_candidate_commit_id,
                new_tree_id,
                &contested_paths,
                now_ms,
                &mut effects,
            )?;
        }
        StepEvent::ApprovalDecided {
            gate_id,
            approved,
            principal,
            guidance,
        } => {
            handle_approval_decided(
                program,
                snapshot,
                &gate_id,
                approved,
                &principal,
                guidance,
                now_ms,
                &mut effects,
            )?;
        }
        StepEvent::WorkspaceEffectCompleted {
            runtime_stage,
            op,
            output,
            new_candidate_commit_id,
            new_committed_commit_id,
            new_tree_id,
        } => {
            let head = snapshot
                .work_heads
                .entry("root".to_owned())
                .or_insert_with(|| WorkHeadState {
                    coordinate: "root".to_owned(),
                    ..WorkHeadState::default()
                });
            if let Some(cid) = new_candidate_commit_id {
                head.candidate_commit_id = Some(cid);
            }
            if let Some(comm) = new_committed_commit_id {
                head.committed_commit_id = Some(comm);
            }
            if let Some(tid) = new_tree_id {
                head.tree_id = Some(tid);
            }
            let _ = op;
            let base = resolve_base_stage(program, &runtime_stage)?;
            finalize_stage_completion(
                program,
                snapshot,
                &base,
                &runtime_stage,
                output,
                now_ms,
                &mut effects,
            )?;
        }
        StepEvent::WorkspaceEffectFailed {
            runtime_stage,
            op,
            error,
        } => {
            let base = resolve_base_stage(program, &runtime_stage)?;
            let msg = format!("workspace_effect ({op:?}) failed: {error}");
            fail_stage_permanently(program, snapshot, &base, msg, now_ms, &mut effects);
        }
        StepEvent::ChildExecutionSpawned {
            parent_stage,
            child_execution_id,
        } => {
            if let Some(sub) = snapshot.subworkflows.get_mut(&parent_stage) {
                sub.child_execution_id = Some(child_execution_id);
                sub.status = ExecutionLifecycleStatus::Running;
            }
        }
        StepEvent::ChildExecutionTerminal {
            parent_stage,
            child_execution_id,
            status,
            output,
            error,
        } => {
            if let Some(sub) = snapshot.subworkflows.get_mut(&parent_stage) {
                sub.child_execution_id = Some(child_execution_id);
                sub.status = status;
                sub.output.clone_from(&output);
                sub.error.clone_from(&error);
            }
            let base = StageId(parent_stage.clone());
            match status {
                ExecutionLifecycleStatus::Completed => {
                    let envelope = output.unwrap_or_else(|| serde_json::json!({}));
                    finalize_stage_completion(
                        program,
                        snapshot,
                        &base,
                        &parent_stage,
                        envelope,
                        now_ms,
                        &mut effects,
                    )?;
                }
                ExecutionLifecycleStatus::Cancelled => {
                    if let Some(st) = snapshot.stages.get_mut(&parent_stage) {
                        st.status = StageRunStatus::Cancelled;
                        st.error = error.or_else(|| Some("child execution cancelled".to_owned()));
                    }
                    skip_unreachable_dependents(program, snapshot);
                }
                _ => {
                    let reason = error.unwrap_or_else(|| {
                        format!(
                            "subworkflow child for stage \"{parent_stage}\" ended in {}",
                            status.as_str()
                        )
                    });
                    fail_stage_permanently(program, snapshot, &base, reason, now_ms, &mut effects);
                }
            }
        }
        StepEvent::HumanInputAnswered {
            request_id,
            answer,
            principal,
            steering_id,
        } => {
            let req = program
                .human_request_queue
                .requests
                .iter()
                .find(|r| r.id == request_id)
                .ok_or_else(|| format!("unknown human request \"{request_id}\""))?;
            let record = InputWaitRecord::operator(
                req,
                answer,
                ApprovalPrincipal::Token {
                    issued_for: principal,
                },
                steering_id,
            );
            let target_stage = {
                let wait = snapshot
                    .input_waits
                    .entry(request_id.clone())
                    .or_insert_with(|| InputWaitRuntimeState {
                        request_id: request_id.clone(),
                        target_stage: req
                            .stage
                            .as_ref()
                            .map_or_else(|| SmolStr::new(""), |s| s.0.clone()),
                        parked_at_ms: now_ms,
                        timeout_at_ms: req.timeout_ms.map(|ms| now_ms.saturating_add(ms)),
                        resolved: None,
                    });
                if wait.resolved.is_some() {
                    return Err(format!(
                        "human request \"{request_id}\" is already resolved"
                    ));
                }
                wait.resolved = Some(record);
                wait.target_stage.clone()
            };
            if let Some(st) = snapshot.stages.get_mut(&target_stage)
                && st.status == StageRunStatus::AwaitingInput
            {
                st.status = StageRunStatus::Pending;
            }
            restore_running_if_no_gates_pending(snapshot, now_ms);
        }
        StepEvent::HumanInputTimedOut { request_id } => {
            let req = program
                .human_request_queue
                .requests
                .iter()
                .find(|r| r.id == request_id)
                .ok_or_else(|| format!("unknown human request \"{request_id}\""))?;
            let record = InputWaitRecord::timeout_default(req);
            let target_stage = {
                let wait = snapshot
                    .input_waits
                    .entry(request_id.clone())
                    .or_insert_with(|| InputWaitRuntimeState {
                        request_id: request_id.clone(),
                        target_stage: req
                            .stage
                            .as_ref()
                            .map_or_else(|| SmolStr::new(""), |s| s.0.clone()),
                        parked_at_ms: now_ms,
                        timeout_at_ms: Some(now_ms),
                        resolved: None,
                    });
                if wait.resolved.is_some() {
                    return Err(format!(
                        "human request \"{request_id}\" is already resolved"
                    ));
                }
                wait.resolved = Some(record);
                wait.target_stage.clone()
            };
            if let Some(st) = snapshot.stages.get_mut(&target_stage)
                && st.status == StageRunStatus::AwaitingInput
            {
                st.status = StageRunStatus::Pending;
            }
            restore_running_if_no_gates_pending(snapshot, now_ms);
        }
        StepEvent::TimerFired { timer_id } => {
            let timer = snapshot
                .timers
                .get_mut(&timer_id)
                .ok_or_else(|| format!("unknown timer \"{timer_id}\""))?;
            if timer.fired {
                return Err(format!("timer \"{timer_id}\" already fired"));
            }
            if now_ms < timer.wake_at_ms {
                return Err(format!(
                    "timer \"{timer_id}\" not due yet: now_ms={now_ms} < wake_at_ms={}",
                    timer.wake_at_ms
                ));
            }
            timer.fired = true;
            let stage_name = timer.stage_name.clone();
            let kind = timer.kind;
            match kind {
                TimerKind::DurableSleep => {
                    let base = StageId(stage_name.clone());
                    let output = serde_json::json!({
                        "sleep": {
                            "timer_id": timer_id,
                            "woke_at_ms": now_ms,
                        }
                    });
                    finalize_stage_completion(
                        program,
                        snapshot,
                        &base,
                        &stage_name,
                        output,
                        now_ms,
                        &mut effects,
                    )?;
                }
                TimerKind::TransientRetryBackoff => {
                    let base = resolve_base_stage(program, &stage_name)?;
                    if let Some(st) = snapshot.stages.get_mut(&base.0)
                        && st.status == StageRunStatus::AwaitingTimer
                    {
                        dispatch_plain_or_retry_attempt(
                            program,
                            snapshot,
                            &base,
                            true,
                            now_ms,
                            &mut effects,
                        )?;
                    }
                }
            }
        }
        StepEvent::MemorySnapshotResolved {
            query_id,
            stage_name,
            expose_as,
            snapshot: mem_value,
        } => {
            snapshot.pending_memory_queries.remove(&query_id);
            let key = expose_as.unwrap_or_else(|| stage_name.clone());
            snapshot.memory_snapshots.insert(key, mem_value.clone());

            let base = StageId(stage_name.clone());
            if let Some(checked) = program.stages.get(&base)
                && checked.memory_snapshot.is_some()
            {
                let output = serde_json::json!({
                    "memory_snapshot": mem_value,
                });
                finalize_stage_completion(
                    program,
                    snapshot,
                    &base,
                    &stage_name,
                    output,
                    now_ms,
                    &mut effects,
                )?;
            } else if let Some(st) = snapshot.stages.get_mut(&stage_name)
                && st.status == StageRunStatus::AwaitingMemory
            {
                st.status = StageRunStatus::Pending;
            }
        }
        StepEvent::ExternalInputReceived {
            channel_id,
            payload,
        } => {
            snapshot
                .external_inputs
                .entry(channel_id)
                .or_default()
                .push(payload);
        }
        StepEvent::LiveSteeringRecorded {
            principal,
            guidance,
            assignment_id,
        } => {
            validate_steering_guidance(&guidance)?;
            snapshot.steering_seq = snapshot.steering_seq.saturating_add(1);
            let digest = steering_guidance_digest(&guidance);
            let bytes = u64::try_from(guidance.len()).unwrap_or(u64::MAX);
            snapshot.steering_records.push(SteeringRecord {
                execution_id: snapshot.execution_id.clone(),
                seq: snapshot.steering_seq,
                kind: SteeringKind::LiveTurn,
                assignment_id,
                guidance,
                guidance_bytes: bytes,
                guidance_digest: digest,
                principal: Some(principal),
                delivered_to_worker: None,
                recorded_at_ms: now_ms,
            });
        }
        StepEvent::CancelRequested { actor, reason } => {
            snapshot.cancel_requested = true;
            let cancel_reason = reason.unwrap_or_else(|| format!("cancelled by {actor}"));
            cancel_active_subworkflows(snapshot, &cancel_reason, &mut effects);
            for st in snapshot.stages.values_mut() {
                if !st.status.is_terminal() && !st.status.is_in_flight() {
                    st.status = StageRunStatus::Cancelled;
                    st.error = Some(cancel_reason.clone());
                }
            }
            if !snapshot.stages.values().any(|s| s.status.is_in_flight()) {
                finish_execution(
                    program,
                    snapshot,
                    ExecutionLifecycleStatus::Cancelled,
                    Some(cancel_reason),
                    Some(actor),
                    now_ms,
                    &mut effects,
                );
                return Ok(effects);
            }
        }
        StepEvent::PauseRequested { actor, reason } => {
            snapshot.pause_requested = true;
            record_transition(
                snapshot,
                ExecutionLifecycleStatus::Paused,
                reason.or_else(|| Some("paused".to_owned())),
                Some(actor),
                now_ms,
            );
            return Ok(effects);
        }
        StepEvent::ResumeRequested { actor } => {
            snapshot.pause_requested = false;
            if snapshot.status == ExecutionLifecycleStatus::Paused {
                record_transition(
                    snapshot,
                    ExecutionLifecycleStatus::Running,
                    Some("resumed".to_owned()),
                    Some(actor),
                    now_ms,
                );
            }
        }
    }

    let mut adv = advance_dag(program, snapshot, now_ms)?;
    effects.append(&mut adv);
    Ok(effects)
}

/// Deterministically advance all ready stages until the DAG is either waiting
/// on external host effects or reaches terminal closeout.
pub fn advance_dag(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    now_ms: u64,
) -> Result<Vec<StepEffect>, String> {
    let mut effects = Vec::new();

    if snapshot.status.is_terminal() {
        return Ok(effects);
    }

    if snapshot.pause_requested || snapshot.status == ExecutionLifecycleStatus::Paused {
        return Ok(effects);
    }

    // Iterate to a bounded fixed point (main-resolved joins/skips can unlock
    // further stages in the same step).
    let max_rounds = program.stages.len().saturating_mul(4).max(16);
    for _ in 0..max_rounds {
        let mut progressed = false;

        if snapshot.walked_away {
            for st in snapshot.stages.values_mut() {
                if st.status == StageRunStatus::Pending {
                    st.status = StageRunStatus::Skipped;
                    progressed = true;
                }
            }
        } else if !snapshot.cancel_requested {
            // Skip any Pending stage whose dependencies failed/cancelled or were all skipped.
            if skip_unreachable_dependents(program, snapshot) {
                progressed = true;
            }

            // Collect ready stage IDs in deterministic BTreeMap order.
            let stage_ids: Vec<StageId> = program.stages.keys().cloned().collect();
            for stage_id in stage_ids {
                if !is_stage_ready(program, snapshot, &stage_id) {
                    continue;
                }

                // Respect workflow-level `max_concurrency` throttle for process/subworkflow/fanout stages.
                let checked = &program.stages[&stage_id];
                let consumes_slot = checked.synthesized != Some(SynthesizedStage::ParallelJoin)
                    && checked.durable_sleep.is_none()
                    && checked.memory_snapshot.is_none();
                if consumes_slot
                    && let Some(limit) = program.max_concurrency
                    && in_flight_count(snapshot) >= limit as usize
                {
                    continue;
                }

                // 1. Check blocking `human_request_queue` entries targeting this stage.
                if let Some(req) = pending_blocking_human_request(program, snapshot, &stage_id) {
                    let req_id = req.id.clone();
                    let timeout_at_ms = req.timeout_ms.map(|ms| now_ms.saturating_add(ms));
                    snapshot.input_waits.insert(
                        req_id.clone(),
                        InputWaitRuntimeState {
                            request_id: req_id.clone(),
                            target_stage: stage_id.0.clone(),
                            parked_at_ms: now_ms,
                            timeout_at_ms,
                            resolved: None,
                        },
                    );
                    if let Some(st) = snapshot.stages.get_mut(&stage_id.0) {
                        st.status = StageRunStatus::AwaitingInput;
                    }
                    effects.push(StepEffect::ParkInputWait {
                        request_id: req_id,
                        target_stage: stage_id.0.clone(),
                        question: req.question.clone(),
                        default_assumption: req.default_assumption.clone(),
                        timeout_at_ms,
                    });
                    progressed = true;
                    continue;
                }

                // 2. Check unresolved `memory_selectors` targeting this stage (or global).
                if let Some(sel) = pending_memory_selector(program, snapshot, &stage_id) {
                    let query_id = format!("mem-sel:{}:{}", stage_id.0, sel.id);
                    if snapshot.pending_memory_queries.insert(query_id.clone()) {
                        if let Some(st) = snapshot.stages.get_mut(&stage_id.0) {
                            st.status = StageRunStatus::AwaitingMemory;
                        }
                        effects.push(StepEffect::QueryMemorySnapshot {
                            query_id,
                            stage_name: stage_id.0.clone(),
                            expose_as: Some(sel.expose_as.clone()),
                            kinds: sel.kinds.clone(),
                            statuses: sel.statuses.clone(),
                            max_objects: sel.max_objects,
                            query: sel.query.clone(),
                            memory_scope: program.memory_scope.clone(),
                        });
                        progressed = true;
                    }
                    continue;
                }

                // 3. Dispatch by stage operation shape!
                if dispatch_stage_node(program, snapshot, &stage_id, now_ms, &mut effects)? {
                    progressed = true;
                }
            }
        }

        if !progressed {
            break;
        }
    }

    // Check closeout when all stages are terminal (and no loop is awaiting escalation).
    check_closeout(program, snapshot, now_ms, &mut effects);

    Ok(effects)
}

fn in_flight_count(snapshot: &DagSnapshot) -> usize {
    let mut count = snapshot
        .stages
        .values()
        .filter(|s| s.status.is_in_flight())
        .count();
    for topo in snapshot.topologies.values() {
        if !topo.settled {
            count += topo
                .children
                .values()
                .filter(|c| c.status.is_in_flight())
                .count();
        }
    }
    count
}

fn is_stage_ready(program: &ExecutionProgram, snapshot: &DagSnapshot, stage_id: &StageId) -> bool {
    let Some(st) = snapshot.stages.get(&stage_id.0) else {
        return false;
    };
    if st.status != StageRunStatus::Pending {
        return false;
    }
    let Some(checked) = program.stages.get(stage_id) else {
        return false;
    };

    // If this stage is part of a loop that is currently awaiting escalation, hold it.
    if let Some(loop_idx) = loop_index_for_participant(program, stage_id)
        && let Some(ls) = snapshot.loops.get(&loop_idx)
        && ls.awaiting_escalation
    {
        return false;
    }

    // If this stage is outside a review loop and depends on the loop's worker or reviewer,
    // wait until the loop is resolved!
    for (idx, lcfg) in program.review_loops.iter().enumerate() {
        let is_in_loop = lcfg.worker_stage == stage_id.0
            || lcfg.reviewer_stage == stage_id.0
            || lcfg.body_stages.iter().any(|b| b == stage_id);
        if is_in_loop {
            continue;
        }
        let depends_on_loop = checked
            .depends_on
            .iter()
            .any(|d| d.0 == lcfg.worker_stage || d.0 == lcfg.reviewer_stage);
        if depends_on_loop {
            let resolved = snapshot
                .loops
                .get(&idx)
                .is_some_and(|ls| ls.resolved.is_some());
            if !resolved {
                return false;
            }
        }
    }

    // Check every direct dependency.
    for dep in &checked.depends_on {
        let Some(dep_st) = snapshot.stages.get(&dep.0) else {
            return false;
        };
        if !matches!(
            dep_st.status,
            StageRunStatus::Completed | StageRunStatus::Skipped
        ) {
            return false;
        }
    }
    true
}

fn skip_unreachable_dependents(program: &ExecutionProgram, snapshot: &mut DagSnapshot) -> bool {
    let mut changed = false;
    let stage_ids: Vec<StageId> = program.stages.keys().cloned().collect();
    for stage_id in stage_ids {
        let Some(st) = snapshot.stages.get(&stage_id.0) else {
            continue;
        };
        if st.status != StageRunStatus::Pending {
            continue;
        }
        let checked = &program.stages[&stage_id];
        if checked.depends_on.is_empty() {
            continue;
        }
        let mut any_failed_or_cancelled = false;
        let mut all_skipped = true;
        for dep in &checked.depends_on {
            if let Some(dep_st) = snapshot.stages.get(&dep.0) {
                if matches!(
                    dep_st.status,
                    StageRunStatus::Failed | StageRunStatus::Cancelled
                ) {
                    any_failed_or_cancelled = true;
                }
                if dep_st.status != StageRunStatus::Skipped {
                    all_skipped = false;
                }
            } else {
                all_skipped = false;
            }
        }
        if (any_failed_or_cancelled || all_skipped)
            && let Some(st) = snapshot.stages.get_mut(&stage_id.0)
        {
            st.status = StageRunStatus::Skipped;
            changed = true;
        }
    }
    changed
}

fn pending_blocking_human_request<'a>(
    program: &'a ExecutionProgram,
    snapshot: &DagSnapshot,
    stage_id: &StageId,
) -> Option<&'a kata_program_ir::execution_program::ExecutionHumanRequest> {
    program.human_request_queue.requests.iter().find(|req| {
        req.blocking
            && req.stage.as_ref() == Some(stage_id)
            && snapshot
                .input_waits
                .get(&req.id)
                .is_none_or(|w| w.resolved.is_none())
    })
}

fn pending_memory_selector<'a>(
    program: &'a ExecutionProgram,
    snapshot: &DagSnapshot,
    stage_id: &StageId,
) -> Option<&'a kata_program_ir::execution_program::ExecutionMemorySelector> {
    program.memory_selectors.selectors.iter().find(|sel| {
        (sel.stage.is_none() || sel.stage.as_ref() == Some(stage_id))
            && !snapshot.memory_snapshots.contains_key(&sel.expose_as)
    })
}

fn ensure_running_status(snapshot: &mut DagSnapshot, reason: String, now_ms: u64) {
    if snapshot.started_at_ms.is_none() {
        snapshot.started_at_ms = Some(now_ms);
    }
    if snapshot.status == ExecutionLifecycleStatus::Pending
        || snapshot.status == ExecutionLifecycleStatus::AwaitingApproval
    {
        record_transition(
            snapshot,
            ExecutionLifecycleStatus::Running,
            Some(reason),
            None,
            now_ms,
        );
    }
}

fn dispatch_stage_node(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    stage_id: &StageId,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<bool, String> {
    let checked = &program.stages[stage_id];

    // Record loop start timestamp on first member dispatch.
    if let Some(loop_idx) = loop_index_for_participant(program, stage_id) {
        let loop_entry = snapshot
            .loops
            .entry(loop_idx)
            .or_insert_with(|| LoopRuntimeState {
                loop_index: loop_idx,
                ..LoopRuntimeState::default()
            });
        if loop_entry.started_at_ms.is_none() {
            loop_entry.started_at_ms = Some(now_ms);
        }
    }

    // A. `parallel()` Join barrier (`SynthesizedStage::ParallelJoin`).
    if checked.synthesized == Some(SynthesizedStage::ParallelJoin) {
        ensure_running_status(snapshot, format!("joining stage {}", stage_id.0), now_ms);
        let target_coord = stage_work_coordinate(program, stage_id)?;
        let mut branch_coords = Vec::new();
        for dep in &checked.depends_on {
            let branch = stage_work_coordinate(program, dep)?;
            if branch != target_coord
                && snapshot
                    .work_heads
                    .get(&branch)
                    .is_some_and(|h| h.apply_count > 0)
            {
                branch_coords.push(branch);
            }
        }
        if !branch_coords.is_empty() {
            if let Some(st) = snapshot.stages.get_mut(&stage_id.0) {
                st.status = StageRunStatus::AwaitingWorkMerge;
                st.work_coordinate = Some(target_coord.clone());
            }
            effects.push(StepEffect::MergeWorkFanIn {
                join_stage: stage_id.0.clone(),
                target_coordinate: target_coord,
                branch_coordinates: branch_coords,
            });
            return Ok(true);
        }
        let joined_deps: Vec<String> = checked.depends_on.iter().map(|d| d.0.to_string()).collect();
        let output = serde_json::json!({
            "join": {
                "stage": stage_id.0,
                "branches": joined_deps,
            }
        });
        finalize_stage_completion(
            program,
            snapshot,
            stage_id,
            &stage_id.0,
            output,
            now_ms,
            effects,
        )?;
        return Ok(true);
    }

    // B. Durable sleep (`Wait(For | Until)`).
    if let Some(sleep) = checked.durable_sleep {
        ensure_running_status(snapshot, format!("parking timer {}", stage_id.0), now_ms);
        let wake_at_ms = match sleep {
            DurableSleep::For { ms } => now_ms.saturating_add(ms),
            DurableSleep::Until { epoch_ms } => epoch_ms,
        };
        let timer_id = format!("sleep:{}:{}", snapshot.execution_id, stage_id.0);
        snapshot.timers.insert(
            timer_id.clone(),
            TimerRuntimeState {
                timer_id: timer_id.clone(),
                stage_name: stage_id.0.clone(),
                kind: TimerKind::DurableSleep,
                wake_at_ms,
                fired: false,
            },
        );
        if let Some(st) = snapshot.stages.get_mut(&stage_id.0) {
            st.status = StageRunStatus::AwaitingTimer;
        }
        effects.push(StepEffect::ParkTimer {
            timer_id,
            stage_name: stage_id.0.clone(),
            kind: TimerKind::DurableSleep,
            wake_at_ms,
            reason: format!("durable sleep for stage {}", stage_id.0),
        });
        return Ok(true);
    }

    // C. Typed `memory_snapshot()` stage.
    if let Some(ref mem_spec) = checked.memory_snapshot {
        ensure_running_status(
            snapshot,
            format!("querying memory_snapshot {}", stage_id.0),
            now_ms,
        );
        let query_id = format!("mem-stage:{}:{}", snapshot.execution_id, stage_id.0);
        snapshot.pending_memory_queries.insert(query_id.clone());
        if let Some(st) = snapshot.stages.get_mut(&stage_id.0) {
            st.status = StageRunStatus::AwaitingMemory;
        }
        let kinds = mem_spec
            .kind
            .and_then(|k| serde_json::to_value(k).ok())
            .and_then(|v| v.as_str().map(SmolStr::new))
            .into_iter()
            .collect();
        let statuses = mem_spec
            .status
            .and_then(|s| serde_json::to_value(s).ok())
            .and_then(|v| v.as_str().map(SmolStr::new))
            .into_iter()
            .collect();
        effects.push(StepEffect::QueryMemorySnapshot {
            query_id,
            stage_name: stage_id.0.clone(),
            expose_as: None,
            kinds,
            statuses,
            max_objects: 0,
            query: None,
            memory_scope: program.memory_scope.clone(),
        });
        return Ok(true);
    }

    // D. Subworkflow (`Invoke`).
    if let Some(ref sub) = checked.subworkflow {
        ensure_running_status(
            snapshot,
            format!("spawning subworkflow {}", stage_id.0),
            now_ms,
        );
        let child_hash = sub.bound.program_hash().to_string();
        snapshot.subworkflows.insert(
            stage_id.0.clone(),
            SubworkflowRuntimeState {
                parent_stage: stage_id.0.clone(),
                child_execution_id: None,
                child_program_hash: child_hash.clone(),
                status: ExecutionLifecycleStatus::Pending,
                output: None,
                error: None,
            },
        );
        if let Some(st) = snapshot.stages.get_mut(&stage_id.0) {
            st.status = StageRunStatus::AwaitingChild;
        }
        effects.push(StepEffect::SpawnChildExecution {
            parent_stage: stage_id.0.clone(),
            child_pack: sub.pack.clone(),
            child_program_hash: child_hash,
            params: sub.params.clone(),
            bound_child_program: Box::new(sub.bound.program().clone()),
        });
        return Ok(true);
    }

    // E. Approval gate check (`policies.approval_required`) before running process/effect.
    if checked.policies.approval_required
        && !snapshot
            .stages
            .get(&stage_id.0)
            .is_some_and(|st| st.approval_granted)
    {
        let runtime_stage = snapshot
            .stages
            .get(&stage_id.0)
            .map_or_else(|| stage_id.0.clone(), |s| s.active_runtime_stage.clone());
        let gate_id = format!("gate:{}:{}", snapshot.execution_id, runtime_stage);
        let sticky_since = snapshot
            .approval_gates
            .get(&gate_id)
            .and_then(|g| g.awaiting_since_ms)
            .unwrap_or(now_ms);
        let reason = checked
            .policies
            .approval_reason
            .clone()
            .unwrap_or_else(|| format!("approval required for stage {}", stage_id.0));
        let kind = if checked.is_workspace_effect_executor() {
            "workspace_effect".to_owned()
        } else {
            "stage".to_owned()
        };
        snapshot.approval_gates.insert(
            gate_id.clone(),
            ApprovalGateState {
                gate_id: gate_id.clone(),
                execution_id: snapshot.execution_id.clone(),
                assignment_id: runtime_stage.to_string(),
                stage_name: stage_id.0.to_string(),
                reason: reason.clone(),
                status: ApprovalGateStatus::Pending,
                awaiting_since_ms: Some(sticky_since),
                decided_at_ms: None,
                decided_by: None,
                guidance: None,
                guidance_bytes: None,
                guidance_digest: None,
            },
        );
        if let Some(st) = snapshot.stages.get_mut(&stage_id.0) {
            st.status = StageRunStatus::AwaitingApproval;
            st.approval_gate_id = Some(gate_id.clone());
        }
        record_transition(
            snapshot,
            ExecutionLifecycleStatus::AwaitingApproval,
            Some(format!("parked approval gate {gate_id}")),
            None,
            now_ms,
        );
        effects.push(StepEffect::ParkApprovalGate {
            gate_id,
            stage_name: stage_id.0.clone(),
            runtime_stage,
            reason,
            awaiting_since_ms: sticky_since,
            kind,
        });
        return Ok(true);
    }

    // F. WorkspaceStage (`Execute::Effect { op }`).
    if checked.is_workspace_effect_executor() {
        return dispatch_workspace_effect_stage(program, snapshot, stage_id, now_ms, effects);
    }

    // G. Lazy template context check (`workspace.*` / `target.*`).
    let needs_ws = template_references_workspace(&checked.op.prompt_template);
    let needs_tgt = template_references_target(&checked.op.prompt_template);
    let has_ctx = snapshot.template_contexts.get(&stage_id.0);
    let missing_ws = needs_ws && has_ctx.is_none_or(|c| c.workspace.is_none());
    let missing_tgt = needs_tgt && has_ctx.is_none_or(|c| c.target.is_none());
    if missing_ws || missing_tgt {
        if let Some(st) = snapshot.stages.get_mut(&stage_id.0) {
            st.status = StageRunStatus::AwaitingContext;
        }
        effects.push(StepEffect::RequestTemplateContext {
            runtime_stage: stage_id.0.clone(),
            base_stage: stage_id.0.clone(),
            needs_workspace: missing_ws,
            needs_target: missing_tgt,
            needs_workspace_effect_candidate: false,
        });
        return Ok(true);
    }

    // H. Plain Command / Agent stage (including root of static topology or dynamic fanout).
    dispatch_plain_or_retry_attempt(program, snapshot, stage_id, false, now_ms, effects)?;
    Ok(true)
}

fn dispatch_workspace_effect_stage(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    stage_id: &StageId,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<bool, String> {
    let checked = &program.stages[stage_id];
    let effect =
        WorkspaceEffect::from_directive_prompt(&checked.op.prompt_template).ok_or_else(|| {
            format!(
                "workspace_effect stage \"{}\" carries no parseable directive prompt",
                stage_id.0
            )
        })?;
    if let Some(declared_op) = checked.workspace_effect_op
        && declared_op != effect.op
    {
        return Err(format!(
            "workspace_effect stage \"{}\" op mismatch: IR declares {:?} but directive carries {:?}",
            stage_id.0, declared_op, effect.op
        ));
    }

    let ctx = snapshot.template_contexts.get(&stage_id.0);
    let root_head = snapshot.work_heads.get("root");
    let expected_candidate = ctx
        .and_then(|c| c.expected_candidate.clone())
        .or_else(|| root_head.and_then(|h| h.candidate_commit_id.clone()));
    let candidate_tree_id = ctx
        .and_then(|c| c.candidate_tree_id.clone())
        .or_else(|| root_head.and_then(|h| h.tree_id.clone()));

    let (Some(expected_candidate), Some(candidate_tree_id)) =
        (expected_candidate, candidate_tree_id)
    else {
        if let Some(st) = snapshot.stages.get_mut(&stage_id.0) {
            st.status = StageRunStatus::AwaitingContext;
        }
        effects.push(StepEffect::RequestTemplateContext {
            runtime_stage: stage_id.0.clone(),
            base_stage: stage_id.0.clone(),
            needs_workspace: false,
            needs_target: false,
            needs_workspace_effect_candidate: true,
        });
        return Ok(true);
    };

    // Fencing: if the recorded root head names a different candidate than the
    // live workspace context, refuse fail-closed (`oci_candidate_diverged`).
    if let Some(recorded_head) = root_head.and_then(|h| h.candidate_commit_id.as_deref())
        && let Some(live_cand) = ctx.and_then(|c| c.expected_candidate.as_deref())
        && recorded_head != live_cand
    {
        let reason = format!(
            "oci_candidate_diverged: execution workspace candidate is {live_cand} but recorded \
             head names {recorded_head}"
        );
        fail_stage_permanently(program, snapshot, stage_id, reason, now_ms, effects);
        return Ok(true);
    }

    let pin = if effect.op == WorkspaceEffectOp::Promote {
        match authorize_promote_sans_io(
            program,
            &snapshot.validation_reports,
            &snapshot.execution_id,
            stage_id.0.as_str(),
        ) {
            Ok(pin) => pin,
            Err(reason) => {
                fail_stage_permanently(program, snapshot, stage_id, reason, now_ms, effects);
                return Ok(true);
            }
        }
    } else {
        CandidateTreePin::default()
    };

    let delivered_commit = ctx
        .and_then(|c| c.delivered_commit.clone())
        .or_else(|| {
            if matches!(
                effect.op,
                WorkspaceEffectOp::Promote | WorkspaceEffectOp::ForgeExport
            ) {
                root_head.and_then(|h| h.committed_commit_id.clone())
            } else {
                None
            }
        })
        .unwrap_or_else(|| expected_candidate.clone());

    let target = match effect.op {
        WorkspaceEffectOp::Commit => format!("exec-{}", snapshot.execution_id),
        WorkspaceEffectOp::Park => format!("parked/{}", snapshot.execution_id),
        WorkspaceEffectOp::Promote => ctx
            .and_then(|c| c.landing_branch.clone())
            .unwrap_or_else(|| "<trunk>".to_owned()),
        WorkspaceEffectOp::ForgeExport => format!("kata/{}", snapshot.execution_id),
    };

    ensure_running_status(
        snapshot,
        format!("executing workspace_effect {}", stage_id.0),
        now_ms,
    );
    if let Some(st) = snapshot.stages.get_mut(&stage_id.0) {
        st.status = StageRunStatus::Running;
        st.attempt_ordinal = st.attempt_ordinal.saturating_add(1);
    }
    effects.push(StepEffect::ExecuteWorkspaceEffect {
        runtime_stage: stage_id.0.clone(),
        base_stage: stage_id.0.clone(),
        op: effect.op,
        label: effect.label,
        target,
        expected_candidate,
        delivered_commit,
        candidate_tree_id,
        pin,
    });
    Ok(true)
}

fn dispatch_plain_or_retry_attempt(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    stage_id: &StageId,
    reuse_last_prompt: bool,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    let checked = &program.stages[stage_id];
    let is_shell = is_shell_class(checked);

    let coord = stage_work_coordinate(program, stage_id)?;

    // Check if this stage belongs to a review loop and compute rollover/review context.
    let loop_idx = loop_index_for_participant(program, stage_id);
    let mut rollover_ctx = None;
    let mut review_ctx_data: Option<(u32, Option<serde_json::Value>, Option<String>)> = None;
    if let Some(idx) = loop_idx {
        let loop_cfg = &program.review_loops[idx];
        let ls = snapshot
            .loops
            .entry(idx)
            .or_insert_with(|| LoopRuntimeState {
                loop_index: idx,
                ..LoopRuntimeState::default()
            });
        let iter = ls.iteration;
        if iter >= 1 {
            rollover_ctx = rollover_context_for(loop_cfg, iter, ls.latest_feedback.as_deref());
            if let Some(ref rctx) = rollover_ctx
                && rctx.at_boundary
                && ls.rollover_persisted_gens.insert(rctx.generation)
            {
                effects.push(StepEffect::PersistMemoryWriteback {
                    writeback_id: SmolStr::new(format!("rollover-gen-{}", rctx.generation)),
                    stage_name: stage_id.0.clone(),
                    field: SmolStr::new("rollover_summary"),
                    kinds: vec![SmolStr::new("rollover")],
                    statuses: vec![SmolStr::new("active")],
                    max_objects: 1,
                    scope_tier: None,
                    payload: serde_json::json!({
                        "memory_key": rctx.memory_key,
                        "generation": rctx.generation,
                        "iterations_elapsed": rctx.iterations_elapsed,
                        "summary": rctx.summary,
                    }),
                    rollover_memory_key: Some(rctx.memory_key.clone()),
                });
            }
            review_ctx_data = Some((
                iter,
                ls.latest_worker_output.clone(),
                ls.latest_feedback.clone(),
            ));
        }
    }

    let rendered = if reuse_last_prompt
        && let Some(prev) = snapshot
            .stages
            .get(&stage_id.0)
            .and_then(|s| s.last_rendered_prompt.clone())
    {
        prev
    } else {
        let review_input = review_ctx_data
            .as_ref()
            .map(|(iter, prev_out, fb)| ReviewRenderInput {
                iteration: *iter,
                latest_worker_output: prev_out.as_ref(),
                latest_feedback: fb.as_deref(),
                rollover: rollover_ctx.as_ref(),
            });
        let tmpl_ctx = snapshot.template_contexts.get(&stage_id.0);
        match render_stage_payload(
            program,
            checked,
            snapshot,
            review_input.as_ref(),
            tmpl_ctx,
            is_shell,
        ) {
            Ok(text) => text,
            Err(err) => {
                fail_stage_permanently(program, snapshot, stage_id, err, now_ms, effects);
                return Ok(());
            }
        }
    };

    ensure_running_status(snapshot, format!("dispatched stage {}", stage_id.0), now_ms);

    let (runtime_stage, attempt_ordinal, iteration, panel_member, agent_label) = {
        let st = snapshot
            .stages
            .get_mut(&stage_id.0)
            .ok_or_else(|| format!("missing runtime state for stage {}", stage_id.0))?;
        st.status = StageRunStatus::Running;
        st.attempt_ordinal = st.attempt_ordinal.saturating_add(1);
        st.last_rendered_prompt = Some(rendered.clone());
        st.work_coordinate = Some(coord.clone());
        let label = effective_agent_label(checked, &st.panel_walk);
        (
            st.active_runtime_stage.clone(),
            st.attempt_ordinal,
            st.iteration,
            st.panel_walk.member,
            label,
        )
    };

    // Record member occurrence for review loop tracking.
    if let Some(idx) = loop_idx {
        let loop_cfg = &program.review_loops[idx];
        let body = loop_cfg.effective_body_stages();
        let member_pos = body
            .iter()
            .position(|b| b == stage_id)
            .unwrap_or(body.len());
        let member_u32 = u32::try_from(member_pos).unwrap_or(u32::MAX);
        if let Some(ls) = snapshot.loops.get_mut(&idx)
            && !ls
                .members
                .iter()
                .any(|m| m.iteration == iteration && m.member == member_u32)
        {
            ls.members.push(ExpansionMember {
                iteration,
                member: member_u32,
                stage: stage_id.0.to_string(),
                occurrence: format!(
                    "{}:{}:iter-{iteration}:member-{member_u32}",
                    snapshot.execution_id, stage_id.0
                ),
            });
        }
    }

    let cacheable = checked.is_content_cacheable();
    if is_shell {
        effects.push(StepEffect::DispatchCommand {
            runtime_stage,
            base_stage: stage_id.0.clone(),
            command: rendered,
            work_coordinate: coord,
            cacheable,
            produces_files: checked.produces_files.clone(),
            timeout_ms: checked.policies.timeout_ms,
            attempt_ordinal,
            iteration,
        });
    } else {
        effects.push(StepEffect::DispatchAgent {
            runtime_stage,
            base_stage: stage_id.0.clone(),
            agent_label,
            prompt: rendered,
            work_coordinate: coord,
            cacheable,
            output_schema: checked.policies.output_schema.clone(),
            produces_files: checked.produces_files.clone(),
            timeout_ms: checked.policies.timeout_ms,
            attempt_ordinal,
            iteration,
            panel_member_index: panel_member,
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_stage_completed(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    runtime_stage: &SmolStr,
    envelope: serde_json::Value,
    work_delta_artifact_id: Option<String>,
    observed_changed_files: &[SmolStr],
    enforce_output_closure: bool,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    // Check if this completion belongs to a static topology or dynamic fanout child!
    if let Some((parent_stage, child_key)) = find_topology_child(snapshot, runtime_stage) {
        return handle_topology_child_completed(
            program,
            snapshot,
            &parent_stage,
            &child_key,
            envelope,
            work_delta_artifact_id,
            observed_changed_files,
            now_ms,
            effects,
        );
    }

    let base_stage = resolve_base_stage(program, runtime_stage)?;
    let checked = &program.stages[&base_stage];

    // 1. Check `produces_files` declared output closure.
    if let Some(report) = check_stage_output_closure(checked, observed_changed_files)
        && !report.is_conforming()
    {
        if let Some(st) = snapshot.stages.get_mut(&base_stage.0) {
            st.undeclared_outputs.clone_from(&report.undeclared);
        }
        effects.push(StepEffect::RecordOutputClosureViolation {
            runtime_stage: runtime_stage.clone(),
            undeclared_paths: report.undeclared.clone(),
        });
        if enforce_output_closure {
            let reason = format!(
                "work_delta_out_of_scope: stage \"{}\" wrote undeclared file(s): {}",
                base_stage.0,
                report
                    .undeclared
                    .iter()
                    .map(SmolStr::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            fail_stage_permanently(program, snapshot, &base_stage, reason, now_ms, effects);
            return Ok(());
        }
    }

    // 2. Structured-output validation (`validate_agent_run_output_content`) + `validate_retries`.
    let validated_envelope = match validate_and_augment_stage_output(checked, &envelope) {
        Ok(aug) => aug,
        Err(val_err) => {
            // Charge budget & loop spend even for rejected validation attempts!
            charge_stage_and_loop(
                program,
                snapshot,
                &base_stage,
                runtime_stage.as_str(),
                &envelope,
                now_ms,
                effects,
            );
            if snapshot.walked_away {
                let reason = snapshot
                    .walk_away_reason
                    .clone()
                    .unwrap_or_else(|| "workflow walked away".to_owned());
                fail_stage_permanently(program, snapshot, &base_stage, reason, now_ms, effects);
                return Ok(());
            }

            let (next_attempt, iteration, orig_prompt, coord) = {
                let st = snapshot
                    .stages
                    .get_mut(&base_stage.0)
                    .ok_or_else(|| format!("missing stage {}", base_stage.0))?;
                if st.validate_attempt < checked.policies.validate_retries {
                    st.validate_attempt += 1;
                    let retry_name =
                        validate_retry_stage_name(&base_stage.0, st.iteration, st.validate_attempt);
                    st.active_runtime_stage = retry_name;
                    (
                        Some(st.validate_attempt),
                        st.iteration,
                        st.last_rendered_prompt
                            .clone()
                            .unwrap_or_else(|| checked.op.prompt_template.clone()),
                        st.work_coordinate
                            .clone()
                            .unwrap_or_else(|| "root".to_owned()),
                    )
                } else {
                    (None, st.iteration, String::new(), String::new())
                }
            };

            if let Some(_attempt) = next_attempt {
                let retry_prompt = match build_validation_retry_prompt(
                    &base_stage,
                    &orig_prompt,
                    checked.policies.validate_feedback_template.as_deref(),
                    &val_err,
                    is_shell_class(checked),
                ) {
                    Ok(p) => p,
                    Err(bound_err) => {
                        fail_stage_permanently(
                            program,
                            snapshot,
                            &base_stage,
                            bound_err,
                            now_ms,
                            effects,
                        );
                        return Ok(());
                    }
                };
                let (retry_runtime, attempt_ord, panel_member, agent_label) = {
                    let st = snapshot
                        .stages
                        .get_mut(&base_stage.0)
                        .expect("stage exists");
                    st.attempt_ordinal = st.attempt_ordinal.saturating_add(1);
                    st.last_rendered_prompt = Some(retry_prompt.clone());
                    let label = effective_agent_label(checked, &st.panel_walk);
                    (
                        st.active_runtime_stage.clone(),
                        st.attempt_ordinal,
                        st.panel_walk.member,
                        label,
                    )
                };
                if is_shell_class(checked) {
                    effects.push(StepEffect::DispatchCommand {
                        runtime_stage: retry_runtime,
                        base_stage: base_stage.0.clone(),
                        command: retry_prompt,
                        work_coordinate: coord,
                        cacheable: checked.is_content_cacheable(),
                        produces_files: checked.produces_files.clone(),
                        timeout_ms: checked.policies.timeout_ms,
                        attempt_ordinal: attempt_ord,
                        iteration,
                    });
                } else {
                    effects.push(StepEffect::DispatchAgent {
                        runtime_stage: retry_runtime,
                        base_stage: base_stage.0.clone(),
                        agent_label,
                        prompt: retry_prompt,
                        work_coordinate: coord,
                        cacheable: checked.is_content_cacheable(),
                        output_schema: checked.policies.output_schema.clone(),
                        produces_files: checked.produces_files.clone(),
                        timeout_ms: checked.policies.timeout_ms,
                        attempt_ordinal: attempt_ord,
                        iteration,
                        panel_member_index: panel_member,
                    });
                }
                return Ok(());
            }

            fail_stage_permanently(program, snapshot, &base_stage, val_err, now_ms, effects);
            return Ok(());
        }
    };

    // 3. Static `topology(..)` or `dynamic_fanout` root completion -> spawn children!
    if plans_static_topology(checked) {
        return start_static_topology_children(
            program,
            snapshot,
            &base_stage,
            validated_envelope,
            now_ms,
            effects,
        );
    }
    if plans_dynamic_fanout(checked) {
        return start_dynamic_fanout_children(
            program,
            snapshot,
            &base_stage,
            validated_envelope,
            now_ms,
            effects,
        );
    }

    // 4. `/work` delta apply gate when a delta artifact was produced.
    if let Some(delta_id) = work_delta_artifact_id {
        let coord = snapshot
            .stages
            .get(&base_stage.0)
            .and_then(|s| s.work_coordinate.clone())
            .unwrap_or_else(|| "root".to_owned());
        if let Some(st) = snapshot.stages.get_mut(&base_stage.0) {
            st.status = StageRunStatus::AwaitingWorkApply;
            st.pending_envelope = Some(validated_envelope);
        }
        snapshot
            .work_heads
            .entry(coord.clone())
            .or_insert_with(|| WorkHeadState {
                coordinate: coord.clone(),
                ..WorkHeadState::default()
            })
            .last_delta_artifact_id = Some(delta_id.clone());
        effects.push(StepEffect::ApplyWorkDelta {
            runtime_stage: runtime_stage.clone(),
            base_stage: base_stage.0.clone(),
            work_coordinate: coord,
            delta_artifact_id: delta_id,
            observed_changed_files: observed_changed_files.to_vec(),
        });
        return Ok(());
    }

    finalize_stage_completion(
        program,
        snapshot,
        &base_stage,
        runtime_stage,
        validated_envelope,
        now_ms,
        effects,
    )
}

fn handle_work_delta_applied(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    runtime_stage: &SmolStr,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    if let Some((parent_stage, child_key)) = find_topology_child(snapshot, runtime_stage) {
        if let Some(topo) = snapshot.topologies.get_mut(&parent_stage)
            && let Some(member) = topo.children.get_mut(&child_key)
        {
            member.status = StageRunStatus::Completed;
        }
        return maybe_settle_topology(program, snapshot, &parent_stage, now_ms, effects);
    }

    let base = resolve_base_stage(program, runtime_stage)?;
    let envelope = snapshot
        .stages
        .get_mut(&base.0)
        .and_then(|st| st.pending_envelope.take())
        .ok_or_else(|| format!("no pending envelope for work-delta stage \"{runtime_stage}\""))?;
    finalize_stage_completion(
        program,
        snapshot,
        &base,
        runtime_stage,
        envelope,
        now_ms,
        effects,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_work_fanin_merged(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    join_stage: &SmolStr,
    target_coordinate: &str,
    new_candidate_commit_id: Option<String>,
    new_tree_id: Option<String>,
    contested_paths: &[SmolStr],
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    let base = StageId(join_stage.clone());
    if !contested_paths.is_empty() {
        let joined = contested_paths
            .iter()
            .map(SmolStr::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let reason =
            format!("work_fanin_conflict: join's branches cannot merge — contested: {joined}");
        fail_stage_permanently(program, snapshot, &base, reason, now_ms, effects);
        return Ok(());
    }

    let head = snapshot
        .work_heads
        .entry(target_coordinate.to_owned())
        .or_insert_with(|| WorkHeadState {
            coordinate: target_coordinate.to_owned(),
            ..WorkHeadState::default()
        });
    if let Some(cid) = new_candidate_commit_id {
        head.candidate_commit_id = Some(cid);
    }
    if let Some(tid) = new_tree_id {
        head.tree_id = Some(tid);
    }
    head.apply_count = head.apply_count.saturating_add(1);

    // If this merge was for a topology / dynamic_fanout settlement, settle it!
    if let Some(topo) = snapshot.topologies.get_mut(join_stage) {
        topo.work_merged = true;
        return maybe_settle_topology(program, snapshot, join_stage, now_ms, effects);
    }

    let output = serde_json::json!({
        "join": {
            "stage": join_stage,
            "merged_coordinate": target_coordinate,
        }
    });
    finalize_stage_completion(
        program, snapshot, &base, join_stage, output, now_ms, effects,
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_stage_failed(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    runtime_stage: &SmolStr,
    error: String,
    provider_failure: Option<kata_types::effect::ProviderFailureClass>,
    offline_node_loss: bool,
    terminal_charge: Option<&serde_json::Value>,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    if let Some((parent_stage, child_key)) = find_topology_child(snapshot, runtime_stage) {
        let parent_id = StageId(parent_stage.clone());
        if let Some(charge) = terminal_charge {
            charge_stage_and_loop(
                program,
                snapshot,
                &parent_id,
                runtime_stage.as_str(),
                charge,
                now_ms,
                effects,
            );
            if snapshot.walked_away {
                if let Some(topo) = snapshot.topologies.get_mut(&parent_stage) {
                    if let Some(member) = topo.children.get_mut(&child_key) {
                        member.status = StageRunStatus::Failed;
                        member.error = Some(error);
                    }
                    topo.settled = true;
                }
                let reason = snapshot
                    .walk_away_reason
                    .clone()
                    .unwrap_or_else(|| "workflow walked away".to_owned());
                fail_stage_permanently(program, snapshot, &parent_id, reason, now_ms, effects);
                return Ok(());
            }
        }
        let required_failed = {
            let topo = snapshot
                .topologies
                .get_mut(&parent_stage)
                .ok_or_else(|| format!("missing topology \"{parent_stage}\""))?;
            if let Some(member) = topo.children.get_mut(&child_key) {
                member.status = StageRunStatus::Failed;
                member.error = Some(error.clone());
                member.required
            } else {
                false
            }
        };
        if required_failed {
            if let Some(topo) = snapshot.topologies.get_mut(&parent_stage) {
                topo.settled = true;
            }
            let reason = format!("required topology child \"{child_key}\" failed: {error}");
            fail_stage_permanently(program, snapshot, &parent_id, reason, now_ms, effects);
            return Ok(());
        }
        return maybe_settle_topology(program, snapshot, &parent_stage, now_ms, effects);
    }

    let base_stage = resolve_base_stage(program, runtime_stage)?;
    let checked = &program.stages[&base_stage];

    if let Some(charge) = terminal_charge {
        charge_stage_and_loop(
            program,
            snapshot,
            &base_stage,
            runtime_stage.as_str(),
            charge,
            now_ms,
            effects,
        );
        if snapshot.walked_away {
            let reason = snapshot
                .walk_away_reason
                .clone()
                .unwrap_or_else(|| "workflow walked away".to_owned());
            fail_stage_permanently(program, snapshot, &base_stage, reason, now_ms, effects);
            return Ok(());
        }
    }

    // Offline node loss is only auto-retried for offline non-agent shell capsules (ADR 0008).
    let allow_offline_loss = offline_node_loss && !is_agent_class(checked);

    let step = {
        let st = snapshot
            .stages
            .get_mut(&base_stage.0)
            .ok_or_else(|| format!("missing stage {}", base_stage.0))?;
        panel_walk_after_failure(
            &mut st.panel_walk,
            &checked.op.agent_panel,
            provider_failure,
            allow_offline_loss,
        )
    };

    match step {
        ChainStep::OfflineNodeLossRerun { .. } | ChainStep::PanelFallback { .. } => {
            dispatch_plain_or_retry_attempt(program, snapshot, &base_stage, true, now_ms, effects)?;
        }
        ChainStep::TransientRerun {
            rerun_index,
            delay_ms,
        } => {
            let wake_at_ms = now_ms.saturating_add(delay_ms);
            let timer_id = format!(
                "retry:{}:{}:transient-{}",
                snapshot.execution_id, base_stage.0, rerun_index
            );
            snapshot.timers.insert(
                timer_id.clone(),
                TimerRuntimeState {
                    timer_id: timer_id.clone(),
                    stage_name: base_stage.0.clone(),
                    kind: TimerKind::TransientRetryBackoff,
                    wake_at_ms,
                    fired: false,
                },
            );
            if let Some(st) = snapshot.stages.get_mut(&base_stage.0) {
                st.status = StageRunStatus::AwaitingTimer;
            }
            effects.push(StepEffect::ParkTimer {
                timer_id,
                stage_name: base_stage.0.clone(),
                kind: TimerKind::TransientRetryBackoff,
                wake_at_ms,
                reason: format!(
                    "transient provider failure retry #{} after {}ms backoff: {error}",
                    rerun_index + 1,
                    delay_ms
                ),
            });
        }
        ChainStep::Spent => {
            let walk = snapshot
                .stages
                .get(&base_stage.0)
                .map(|s| s.panel_walk.clone())
                .unwrap_or_default();
            let reason = format_failure_exhaustion_reason(&walk, provider_failure, &error);
            fail_stage_permanently(program, snapshot, &base_stage, reason, now_ms, effects);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_approval_decided(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    gate_id: &str,
    approved: bool,
    principal: &str,
    guidance: Option<String>,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    let gate = snapshot
        .approval_gates
        .get_mut(gate_id)
        .ok_or_else(|| format!("unknown approval gate \"{gate_id}\""))?;
    if gate.status != ApprovalGateStatus::Pending {
        return Err(format!(
            "approval gate \"{gate_id}\" already resolved ({:?})",
            gate.status
        ));
    }

    if approved && let Some(ref text) = guidance {
        validate_steering_guidance(text)?;
        snapshot.steering_seq = snapshot.steering_seq.saturating_add(1);
        let digest = steering_guidance_digest(text);
        let bytes = u64::try_from(text.len()).unwrap_or(u64::MAX);
        gate.guidance = Some(text.clone());
        gate.guidance_bytes = Some(bytes);
        gate.guidance_digest = Some(digest.clone());
        snapshot.steering_records.push(SteeringRecord {
            execution_id: snapshot.execution_id.clone(),
            seq: snapshot.steering_seq,
            kind: SteeringKind::ApprovalGuidance,
            assignment_id: Some(gate.assignment_id.clone()),
            guidance: text.clone(),
            guidance_bytes: bytes,
            guidance_digest: digest,
            principal: Some(principal.to_owned()),
            delivered_to_worker: None,
            recorded_at_ms: now_ms,
        });
    }

    gate.status = if approved {
        ApprovalGateStatus::Approved
    } else {
        ApprovalGateStatus::Rejected
    };
    gate.decided_at_ms = Some(now_ms);
    gate.decided_by = Some(principal.to_owned());
    let stage_name = SmolStr::new(&gate.stage_name);
    let assignment_id = gate.assignment_id.clone();

    // Check if this was a review-loop `on_max=escalate` gate (`<worker>#escalate-gate`).
    if let Some(worker_base) = assignment_id.strip_suffix("#escalate-gate")
        && let Some(loop_idx) = program
            .review_loops
            .iter()
            .position(|l| l.worker_stage.as_str() == worker_base)
    {
        let loop_cfg = &program.review_loops[loop_idx];
        let reviewer_id = StageId(loop_cfg.reviewer_stage.clone());
        if approved {
            let record = {
                let ls = snapshot
                    .loops
                    .get_mut(&loop_idx)
                    .ok_or_else(|| format!("missing loop state {loop_idx}"))?;
                ls.awaiting_escalation = false;
                let iterations = ls.iteration.saturating_add(1);
                let rec = build_loop_expansion_record(
                    program,
                    loop_cfg,
                    ls,
                    ExpansionResolution::Exhausted {
                        iterations,
                        on_max: ExpansionOnMax::Escalate,
                    },
                    None,
                );
                ls.resolved = Some(rec.clone());
                rec
            };
            effects.push(StepEffect::RecordExpansionOutcome {
                stage_name: loop_cfg.worker_stage.clone(),
                record,
            });
            // Mark any unrun body stages / reviewer_stage skipped so `advance_dag`
            // never dispatches them after escalation approval, and skip all branch
            // arms on `reviewer_stage` (matching `expansion.rs::apply_expansion_gate_parked`).
            for member in loop_cfg.effective_body_stages() {
                if let Some(st) = snapshot.stages.get_mut(&member.0)
                    && !st.status.is_terminal()
                {
                    st.status = StageRunStatus::Skipped;
                }
            }
            if let Some(st) = snapshot.stages.get_mut(&loop_cfg.reviewer_stage)
                && !st.status.is_terminal()
            {
                st.status = StageRunStatus::Skipped;
            }
            skip_all_branch_arms_for_condition(program, snapshot, &reviewer_id);
            restore_running_if_no_gates_pending(snapshot, now_ms);
        } else {
            let reason = format!("escalation gate {gate_id} rejected by {principal}");
            let record = {
                let ls = snapshot
                    .loops
                    .get_mut(&loop_idx)
                    .ok_or_else(|| format!("missing loop state {loop_idx}"))?;
                ls.awaiting_escalation = false;
                let iterations = ls.iteration.saturating_add(1);
                let rec = build_loop_expansion_record(
                    program,
                    loop_cfg,
                    ls,
                    ExpansionResolution::Exhausted {
                        iterations,
                        on_max: ExpansionOnMax::Fail,
                    },
                    None,
                );
                ls.resolved = Some(rec.clone());
                rec
            };
            effects.push(StepEffect::RecordExpansionOutcome {
                stage_name: loop_cfg.worker_stage.clone(),
                record,
            });
            fail_loop_and_cascade(program, snapshot, loop_idx, reason, now_ms, effects);
        }
        return Ok(());
    }

    let base = StageId(stage_name.clone());
    if approved {
        if let Some(st) = snapshot.stages.get_mut(&stage_name) {
            st.approval_granted = true;
            st.approval_guidance = guidance;
            if st.status == StageRunStatus::AwaitingApproval {
                st.status = StageRunStatus::Pending;
            }
        }
        restore_running_if_no_gates_pending(snapshot, now_ms);
    } else {
        fail_stage_permanently(
            program,
            snapshot,
            &base,
            format!("approval gate {gate_id} rejected by {principal}"),
            now_ms,
            effects,
        );
    }
    Ok(())
}

fn restore_running_if_no_gates_pending(snapshot: &mut DagSnapshot, now_ms: u64) {
    let any_gate_pending = snapshot
        .approval_gates
        .values()
        .any(|g| g.status == ApprovalGateStatus::Pending);
    if !any_gate_pending && snapshot.status == ExecutionLifecycleStatus::AwaitingApproval {
        let next = if snapshot.pause_requested {
            ExecutionLifecycleStatus::Paused
        } else {
            ExecutionLifecycleStatus::Running
        };
        record_transition(
            snapshot,
            next,
            Some("all approval gates resolved".to_owned()),
            None,
            now_ms,
        );
    }
}

fn start_static_topology_children(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    parent_stage: &StageId,
    root_output: serde_json::Value,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    // Charge root spend BEFORE spawning any child dispatches so a walk-away halt
    // fails the parent cleanly with zero leaked child dispatches.
    charge_stage_and_loop(
        program,
        snapshot,
        parent_stage,
        parent_stage.0.as_str(),
        &root_output,
        now_ms,
        effects,
    );
    if snapshot.walked_away {
        let reason = snapshot
            .walk_away_reason
            .clone()
            .unwrap_or_else(|| "workflow walked away".to_owned());
        fail_stage_permanently(program, snapshot, parent_stage, reason, now_ms, effects);
        return Ok(());
    }

    let checked = &program.stages[parent_stage];
    let parent_coord = stage_work_coordinate(program, parent_stage)?;

    let mut children = BTreeMap::new();
    for role in &checked.invocation_envelope.children {
        let child_stage = SmolStr::new(child_invocation_stage_name(
            parent_stage.0.as_str(),
            role.role.as_str(),
        ));
        children.insert(
            child_stage.clone(),
            TopologyMemberState {
                child_stage: child_stage.clone(),
                role: role.role.clone(),
                kind: role.kind,
                agent: role.agent.clone(),
                required: role.required,
                status: StageRunStatus::Running,
                output: None,
                error: None,
                owned_paths: Vec::new(),
                prompt: None,
            },
        );
        let child_coord = format!("{parent_coord}/topo:{}", child_stage);
        let agent_label = role.agent.clone().unwrap_or_else(|| {
            effective_agent_label(checked, &crate::stepper::state::PanelWalkState::default())
        });
        let prompt = format!(
            "Parent stage: {}\nInvocation role: {}\nRequired: {}\n\n{}",
            parent_stage.0, role.role, role.required, checked.op.prompt_template
        );
        if agent_label.as_str() == "shell" {
            effects.push(StepEffect::DispatchCommand {
                runtime_stage: child_stage,
                base_stage: parent_stage.0.clone(),
                command: prompt,
                work_coordinate: child_coord,
                cacheable: checked.is_content_cacheable(),
                produces_files: checked.produces_files.clone(),
                timeout_ms: checked.policies.timeout_ms,
                attempt_ordinal: 1,
                iteration: snapshot
                    .stages
                    .get(&parent_stage.0)
                    .map_or(0, |s| s.iteration),
            });
        } else {
            effects.push(StepEffect::DispatchAgent {
                runtime_stage: child_stage,
                base_stage: parent_stage.0.clone(),
                agent_label,
                prompt,
                work_coordinate: child_coord,
                cacheable: false,
                output_schema: None,
                produces_files: checked.produces_files.clone(),
                timeout_ms: checked.policies.timeout_ms,
                attempt_ordinal: 1,
                iteration: snapshot
                    .stages
                    .get(&parent_stage.0)
                    .map_or(0, |s| s.iteration),
                panel_member_index: 0,
            });
        }
    }

    snapshot.topologies.insert(
        parent_stage.0.clone(),
        TopologyRuntimeState {
            parent_stage: parent_stage.0.clone(),
            dynamic_fanout: false,
            root_output: Some(root_output),
            children,
            work_merged: false,
            quorum_unmet_reason: None,
            settled: false,
        },
    );
    if let Some(st) = snapshot.stages.get_mut(&parent_stage.0) {
        st.status = StageRunStatus::AwaitingFanout;
    }

    Ok(())
}

fn start_dynamic_fanout_children(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    parent_stage: &StageId,
    root_output: serde_json::Value,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    // Charge root spend BEFORE parsing/spawning child dispatches so a walk-away halt
    // fails the parent cleanly with zero leaked child dispatches (and root spend is
    // never double-charged when `maybe_settle_topology` settles).
    charge_stage_and_loop(
        program,
        snapshot,
        parent_stage,
        parent_stage.0.as_str(),
        &root_output,
        now_ms,
        effects,
    );
    if snapshot.walked_away {
        let reason = snapshot
            .walk_away_reason
            .clone()
            .unwrap_or_else(|| "workflow walked away".to_owned());
        fail_stage_permanently(program, snapshot, parent_stage, reason, now_ms, effects);
        return Ok(());
    }

    let checked = &program.stages[parent_stage];
    let requests = match parse_dynamic_child_requests(
        &checked.invocation_envelope,
        &parent_stage.0,
        &root_output,
    ) {
        Ok(reqs) => reqs,
        Err(reason) => {
            fail_stage_permanently(program, snapshot, parent_stage, reason, now_ms, effects);
            return Ok(());
        }
    };

    let parent_coord = stage_work_coordinate(program, parent_stage)?;

    let mut children = BTreeMap::new();
    for req in requests {
        let child_coord = format!("{parent_coord}/dyn:{}", req.child_stage);
        let child_stage = req.child_stage.clone();
        let agent = req.agent.clone();
        let prompt = req.prompt.clone();
        let owned = req.owned_paths.clone();
        children.insert(
            child_stage.clone(),
            TopologyMemberState {
                child_stage: child_stage.clone(),
                role: req.role,
                kind: req.kind,
                agent: Some(agent.clone()),
                required: req.required,
                status: StageRunStatus::Running,
                output: None,
                error: None,
                owned_paths: owned.clone(),
                prompt: Some(prompt.clone()),
            },
        );
        if agent.as_str() == "shell" {
            effects.push(StepEffect::DispatchCommand {
                runtime_stage: child_stage,
                base_stage: parent_stage.0.clone(),
                command: prompt,
                work_coordinate: child_coord,
                cacheable: false,
                produces_files: owned,
                timeout_ms: checked.policies.timeout_ms,
                attempt_ordinal: 1,
                iteration: 0,
            });
        } else {
            effects.push(StepEffect::DispatchAgent {
                runtime_stage: child_stage,
                base_stage: parent_stage.0.clone(),
                agent_label: agent,
                prompt,
                work_coordinate: child_coord,
                cacheable: false,
                output_schema: None,
                produces_files: owned,
                timeout_ms: checked.policies.timeout_ms,
                attempt_ordinal: 1,
                iteration: 0,
                panel_member_index: 0,
            });
        }
    }

    let empty_fanout = children.is_empty();
    snapshot.topologies.insert(
        parent_stage.0.clone(),
        TopologyRuntimeState {
            parent_stage: parent_stage.0.clone(),
            dynamic_fanout: true,
            root_output: Some(root_output),
            children,
            work_merged: false,
            quorum_unmet_reason: None,
            settled: false,
        },
    );
    if let Some(st) = snapshot.stages.get_mut(&parent_stage.0) {
        st.status = StageRunStatus::AwaitingFanout;
    }

    if empty_fanout {
        return maybe_settle_topology(program, snapshot, &parent_stage.0, now_ms, effects);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_topology_child_completed(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    parent_stage: &SmolStr,
    child_key: &SmolStr,
    envelope: serde_json::Value,
    work_delta_artifact_id: Option<String>,
    observed_changed_files: &[SmolStr],
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    let parent_id = StageId(parent_stage.clone());
    charge_stage_and_loop(
        program,
        snapshot,
        &parent_id,
        child_key.as_str(),
        &envelope,
        now_ms,
        effects,
    );
    if snapshot.walked_away {
        if let Some(topo) = snapshot.topologies.get_mut(parent_stage) {
            if let Some(member) = topo.children.get_mut(child_key) {
                member.output = Some(envelope);
                member.status = StageRunStatus::Completed;
            }
            topo.settled = true;
        }
        let reason = snapshot
            .walk_away_reason
            .clone()
            .unwrap_or_else(|| "workflow walked away".to_owned());
        fail_stage_permanently(program, snapshot, &parent_id, reason, now_ms, effects);
        return Ok(());
    }

    // Enforce `mutation_policy = owned_paths` fail-closed on observed changed files!
    // Matches `crates/workflow/src/runner/expansion.rs::owned_path_mutation_scope`:
    // children with their own declared `owned_paths` are constrained to their own scope;
    // children without `owned_paths` (e.g., Reviewer/Coordinator or static children) are
    // constrained to the union of all children's declared `owned_paths` (rejecting ALL
    // mutations when that union is empty). Any violation fails the parent unconditionally
    // before any `ApplyWorkDelta` or merge, regardless of `member.required`.
    let parent_checked = &program.stages[&parent_id];
    if matches!(
        parent_checked.invocation_envelope.mutation_policy,
        Some(MutationPolicy::OwnedPaths)
    ) && !observed_changed_files.is_empty()
    {
        let owned_violation = snapshot.topologies.get(parent_stage).and_then(|topo| {
            let member = topo.children.get(child_key)?;
            let violations = if member.owned_paths.is_empty() {
                let owned_union: Vec<SmolStr> = topo
                    .children
                    .values()
                    .flat_map(|c| c.owned_paths.iter().cloned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                check_owned_path_mutation_scope(&owned_union, observed_changed_files)
            } else {
                check_owned_path_mutation_scope(&member.owned_paths, observed_changed_files)
            };
            (!violations.is_empty()).then_some(violations)
        });
        if let Some(violations) = owned_violation {
            let joined = violations
                .iter()
                .map(SmolStr::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            let reason = format!(
                "owned_path_violation: topology child \"{child_key}\" modified path(s) outside \
                 declared owned_paths: {joined}"
            );
            if let Some(topo) = snapshot.topologies.get_mut(parent_stage) {
                if let Some(member) = topo.children.get_mut(child_key) {
                    member.status = StageRunStatus::Failed;
                    member.error = Some(reason.clone());
                }
                topo.settled = true;
            }
            fail_stage_permanently(program, snapshot, &parent_id, reason, now_ms, effects);
            return Ok(());
        }
    }

    let (dynamic_fanout, parent_coord) = {
        let topo = snapshot
            .topologies
            .get_mut(parent_stage)
            .ok_or_else(|| format!("missing topology \"{parent_stage}\""))?;
        let member = topo
            .children
            .get_mut(child_key)
            .ok_or_else(|| format!("missing topology child \"{child_key}\""))?;
        member.output = Some(envelope);
        if work_delta_artifact_id.is_some() {
            member.status = StageRunStatus::AwaitingWorkApply;
        } else {
            member.status = StageRunStatus::Completed;
        }
        let pc = stage_work_coordinate(program, &parent_id)?;
        (topo.dynamic_fanout, pc)
    };

    if let Some(delta_id) = work_delta_artifact_id {
        let prefix = if dynamic_fanout { "dyn" } else { "topo" };
        let child_coord = format!("{parent_coord}/{prefix}:{child_key}");
        snapshot
            .work_heads
            .entry(child_coord.clone())
            .or_insert_with(|| WorkHeadState {
                coordinate: child_coord.clone(),
                ..WorkHeadState::default()
            })
            .last_delta_artifact_id = Some(delta_id.clone());
        effects.push(StepEffect::ApplyWorkDelta {
            runtime_stage: child_key.clone(),
            base_stage: parent_stage.clone(),
            work_coordinate: child_coord,
            delta_artifact_id: delta_id,
            observed_changed_files: observed_changed_files.to_vec(),
        });
        return Ok(());
    }

    maybe_settle_topology(program, snapshot, parent_stage, now_ms, effects)
}

fn maybe_settle_topology(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    parent_stage: &SmolStr,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    let parent_id = StageId(parent_stage.clone());
    let checked = &program.stages[&parent_id];
    let is_loop_gate = loop_index_for_reviewer(program, &parent_id).is_some();

    let (all_terminal, work_merged, dynamic_fanout, child_keys) = {
        let Some(topo) = snapshot.topologies.get(parent_stage) else {
            return Ok(());
        };
        if topo.settled {
            return Ok(());
        }
        let all_term = topo.children.values().all(|c| c.status.is_terminal());
        let keys: Vec<SmolStr> = topo.children.keys().cloned().collect();
        (all_term, topo.work_merged, topo.dynamic_fanout, keys)
    };

    if !all_terminal {
        return Ok(());
    }

    // Check if any children produced `/work` deltas requiring a fan-in merge first.
    if !work_merged {
        let parent_coord = stage_work_coordinate(program, &parent_id)?;
        let prefix = if dynamic_fanout { "dyn" } else { "topo" };
        let branch_coords: Vec<String> = child_keys
            .iter()
            .map(|ck| format!("{parent_coord}/{prefix}:{ck}"))
            .filter(|coord| {
                snapshot
                    .work_heads
                    .get(coord)
                    .is_some_and(|h| h.apply_count > 0)
            })
            .collect();
        if !branch_coords.is_empty() {
            if let Some(st) = snapshot.stages.get_mut(parent_stage) {
                st.status = StageRunStatus::AwaitingWorkMerge;
            }
            effects.push(StepEffect::MergeWorkFanIn {
                join_stage: parent_stage.clone(),
                target_coordinate: parent_coord,
                branch_coordinates: branch_coords,
            });
            return Ok(());
        }
    }

    let quorum = checked.invocation_envelope.review_quorum.as_ref();
    let outcome = {
        let topo = snapshot.topologies.get(parent_stage).expect("topo exists");
        settle_topology_outcome(topo, quorum, is_loop_gate)
    };

    match outcome {
        Err(reason) => {
            if let Some(topo) = snapshot.topologies.get_mut(parent_stage) {
                topo.settled = true;
            }
            fail_stage_permanently(program, snapshot, &parent_id, reason, now_ms, effects);
            Ok(())
        }
        Ok(quorum_unmet) => {
            let mut merged_output = serde_json::Map::new();
            let mut children_map = serde_json::Map::new();
            if let Some(topo) = snapshot.topologies.get_mut(parent_stage) {
                topo.settled = true;
                topo.quorum_unmet_reason.clone_from(&quorum_unmet);
                if let Some(ref root_out) = topo.root_output {
                    if let Some(obj) = root_out.as_object() {
                        for (k, v) in obj {
                            merged_output.insert(k.clone(), v.clone());
                        }
                    }
                    merged_output.insert("root".to_owned(), root_out.clone());
                }
                for (ck, member) in &topo.children {
                    children_map.insert(
                        ck.to_string(),
                        serde_json::json!({
                            "role": member.role,
                            "status": member.status,
                            "output": member.output,
                            "error": member.error,
                        }),
                    );
                }
            }
            merged_output.insert(
                "children".to_owned(),
                serde_json::Value::Object(children_map),
            );
            if let Some(ref q_reason) = quorum_unmet {
                merged_output.insert(
                    "quorum_unmet".to_owned(),
                    serde_json::Value::String(q_reason.clone()),
                );
            }
            let record = ExpansionRecord {
                operation: format!("topology:{parent_stage}"),
                path: format!("#op/topo:{parent_stage}"),
                stage: parent_stage.to_string(),
                resolution: ExpansionResolution::Settled,
                members: Vec::new(),
                verdicts: Vec::new(),
                quorum_unmet: quorum_unmet.clone(),
            };
            effects.push(StepEffect::RecordExpansionOutcome {
                stage_name: parent_stage.clone(),
                record,
            });
            // Root and child spend were already charged on root/child completion.
            finalize_stage_completion_with_charge(
                program,
                snapshot,
                &parent_id,
                parent_stage,
                serde_json::Value::Object(merged_output),
                now_ms,
                effects,
                false,
            )
        }
    }
}

fn find_topology_child(
    snapshot: &DagSnapshot,
    runtime_stage: &SmolStr,
) -> Option<(SmolStr, SmolStr)> {
    for (parent, topo) in &snapshot.topologies {
        if !topo.settled && topo.children.contains_key(runtime_stage) {
            return Some((parent.clone(), runtime_stage.clone()));
        }
    }
    None
}

fn finalize_stage_completion(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    base_stage: &StageId,
    runtime_stage: &SmolStr,
    envelope: serde_json::Value,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    finalize_stage_completion_with_charge(
        program,
        snapshot,
        base_stage,
        runtime_stage,
        envelope,
        now_ms,
        effects,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_stage_completion_with_charge(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    base_stage: &StageId,
    runtime_stage: &SmolStr,
    envelope: serde_json::Value,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
    charge_spend: bool,
) -> Result<(), String> {
    if let Some(st) = snapshot.stages.get_mut(&base_stage.0) {
        st.status = StageRunStatus::Completed;
        st.output = Some(envelope.clone());
        st.pending_envelope = None;
    }
    snapshot
        .outputs
        .insert(base_stage.0.clone(), envelope.clone());

    // 1. Record validation criteria evidence when this stage is a declared proof stage.
    if program.stage_records_validation_evidence(runtime_stage.as_str())
        && let Some(report) = extract_validation_evidence(runtime_stage.as_str(), &envelope)
    {
        snapshot.validation_reports.push(report);
    }

    // 2. Emit `PersistMemoryWriteback` for any matching declared memory writebacks.
    for wb in &program.memory_writebacks.writebacks {
        if wb.stage.is_none() || wb.stage.as_ref() == Some(base_stage) {
            let payload = envelope
                .get("parsed")
                .and_then(|p| p.get(wb.field.as_str()))
                .or_else(|| envelope.get(wb.field.as_str()))
                .cloned();
            if let Some(payload) = payload {
                effects.push(StepEffect::PersistMemoryWriteback {
                    writeback_id: wb.id.clone(),
                    stage_name: base_stage.0.clone(),
                    field: wb.field.clone(),
                    kinds: wb.kinds.clone(),
                    statuses: wb.statuses.clone(),
                    max_objects: wb.max_objects,
                    scope_tier: wb.scope_tier.clone(),
                    payload,
                    rollover_memory_key: None,
                });
            }
        }
    }

    // 3. Charge workflow/stage cost budgets & bounds + loop spend.
    if charge_spend {
        charge_stage_and_loop(
            program,
            snapshot,
            base_stage,
            runtime_stage.as_str(),
            &envelope,
            now_ms,
            effects,
        );
    }

    // 4. Review loop progression if this stage participates in a `review_loops` entry!
    if let Some(loop_idx) = loop_index_for_participant(program, base_stage) {
        return advance_review_loop_on_member_completion(
            program, snapshot, loop_idx, base_stage, &envelope, now_ms, effects,
        );
    }

    // 5. Branch route selection (`branch_routes`) if this stage is a branch condition.
    if !snapshot.walked_away {
        apply_branch_routes_for_stage(program, snapshot, base_stage, &envelope, effects)?;
    }

    Ok(())
}

fn charge_stage_and_loop(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    base_stage: &StageId,
    runtime_stage: &str,
    charge_envelope: &serde_json::Value,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) {
    // Charge workflow/stage budgets and walk-away bounds.
    let (mut budget_effects, trip) = record_stage_charge(
        program,
        &mut snapshot.budget,
        base_stage,
        runtime_stage,
        charge_envelope,
        snapshot.started_at_ms,
        now_ms,
    );
    effects.append(&mut budget_effects);
    if let Some(trip) = trip {
        snapshot.walked_away = true;
        snapshot.walk_away_reason = Some(trip.reason.clone());
        snapshot.error = Some(trip.reason);
    }

    // Charge enclosing review loop spend if applicable.
    if let Some(loop_idx) = loop_index_for_participant(program, base_stage) {
        let ls = snapshot
            .loops
            .entry(loop_idx)
            .or_insert_with(|| LoopRuntimeState {
                loop_index: loop_idx,
                ..LoopRuntimeState::default()
            });
        ls.spend.charge(runtime_stage, charge_envelope);
    }
}

fn advance_review_loop_on_member_completion(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    loop_idx: usize,
    base_stage: &StageId,
    envelope: &serde_json::Value,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    let loop_cfg = &program.review_loops[loop_idx];

    // Capture worker output when worker_stage finishes.
    if base_stage.0 == loop_cfg.worker_stage
        && let Some(ls) = snapshot.loops.get_mut(&loop_idx)
    {
        ls.latest_worker_output = Some(envelope.clone());
    }

    // Check per-loop bounds (Time / Cost / Tokens — fail-closed on unknown cost/tokens)
    // and workflow walk-away latch after EVERY member completion!
    let bound_trip = snapshot.loops.get(&loop_idx).and_then(|ls| {
        loop_bounds_trip(
            &loop_cfg.bounds,
            &ls.spend.to_ir(),
            ls.started_at_ms,
            now_ms,
        )
    });

    if base_stage.0 != loop_cfg.reviewer_stage {
        if let Some(reason) = bound_trip.or_else(|| {
            snapshot
                .walked_away
                .then(|| snapshot.walk_away_reason.clone().unwrap_or_default())
        }) {
            return resolve_loop_exhaustion(program, snapshot, loop_idx, reason, now_ms, effects);
        }
        return Ok(());
    }

    // Reviewer gate completed! Check quorum_unmet from gate topology (if any).
    let quorum_unmet = snapshot
        .topologies
        .get(&loop_cfg.reviewer_stage)
        .and_then(|t| t.quorum_unmet_reason.clone());

    let (tag, action, feedback) =
        match classify_loop_verdict(loop_cfg, envelope, quorum_unmet.as_deref()) {
            Ok(v) => v,
            Err(err) => {
                fail_stage_permanently(program, snapshot, base_stage, err, now_ms, effects);
                return Ok(());
            }
        };

    let iteration = {
        let ls = snapshot
            .loops
            .entry(loop_idx)
            .or_insert_with(|| LoopRuntimeState {
                loop_index: loop_idx,
                ..LoopRuntimeState::default()
            });
        ls.latest_feedback.clone_from(&feedback);
        ls.verdicts.push(ExpansionVerdict {
            iteration: ls.iteration,
            verdict: tag,
            feedback: feedback.clone(),
            quorum_unmet: quorum_unmet.clone(),
        });
        ls.iteration
    };

    match action {
        LoopVerdictAction::Approve => {
            let record = {
                let ls = snapshot.loops.get_mut(&loop_idx).expect("loop exists");
                let rec = build_loop_expansion_record(
                    program,
                    loop_cfg,
                    ls,
                    ExpansionResolution::Approved { iteration },
                    None,
                );
                ls.resolved = Some(rec.clone());
                rec
            };
            effects.push(StepEffect::RecordExpansionOutcome {
                stage_name: loop_cfg.worker_stage.clone(),
                record,
            });
            apply_branch_routes_for_stage(program, snapshot, base_stage, envelope, effects)?;
            Ok(())
        }
        LoopVerdictAction::Block => {
            let record = {
                let ls = snapshot.loops.get_mut(&loop_idx).expect("loop exists");
                let rec = build_loop_expansion_record(
                    program,
                    loop_cfg,
                    ls,
                    ExpansionResolution::Blocked { iteration },
                    None,
                );
                ls.resolved = Some(rec.clone());
                rec
            };
            effects.push(StepEffect::RecordExpansionOutcome {
                stage_name: loop_cfg.worker_stage.clone(),
                record,
            });
            let reason = feedback.unwrap_or_else(|| {
                format!(
                    "review loop on \"{}\" blocked by reviewer \"{}\"",
                    loop_cfg.worker_stage, loop_cfg.reviewer_stage
                )
            });
            fail_stage_permanently(program, snapshot, base_stage, reason, now_ms, effects);
            Ok(())
        }
        LoopVerdictAction::Refine => {
            // If loop bounds tripped, walk-away triggered, or max_iterations reached -> on_max!
            if let Some(reason) = bound_trip {
                return resolve_loop_exhaustion(
                    program, snapshot, loop_idx, reason, now_ms, effects,
                );
            }
            if snapshot.walked_away {
                let reason = snapshot
                    .walk_away_reason
                    .clone()
                    .unwrap_or_else(|| "workflow walked away".to_owned());
                return resolve_loop_exhaustion(
                    program, snapshot, loop_idx, reason, now_ms, effects,
                );
            }
            let next_iter = iteration.saturating_add(1);
            if next_iter >= loop_cfg.max_iterations {
                let reason = feedback.unwrap_or_else(|| {
                    format!(
                        "review loop on \"{}\" exhausted max_iterations={}",
                        loop_cfg.worker_stage, loop_cfg.max_iterations
                    )
                });
                return resolve_loop_exhaustion(
                    program, snapshot, loop_idx, reason, now_ms, effects,
                );
            }

            // Advance to next iteration: reset body stages + reviewer stage to Pending!
            if let Some(ls) = snapshot.loops.get_mut(&loop_idx) {
                ls.iteration = next_iter;
                ls.body_cursor = 0;
            }
            // Clear any settled topology state on loop members so they can re-run.
            snapshot.topologies.remove(&loop_cfg.reviewer_stage);
            for member in loop_cfg.effective_body_stages() {
                snapshot.topologies.remove(&member.0);
                reset_stage_for_loop_iteration(snapshot, &member.0, next_iter);
            }
            reset_stage_for_loop_iteration(snapshot, &loop_cfg.reviewer_stage, next_iter);
            Ok(())
        }
    }
}

fn reset_stage_for_loop_iteration(snapshot: &mut DagSnapshot, stage_id: &SmolStr, next_iter: u32) {
    if let Some(st) = snapshot.stages.get_mut(stage_id) {
        st.status = StageRunStatus::Pending;
        st.iteration = next_iter;
        st.active_runtime_stage = iteration_stage_name(stage_id, next_iter);
        st.validate_attempt = 0;
        st.panel_walk = crate::stepper::state::PanelWalkState::default();
        st.pending_envelope = None;
        st.approval_granted = false;
        st.approval_gate_id = None;
        st.approval_guidance = None;
    }
}

fn resolve_loop_exhaustion(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    loop_idx: usize,
    reason: String,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    let loop_cfg = &program.review_loops[loop_idx];
    let iterations = snapshot
        .loops
        .get(&loop_idx)
        .map_or(1, |ls| ls.iteration.saturating_add(1));

    match loop_cfg.on_max {
        OnMaxAction::Accept => {
            let record = {
                let ls = snapshot.loops.get_mut(&loop_idx).expect("loop exists");
                let rec = build_loop_expansion_record(
                    program,
                    loop_cfg,
                    ls,
                    ExpansionResolution::Exhausted {
                        iterations,
                        on_max: to_expansion_on_max(OnMaxAction::Accept),
                    },
                    None,
                );
                ls.resolved = Some(rec.clone());
                rec
            };
            let unjudged = record.is_unjudged_accept_exhaustion();
            effects.push(StepEffect::RecordExpansionOutcome {
                stage_name: loop_cfg.worker_stage.clone(),
                record,
            });
            // Skip any remaining loop members (e.g., reviewer if bound tripped mid-iteration).
            for member in loop_cfg.effective_body_stages() {
                if let Some(st) = snapshot.stages.get_mut(&member.0)
                    && !st.status.is_terminal()
                {
                    st.status = StageRunStatus::Skipped;
                }
            }
            if let Some(st) = snapshot.stages.get_mut(&loop_cfg.reviewer_stage)
                && !st.status.is_terminal()
            {
                st.status = StageRunStatus::Skipped;
            }

            // Unjudged accept exhaustion skips all branch route arms on the reviewer gate
            // AND any downstream stage depending on the unrun/skipped reviewer_stage!
            let reviewer_id = StageId(loop_cfg.reviewer_stage.clone());
            if unjudged {
                skip_all_branch_arms_for_condition(program, snapshot, &reviewer_id);
                skip_stages_depending_on(program, snapshot, &reviewer_id);
            } else if let Some(rev_out) = snapshot.outputs.get(&loop_cfg.reviewer_stage).cloned() {
                route_accepted_exhaustion(program, snapshot, loop_idx, &rev_out, effects)?;
            }
            Ok(())
        }
        OnMaxAction::Fail => {
            let record = {
                let ls = snapshot.loops.get_mut(&loop_idx).expect("loop exists");
                let rec = build_loop_expansion_record(
                    program,
                    loop_cfg,
                    ls,
                    ExpansionResolution::Exhausted {
                        iterations,
                        on_max: to_expansion_on_max(OnMaxAction::Fail),
                    },
                    None,
                );
                ls.resolved = Some(rec.clone());
                rec
            };
            effects.push(StepEffect::RecordExpansionOutcome {
                stage_name: loop_cfg.worker_stage.clone(),
                record,
            });
            fail_loop_and_cascade(program, snapshot, loop_idx, reason, now_ms, effects);
            Ok(())
        }
        OnMaxAction::Escalate => {
            let runtime_stage = SmolStr::new(format!("{}#escalate-gate", loop_cfg.worker_stage));
            let gate_id = format!("gate:{}:{}", snapshot.execution_id, runtime_stage);
            let sticky_since = snapshot
                .approval_gates
                .get(&gate_id)
                .and_then(|g| g.awaiting_since_ms)
                .unwrap_or(now_ms);
            if let Some(ls) = snapshot.loops.get_mut(&loop_idx) {
                ls.awaiting_escalation = true;
                ls.escalation_reason = Some(reason.clone());
            }
            snapshot.approval_gates.insert(
                gate_id.clone(),
                ApprovalGateState {
                    gate_id: gate_id.clone(),
                    execution_id: snapshot.execution_id.clone(),
                    assignment_id: runtime_stage.to_string(),
                    stage_name: loop_cfg.worker_stage.to_string(),
                    reason: reason.clone(),
                    status: ApprovalGateStatus::Pending,
                    awaiting_since_ms: Some(sticky_since),
                    decided_at_ms: None,
                    decided_by: None,
                    guidance: None,
                    guidance_bytes: None,
                    guidance_digest: None,
                },
            );
            record_transition(
                snapshot,
                ExecutionLifecycleStatus::AwaitingApproval,
                Some(format!("parked loop escalation gate {gate_id}")),
                None,
                now_ms,
            );
            effects.push(StepEffect::ParkApprovalGate {
                gate_id,
                stage_name: loop_cfg.worker_stage.clone(),
                runtime_stage,
                reason,
                awaiting_since_ms: sticky_since,
                kind: "loop_escalate".to_owned(),
            });
            Ok(())
        }
    }
}

fn skip_all_branch_arms_for_condition(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    condition_stage: &StageId,
) {
    for route in &program.branch_routes {
        if route.condition_stage == *condition_stage {
            for arm in &route.arms {
                for target in &arm.targets {
                    if let Some(st) = snapshot.stages.get_mut(&target.0)
                        && st.status == StageRunStatus::Pending
                    {
                        st.status = StageRunStatus::Skipped;
                    }
                }
            }
        }
    }
}

fn skip_stages_depending_on(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    anchor: &StageId,
) {
    let stage_ids: Vec<StageId> = program.stages.keys().cloned().collect();
    for sid in stage_ids {
        if sid == *anchor {
            continue;
        }
        if program.dependency_closure(&sid).contains(anchor)
            && let Some(st) = snapshot.stages.get_mut(&sid.0)
            && st.status == StageRunStatus::Pending
        {
            st.status = StageRunStatus::Skipped;
        }
    }
}

/// Route an accepted loop exhaustion (`OnMaxAction::Accept` when `!unjudged`),
/// matching `crates/workflow/src/runner/expansion.rs::route_accepted_exhaustion`:
/// when the last gate verdict had `quorum_unmet`, rewrite `parsed[verdict_field]`
/// to the loop's refine tag before resolving matching `branch_routes` (and skip
/// routes reading any other field).
fn route_accepted_exhaustion(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    loop_idx: usize,
    report: &serde_json::Value,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    let loop_cfg = &program.review_loops[loop_idx];
    let reviewer_id = StageId(loop_cfg.reviewer_stage.clone());
    let quorum_unmet = snapshot
        .loops
        .get(&loop_idx)
        .and_then(|ls| ls.verdicts.last())
        .is_some_and(|v| v.quorum_unmet.is_some());
    if !quorum_unmet {
        return apply_branch_routes_for_stage(program, snapshot, &reviewer_id, report, effects);
    }

    let gate_cfg = loop_cfg.effective_gate_verdict();
    let refine_tag = gate_cfg.refine.first().ok_or_else(|| {
        format!(
            "loop gate {:?}'s verdict vocabulary names no refine tag",
            loop_cfg.reviewer_stage
        )
    })?;
    let mut refined = report.clone();
    if !refined.is_object() {
        refined = serde_json::json!({});
    }
    if !refined
        .get("parsed")
        .is_some_and(serde_json::Value::is_object)
    {
        refined["parsed"] = serde_json::json!({});
    }
    refined["parsed"]
        .as_object_mut()
        .expect("parsed object just ensured")
        .insert(
            gate_cfg.verdict_field.to_string(),
            serde_json::Value::String(refine_tag.to_string()),
        );

    for (route_idx, route) in program.branch_routes.iter().enumerate() {
        if route.condition_stage != reviewer_id {
            continue;
        }
        if route.verdict_field == gate_cfg.verdict_field {
            let decision = select_decision(route, &refined).map_err(|refusal| {
                format!(
                    "{}: {}",
                    refusal.reason_code(),
                    refusal.describe(&route.condition_stage)
                )
            })?;
            let cond_occ = format!("{}:{}", snapshot.execution_id, reviewer_id.0);
            let record = SelectRecord::new(route, cond_occ, &decision);
            snapshot.select_records.insert(route_idx, record.clone());
            effects.push(StepEffect::RecordSelectDecision {
                route_index: route_idx,
                record,
            });
            for not_taken in decision.not_taken_targets() {
                if let Some(st) = snapshot.stages.get_mut(&not_taken.0)
                    && st.status == StageRunStatus::Pending
                {
                    st.status = StageRunStatus::Skipped;
                }
            }
        } else {
            for arm in &route.arms {
                for target in &arm.targets {
                    if let Some(st) = snapshot.stages.get_mut(&target.0)
                        && st.status == StageRunStatus::Pending
                    {
                        st.status = StageRunStatus::Skipped;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Fail both `worker_stage` and `reviewer_stage` of a failed/rejected loop,
/// skip any unrun body stages and branch arms on `reviewer_stage`, and cascade
/// `skip_unreachable_dependents` so downstream stages never run and closeout
/// always terminates cleanly.
fn fail_loop_and_cascade(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    loop_idx: usize,
    reason: String,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) {
    let loop_cfg = &program.review_loops[loop_idx];
    let worker_id = StageId(loop_cfg.worker_stage.clone());
    let reviewer_id = StageId(loop_cfg.reviewer_stage.clone());
    for member in loop_cfg.effective_body_stages() {
        if member != worker_id
            && let Some(st) = snapshot.stages.get_mut(&member.0)
            && !st.status.is_terminal()
        {
            st.status = StageRunStatus::Skipped;
        }
    }
    if let Some(st) = snapshot.stages.get_mut(&reviewer_id.0) {
        st.status = StageRunStatus::Failed;
        st.error = Some(reason.clone());
    }
    skip_all_branch_arms_for_condition(program, snapshot, &reviewer_id);
    fail_stage_permanently(program, snapshot, &worker_id, reason, now_ms, effects);
}

fn apply_branch_routes_for_stage(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    stage_id: &StageId,
    envelope: &serde_json::Value,
    effects: &mut Vec<StepEffect>,
) -> Result<(), String> {
    for (route_idx, route) in program.branch_routes.iter().enumerate() {
        if route.condition_stage != *stage_id {
            continue;
        }
        let decision = select_decision(route, envelope).map_err(|refusal| {
            format!(
                "{}: {}",
                refusal.reason_code(),
                refusal.describe(&route.condition_stage)
            )
        })?;
        let cond_occ = format!("{}:{}", snapshot.execution_id, stage_id.0);
        let record = SelectRecord::new(route, cond_occ, &decision);
        snapshot.select_records.insert(route_idx, record.clone());
        effects.push(StepEffect::RecordSelectDecision {
            route_index: route_idx,
            record,
        });
        for not_taken in decision.not_taken_targets() {
            if let Some(st) = snapshot.stages.get_mut(&not_taken.0)
                && st.status == StageRunStatus::Pending
            {
                st.status = StageRunStatus::Skipped;
            }
        }
    }
    Ok(())
}

fn fail_stage_permanently(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    stage_id: &StageId,
    reason: String,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) {
    if let Some(st) = snapshot.stages.get_mut(&stage_id.0) {
        st.status = StageRunStatus::Failed;
        st.error = Some(reason.clone());
    }
    if snapshot.error.is_none() {
        snapshot.error = Some(reason.clone());
    }
    cancel_active_subworkflows(snapshot, &reason, effects);
    skip_unreachable_dependents(program, snapshot);
    let _ = now_ms;
}

fn cancel_active_subworkflows(
    snapshot: &mut DagSnapshot,
    reason: &str,
    effects: &mut Vec<StepEffect>,
) {
    let mut ids = Vec::new();
    for sub in snapshot.subworkflows.values_mut() {
        if !sub.status.is_terminal()
            && let Some(ref cid) = sub.child_execution_id
        {
            ids.push(cid.clone());
            sub.status = ExecutionLifecycleStatus::Cancelled;
        }
    }
    if !ids.is_empty() {
        effects.push(StepEffect::CancelChildExecutions {
            child_execution_ids: ids,
            reason: reason.to_owned(),
        });
    }
}

fn check_closeout(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) {
    if snapshot.status.is_terminal() {
        return;
    }
    if snapshot.loops.values().any(|l| l.awaiting_escalation) {
        return;
    }
    if !snapshot.stages.values().all(|s| s.status.is_terminal()) {
        return;
    }

    let any_failed = snapshot
        .stages
        .values()
        .any(|s| s.status == StageRunStatus::Failed);
    let terminal_status = if snapshot.cancel_requested {
        ExecutionLifecycleStatus::Cancelled
    } else if any_failed || snapshot.walked_away {
        ExecutionLifecycleStatus::Failed
    } else {
        ExecutionLifecycleStatus::Completed
    };

    let reason = if terminal_status == ExecutionLifecycleStatus::Completed {
        None
    } else {
        snapshot
            .error
            .clone()
            .or_else(|| snapshot.stages.values().find_map(|s| s.error.clone()))
    };

    finish_execution(
        program,
        snapshot,
        terminal_status,
        reason,
        None,
        now_ms,
        effects,
    );
}

fn finish_execution(
    program: &ExecutionProgram,
    snapshot: &mut DagSnapshot,
    terminal_status: ExecutionLifecycleStatus,
    reason: Option<String>,
    actor: Option<String>,
    now_ms: u64,
    effects: &mut Vec<StepEffect>,
) {
    // Check unjudged accept exhaustion closeout park rule!
    let mut parked_unjudged = false;
    for (idx, ls) in &snapshot.loops {
        if let Some(ref record) = ls.resolved
            && record.is_unjudged_accept_exhaustion()
            && let Some(loop_cfg) = program.review_loops.get(*idx)
            && !downstream_ran_after_loop(program, snapshot, loop_cfg)
        {
            parked_unjudged = true;
            effects.push(StepEffect::ParkUnjudgedCandidate {
                execution_id: snapshot.execution_id.clone(),
                loop_worker_stage: loop_cfg.worker_stage.clone(),
                reason: format!(
                    "review loop on \"{}\" ended in unjudged on_max=accept exhaustion with no \
                     downstream stage; parking candidate at closeout",
                    loop_cfg.worker_stage
                ),
            });
        }
    }

    snapshot.finished_at_ms = Some(now_ms);
    if snapshot.error.is_none() && terminal_status != ExecutionLifecycleStatus::Completed {
        snapshot.error.clone_from(&reason);
    }
    snapshot.closeout = Some(CloseoutState {
        terminal_status,
        finished_at_ms: now_ms,
        reason: reason.clone(),
        parked_unjudged_candidate: parked_unjudged,
    });
    record_transition(snapshot, terminal_status, reason.clone(), actor, now_ms);
    effects.push(StepEffect::RecordExecutionTerminal {
        execution_id: snapshot.execution_id.clone(),
        status: terminal_status,
        reason,
        finished_at_ms: now_ms,
    });
}

fn stage_work_coordinate(program: &ExecutionProgram, stage_id: &StageId) -> Result<String, String> {
    let coord = work_head_coordinate(program, stage_id).map_err(|e| e.to_string())?;
    if coord.is_root() {
        Ok("root".to_owned())
    } else {
        Ok(coord.spelling())
    }
}

fn resolve_base_stage(
    program: &ExecutionProgram,
    runtime_stage: &SmolStr,
) -> Result<StageId, String> {
    if let Some(id) = program.checked_stage_id_for_runtime_stage(runtime_stage.as_str()) {
        return Ok(id);
    }
    // Also handle composite `#iter-N#validate-M` via `base_stage_name`.
    let base = kata_program_ir::loops::base_stage_name(runtime_stage);
    let candidate = StageId(base);
    if program.stages.contains_key(&candidate) {
        return Ok(candidate);
    }
    Err(format!(
        "runtime stage \"{runtime_stage}\" does not belong to checked execution program \"{}\"",
        program.workflow_name
    ))
}

/// Extract structured `ExecutionValidationEvidence` from a proof stage's output
/// envelope (supports `envelope.validation_evidence`, `envelope.parsed.validation_evidence`,
/// or `envelope.parsed.criteria`).
fn extract_validation_evidence(
    runtime_stage: &str,
    envelope: &serde_json::Value,
) -> Option<ExecutionValidationEvidence> {
    if let Some(ev) = envelope.get("validation_evidence").or_else(|| {
        envelope
            .get("parsed")
            .and_then(|p| p.get("validation_evidence"))
    }) && let Ok(mut parsed) = serde_json::from_value::<ExecutionValidationEvidence>(ev.clone())
    {
        // Always stamp dispatcher-trusted `stage_name` (anti-spoofing!).
        runtime_stage.clone_into(&mut parsed.stage_name);
        return Some(parsed);
    }
    if let Some(criteria_val) = envelope
        .get("parsed")
        .and_then(|p| p.get("criteria"))
        .or_else(|| envelope.get("criteria"))
        && let Ok(criteria) = serde_json::from_value::<Vec<ExecutionValidationCriterionEvidence>>(
            criteria_val.clone(),
        )
    {
        return Some(ExecutionValidationEvidence {
            stage_name: runtime_stage.to_owned(),
            status: Some("recorded".to_owned()),
            criteria,
            commands: Vec::new(),
            evidence: Vec::new(),
            test_count: None,
            git_sha: None,
            pgrep_clean: None,
            check_artifacts: Vec::new(),
        });
    }
    None
}

/// Pure sans-IO promotion gate matching `crates/workflow/src/promotion_gate.rs`:
/// 1. Refuses if the program declares no `required = true` validation criterion.
/// 2. Refuses if any required criterion's declared proof stage is unbound,
///    unknown, or not `is_validation_proof_eligible()`.
/// 3. Computes `required_proof_candidate_tree_pin` strictly from passed reports
///    produced by eligible deterministic stages matching the declaration.
/// 4. Verifies every required criterion has a satisfying observation (passed or
///    authorized policy waiver) on the pinned tree (anti-spoofing on
///    `report.stage_name`).
/// 5. Refuses `CandidateTreePin::Unpinned`.
pub fn authorize_promote_sans_io(
    program: &ExecutionProgram,
    reports: &[ExecutionValidationEvidence],
    execution_id: &str,
    stage_name: &str,
) -> Result<CandidateTreePin, String> {
    let required_criteria: Vec<_> = program
        .validation_criteria
        .criteria
        .iter()
        .filter(|c| c.required)
        .collect();
    if required_criteria.is_empty() {
        return Err(format!(
            "in-graph promote stage \"{stage_name}\" for execution {execution_id} REFUSED before \
             dispatch: promotion requires at least one required validation criterion declared by \
             the checked ExecutionProgram"
        ));
    }

    let is_producing_stage_eligible = |runtime_stage: &str| -> bool {
        program
            .checked_stage_id_for_runtime_stage(runtime_stage)
            .and_then(|sid| program.stages.get(&sid))
            .is_some_and(ExecutionProgramStage::is_validation_proof_eligible)
    };

    let stage_matches = |declared: Option<&str>, runtime: &str| -> bool {
        let Some(decl) = declared else {
            return true;
        };
        runtime == decl
            || program
                .checked_stage_id_for_runtime_stage(runtime)
                .is_some_and(|sid| sid.0.as_str() == decl)
    };

    let required_ref = &required_criteria;
    let pin = CandidateTreePin::from_validation_criteria(reports.iter().flat_map(|report| {
        report.criteria.iter().filter(move |criterion| {
            is_producing_stage_eligible(&report.stage_name)
                && required_ref.iter().any(|declared| {
                    let decl_stage = declared.stage.as_ref().map(|s| s.0.as_str());
                    let decl_eligible = decl_stage
                        .and_then(|s| program.stages.get(&StageId(SmolStr::new(s))))
                        .is_some_and(ExecutionProgramStage::is_validation_proof_eligible);
                    let ev_stage = criterion
                        .stage_name
                        .as_deref()
                        .unwrap_or(report.stage_name.as_str());
                    declared.id.as_str() == criterion.criterion_id
                        && decl_eligible
                        && stage_matches(decl_stage, ev_stage)
                        && stage_matches(decl_stage, &report.stage_name)
                })
        })
    }));

    let expected_tree = pin.pinned_tree_id();
    let mut blockers = BTreeSet::new();

    for declared in &required_criteria {
        let Some(decl_stage) = declared.stage.as_ref().map(|s| s.0.as_str()) else {
            blockers.insert(format!(
                "validation_criterion:{}:proof_stage_unbound",
                declared.id
            ));
            continue;
        };
        let Some(checked_proof) = program.stages.get(&StageId(SmolStr::new(decl_stage))) else {
            blockers.insert(format!(
                "validation_criterion:{}:proof_stage_unknown",
                declared.id
            ));
            continue;
        };
        if !checked_proof.is_validation_proof_eligible() {
            blockers.insert(format!(
                "validation_criterion:{}:proof_stage_not_deterministic",
                declared.id
            ));
            continue;
        }

        let mut satisfied = false;
        let mut first_blocker: Option<&'static str> = None;
        for report in reports {
            for criterion in &report.criteria {
                let ev_stage = criterion
                    .stage_name
                    .as_deref()
                    .unwrap_or(report.stage_name.as_str());
                if criterion.criterion_id != declared.id.as_str()
                    || !stage_matches(Some(decl_stage), ev_stage)
                {
                    continue;
                }
                if !is_producing_stage_eligible(&report.stage_name) {
                    first_blocker.get_or_insert("proof_stage_not_deterministic");
                    continue;
                }
                if !stage_matches(Some(decl_stage), &report.stage_name) {
                    continue;
                }
                let ok_status = match criterion.status {
                    ExecutionValidationCriterionStatus::Passed => true,
                    ExecutionValidationCriterionStatus::WaivedByPolicy => {
                        waiver_authorized(criterion)
                    }
                    _ => false,
                };
                if !ok_status {
                    first_blocker.get_or_insert(criterion.status.label());
                    continue;
                }
                if let Some(exp_tree) = expected_tree {
                    let obs_tree = criterion
                        .candidate
                        .as_ref()
                        .and_then(|c| c.tree_id.as_deref());
                    if obs_tree != Some(exp_tree) {
                        first_blocker.get_or_insert("candidate_tree_mismatch");
                        continue;
                    }
                }
                satisfied = true;
                break;
            }
            if satisfied {
                break;
            }
        }
        if !satisfied {
            let label = first_blocker.unwrap_or("missing");
            blockers.insert(format!("validation_criterion:{}:{label}", declared.id));
        }
    }

    if !blockers.is_empty() {
        let list: Vec<&str> = blockers.iter().map(String::as_str).collect();
        return Err(format!(
            "in-graph promote stage \"{stage_name}\" for execution {execution_id} REFUSED before \
             dispatch: blocker(s): {}",
            list.join(", ")
        ));
    }

    if pin.is_unpinned() {
        return Err(format!(
            "in-graph promote stage \"{stage_name}\" for execution {execution_id} REFUSED before \
             dispatch: the required validation criteria passed but none of them bound a candidate \
             tree (Unpinned)"
        ));
    }

    Ok(pin)
}

fn waiver_authorized(criterion: &ExecutionValidationCriterionEvidence) -> bool {
    let Some(ref waiver) = criterion.waiver else {
        return false;
    };
    if waiver.source.trim().is_empty() || waiver.reason.trim().is_empty() {
        return false;
    }
    match waiver.source.as_str() {
        "operator" => {
            waiver
                .approved_by
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                && waiver.approved_at_ms.is_some()
        }
        "controller_policy" | "checked_policy" => waiver
            .authority_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        _ => false,
    }
}
