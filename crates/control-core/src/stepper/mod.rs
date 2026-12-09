//! Complete sans-IO DAG stepper (Layer A + Layer B), `VerifyCompiledProgram`,
//! and `NextCronFire` entrypoints for native Linux and `wasm32-wasip1`.
//!
//! All state transitions are pure functions of `(ExecutionProgram, DagSnapshot,
//! StepEvent, now_ms)` with zero ambient I/O, zero ambient clocks, zero ambient
//! RNG, and zero `HashMap`/`HashSet` iteration.

pub mod budget;
pub mod expansion;
pub mod fold;
pub mod render;
pub mod retry;
pub mod state;

use std::collections::{BTreeMap, BTreeSet};

use kata_program_ir::execution_program::{
    EXECUTION_PROGRAM_SCHEMA_VERSION, ExecutionProgram, rederive_program_hash,
};
use serde::{Deserialize, Serialize};
use smol_str::SmolStr;

use crate::cron::{CronSchedule, slot_label};
use crate::dag::{ExecutionLifecycleStatus, ExecutionTransition};
use crate::stepper::fold::{advance_dag, apply_step_event};
use crate::stepper::state::{
    BudgetRuntimeState, DagSnapshot, InitDagCommand, InitDagDecision, ReplayDagCommand,
    ReplayDagDecision, StageRuntimeState, StepDagCommand, StepDagDecision,
};
use crate::tunnel::{decode_signature, decode_verifying_key};

/// Domain prefix for Ed25519 compile-bundle result signatures (aligned byte-for-byte
/// with `crates/control-core/src/node.rs` / `w2-compile-bundle`).
pub const COMPILE_BUNDLE_RESULT_SIGNING_DOMAIN: &[u8] = b"kata-compile-bundle-result-v1\0";

/// Canonical signing bytes for a node's `BundleCompiled` response.
///
/// Exact byte layout:
/// `domain || len_le64(request_id) || request_id || len_le64(bundle_digest_hex) ||
///  bundle_digest_hex || u8(ok) || opt_str(program_digest_hex) || opt_str(error)`
/// where `opt_str(None) = [0u8]` and `opt_str(Some(s)) = [1u8] || len_le64(s) || s`.
#[must_use]
pub fn compile_bundle_result_signing_bytes(
    request_id: &str,
    bundle_digest_hex: &str,
    ok: bool,
    program_digest_hex: Option<&str>,
    error: Option<&str>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        COMPILE_BUNDLE_RESULT_SIGNING_DOMAIN.len()
            + 8
            + request_id.len()
            + 8
            + bundle_digest_hex.len()
            + 1
            + 1
            + program_digest_hex.map_or(0, |s| 8 + s.len())
            + 1
            + error.map_or(0, |s| 8 + s.len()),
    );
    out.extend_from_slice(COMPILE_BUNDLE_RESULT_SIGNING_DOMAIN);
    push_len_prefixed(&mut out, request_id);
    push_len_prefixed(&mut out, bundle_digest_hex);
    out.push(u8::from(ok));
    push_opt_len_prefixed(&mut out, program_digest_hex);
    push_opt_len_prefixed(&mut out, error);
    out
}

fn push_len_prefixed(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn push_opt_len_prefixed(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        None => out.push(0u8),
        Some(s) => {
            out.push(1u8);
            push_len_prefixed(out, s);
        }
    }
}

/// Verify an Ed25519 node signature over [`compile_bundle_result_signing_bytes`].
pub fn verify_compile_bundle_signature(
    pubkey_hex: &str,
    request_id: &str,
    bundle_digest_hex: &str,
    ok: bool,
    program_digest_hex: Option<&str>,
    error: Option<&str>,
    signature_hex: &str,
) -> Result<(), String> {
    let vk = decode_verifying_key(pubkey_hex)?;
    let sig = decode_signature(signature_hex)?;
    let msg = compile_bundle_result_signing_bytes(
        request_id,
        bundle_digest_hex,
        ok,
        program_digest_hex,
        error,
    );
    vk.verify(&msg, &sig)
        .map_err(|err| format!("invalid compile-bundle result signature: {err}"))
}

/// Verify a checked [`ExecutionProgram`]'s schema version, carried seven-axis
/// stage execution classes, and re-derived whole-program hash.
pub fn validate_execution_program(program: &ExecutionProgram) -> Result<String, String> {
    if program.schema_version != EXECUTION_PROGRAM_SCHEMA_VERSION {
        return Err(format!(
            "execution_program_schema_mismatch: got schema_version={}, expected {EXECUTION_PROGRAM_SCHEMA_VERSION}",
            program.schema_version
        ));
    }
    program
        .validate_carried_stage_execution_classes()
        .map_err(|err| format!("invalid_stage_execution_class: {err}"))?;

    let derived = rederive_program_hash(program);
    if derived != program.program_hash {
        return Err(format!(
            "program_hash_mismatch: program carries {} but body re-derives {derived}",
            program.program_hash
        ));
    }
    Ok(derived.to_string())
}

/// Decode and validate a checked [`ExecutionProgram`] JSON payload through the
/// single declared `kata-control-core` decode door.
pub(crate) fn decode_validated_execution_program(raw: &str) -> Result<ExecutionProgram, String> {
    let program: ExecutionProgram =
        serde_json::from_str(raw).map_err(|err| format!("parse program_json: {err}"))?;
    validate_execution_program(&program)?;
    Ok(program)
}

/// Initialize a new deterministic DAG execution from a checked [`ExecutionProgram`].
///
/// Verifies [`EXECUTION_PROGRAM_SCHEMA_VERSION`],
/// [`ExecutionProgram::validate_carried_stage_execution_classes`], and
/// [`rederive_program_hash`], then initializes [`DagSnapshot`] and emits the
/// initial frontier [`state::StepEffect`]s.
pub fn init_dag(cmd: &InitDagCommand) -> Result<InitDagDecision, String> {
    if cmd.execution_id.trim().is_empty() {
        return Err("execution_id must not be empty".to_owned());
    }
    let program_hash = validate_execution_program(&cmd.program)?;

    let mut stages = BTreeMap::new();
    for stage_id in cmd.program.stages.keys() {
        stages.insert(
            stage_id.0.clone(),
            StageRuntimeState::new(stage_id.0.clone()),
        );
    }

    let mut work_heads = BTreeMap::new();
    if let Some(ref head) = cmd.initial_work_head {
        work_heads.insert(head.coordinate.clone(), head.clone());
    }

    let initial_transition = ExecutionTransition {
        execution_id: cmd.execution_id.clone(),
        seq: 1,
        from_status: ExecutionLifecycleStatus::Pending,
        to_status: ExecutionLifecycleStatus::Pending,
        reason: Some("admitted".to_owned()),
        actor: cmd.submitted_by.clone(),
        recorded_at_ms: cmd.now_ms,
    };

    let mut snapshot = DagSnapshot {
        execution_id: cmd.execution_id.clone(),
        workflow_name: cmd.program.workflow_name.clone(),
        program_hash,
        status: ExecutionLifecycleStatus::Pending,
        submitted_at_ms: cmd.now_ms,
        started_at_ms: None,
        finished_at_ms: None,
        cancel_requested: false,
        pause_requested: false,
        walked_away: false,
        walk_away_reason: None,
        error: None,
        invocation_params: cmd.invocation_params.clone(),
        stages,
        outputs: BTreeMap::new(),
        work_heads,
        select_records: BTreeMap::new(),
        loops: BTreeMap::new(),
        topologies: BTreeMap::new(),
        subworkflows: BTreeMap::new(),
        approval_gates: BTreeMap::new(),
        input_waits: BTreeMap::new(),
        external_inputs: BTreeMap::new(),
        memory_snapshots: BTreeMap::new(),
        pending_memory_queries: BTreeSet::new(),
        template_contexts: BTreeMap::new(),
        timers: BTreeMap::new(),
        budget: BudgetRuntimeState::default(),
        validation_reports: Vec::new(),
        steering_seq: 0,
        steering_records: Vec::new(),
        next_transition_seq: 2,
        transitions: vec![initial_transition],
        closeout: None,
    };

    let effects = advance_dag(&cmd.program, &mut snapshot, cmd.now_ms)?;

    Ok(InitDagDecision {
        snapshot: Box::new(snapshot),
        effects,
    })
}

/// Apply one [`state::StepEvent`] at `cmd.now_ms` and advance the DAG
/// deterministically.
pub fn step_dag(cmd: &StepDagCommand) -> Result<StepDagDecision, String> {
    let program_hash = validate_execution_program(&cmd.program)?;
    if program_hash != cmd.snapshot.program_hash {
        return Err(format!(
            "snapshot_program_mismatch: snapshot binds {} but program hashes to {program_hash}",
            cmd.snapshot.program_hash
        ));
    }

    let mut snapshot = cmd.snapshot.clone();
    let effects = apply_step_event(&cmd.program, &mut snapshot, cmd.event.clone(), cmd.now_ms)?;

    Ok(StepDagDecision {
        snapshot: Box::new(snapshot),
        effects,
    })
}

/// Deterministic replay fold over `(InitDagCommand, Vec<TimestampedStepEvent>)`,
/// reproducing a byte-identical [`DagSnapshot`].
pub fn replay_dag(cmd: &ReplayDagCommand) -> Result<ReplayDagDecision, String> {
    let init_dec = init_dag(&cmd.init)?;
    let mut snapshot = *init_dec.snapshot;
    let mut all_effects = init_dec.effects;

    for item in &cmd.events {
        let mut effects = apply_step_event(
            &cmd.init.program,
            &mut snapshot,
            item.event.clone(),
            item.now_ms,
        )?;
        all_effects.append(&mut effects);
    }

    Ok(ReplayDagDecision {
        snapshot: Box::new(snapshot),
        all_effects,
        events_applied: cmd.events.len(),
    })
}

/// Optional Ed25519 signature bundle attached to [`VerifyCompiledProgramCommand`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileResultSignature {
    pub node_public_key_hex: String,
    pub request_id: String,
    pub bundle_digest_hex: String,
    pub signature_hex: String,
}

/// Command to verify a compiled [`ExecutionProgram`] JSON payload, its schema
/// version, carried stage execution classes, re-derived hash, optional
/// `expected_program_hash`, and optional Ed25519 node signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyCompiledProgramCommand {
    pub program_json: String,
    pub program_digest_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_program_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_signature: Option<CompileResultSignature>,
}

/// Outcome of [`verify_compiled_program`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum VerifyCompiledProgramDecision {
    Valid {
        workflow_name: SmolStr,
        program_hash: String,
        schema_version: u32,
        stage_count: usize,
        signature_verified: bool,
    },
    Refused {
        code: String,
        reason: String,
    },
}

/// Verify a compiled `ExecutionProgram` fail-closed.
#[must_use]
pub fn verify_compiled_program(
    cmd: &VerifyCompiledProgramCommand,
) -> VerifyCompiledProgramDecision {
    let program: ExecutionProgram = match serde_json::from_str(&cmd.program_json) {
        Ok(p) => p,
        Err(err) => {
            return VerifyCompiledProgramDecision::Refused {
                code: "invalid_program_json".to_owned(),
                reason: format!("failed to parse ExecutionProgram JSON: {err}"),
            };
        }
    };

    if program.schema_version != EXECUTION_PROGRAM_SCHEMA_VERSION {
        return VerifyCompiledProgramDecision::Refused {
            code: "schema_version_mismatch".to_owned(),
            reason: format!(
                "program schema_version {} != expected {EXECUTION_PROGRAM_SCHEMA_VERSION}",
                program.schema_version
            ),
        };
    }

    if let Err(err) = program.validate_carried_stage_execution_classes() {
        return VerifyCompiledProgramDecision::Refused {
            code: "invalid_stage_execution_class".to_owned(),
            reason: err.to_string(),
        };
    }

    let derived = rederive_program_hash(&program);
    let derived_hex = derived.to_string();
    if derived != program.program_hash {
        return VerifyCompiledProgramDecision::Refused {
            code: "program_hash_mismatch".to_owned(),
            reason: format!(
                "program carries hash {} but body re-derives {derived_hex}",
                program.program_hash
            ),
        };
    }

    if !derived_hex.eq_ignore_ascii_case(cmd.program_digest_hex.trim()) {
        return VerifyCompiledProgramDecision::Refused {
            code: "program_digest_mismatch".to_owned(),
            reason: format!(
                "claimed program_digest_hex {:?} != re-derived {derived_hex}",
                cmd.program_digest_hex
            ),
        };
    }

    if let Some(ref expected) = cmd.expected_program_hash
        && !derived_hex.eq_ignore_ascii_case(expected.trim())
    {
        return VerifyCompiledProgramDecision::Refused {
            code: "expected_program_hash_mismatch".to_owned(),
            reason: format!("expected_program_hash {expected:?} != re-derived {derived_hex}"),
        };
    }

    let mut signature_verified = false;
    if let Some(ref sig) = cmd.node_signature {
        if let Err(reason) = verify_compile_bundle_signature(
            &sig.node_public_key_hex,
            &sig.request_id,
            &sig.bundle_digest_hex,
            true,
            Some(&derived_hex),
            None,
            &sig.signature_hex,
        ) {
            return VerifyCompiledProgramDecision::Refused {
                code: "invalid_node_signature".to_owned(),
                reason,
            };
        }
        signature_verified = true;
    }

    VerifyCompiledProgramDecision::Valid {
        workflow_name: program.workflow_name,
        program_hash: derived_hex,
        schema_version: program.schema_version,
        stage_count: program.stages.len(),
        signature_verified,
    }
}

/// Command to parse a 5-field UTC cron schedule and compute the next fire time
/// strictly after `now_ms`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextCronFireCommand {
    pub expression: String,
    pub now_ms: u64,
}

/// Outcome of [`next_cron_fire`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum NextCronFireDecision {
    Scheduled {
        next_fire_at_ms: u64,
        next_slot_label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        due_slot_ms: Option<u64>,
    },
    Refused {
        code: String,
        reason: String,
    },
}

/// Pure sans-IO cron schedule evaluator backed by [`crate::cron::CronSchedule`].
#[must_use]
pub fn next_cron_fire(cmd: &NextCronFireCommand) -> NextCronFireDecision {
    let schedule = match CronSchedule::parse(&cmd.expression) {
        Ok(s) => s,
        Err(err) => {
            return NextCronFireDecision::Refused {
                code: "invalid_cron_expression".to_owned(),
                reason: err.to_string(),
            };
        }
    };
    let due_slot_ms = schedule.due_slot(cmd.now_ms);
    match schedule.next_after(cmd.now_ms) {
        Ok(next_fire_at_ms) => NextCronFireDecision::Scheduled {
            next_fire_at_ms,
            next_slot_label: slot_label(next_fire_at_ms),
            due_slot_ms,
        },
        Err(err) => NextCronFireDecision::Refused {
            code: "cron_evaluation_failed".to_owned(),
            reason: err.to_string(),
        },
    }
}
