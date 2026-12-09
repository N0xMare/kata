//! Pure, WASM-clean canonical `Capsule` + `ControlToNodeFrame::Dispatch` assembly
//! (ADR 0009 Part 2).
//!
//! Mirrors `crates/workflow/src/capsule_assembly.rs` and `crates/transport/src/types.rs`
//! using the shared `kata_types::execution_contract` and `kata_program_ir::capsule_rules`
//! crates so `ControlDO` emits wire-identical `ControlToNodeFrame::Dispatch(
//! DispatchFrame::Capsule(CapsuleAssignment))` frames and canonical `Capsule` CAS blobs
//! that pass `kata_worker::capsule_frame::resolve` byte-for-byte.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use kata_program_ir::capsule_rules::{
    CAPSULE_DEFAULT_MEMORY_BYTES, CAPSULE_PROCESS_COUNT, capsule_network_for, is_shell_class,
};
use kata_program_ir::execution_program::{
    ExecutionProgram, ExecutionProgramStage, lower_stage_operation,
};
use kata_types::agent::AdapterKind;
use kata_types::cache::{hash_field, object_id_for_canonical_bytes};
use kata_types::execution_contract::{
    AgentTurnSpec, ArtifactId, ArtifactPrivacy, ArtifactRef, CAPSULE_OUTPUT_BYTES,
    CAPSULE_RESULT_BYTES, CAPSULE_RESULT_ENTRIES, CAPSULE_WORK_DELTA_BYTES,
    CAPSULE_WORK_DELTA_ENTRIES, Capsule, CapsuleBudgets, CapsuleGitView, CapsuleId, CapsuleNetwork,
    CapsuleProcess, CapsuleWorkView, EnvironmentId, GuestAccess, GuestMapping, GuestPath,
    OccurrenceId, OccurrenceRef, PlatformId, PreparedAction, TurnCredentialRef,
};
use kata_types::idempotency::canonicalize_args;
use kata_types::primitives::{ContentHash, FixedBytes, ObjectId};
use kata_types::sandbox::{
    ExecBackend, FsPolicy, IsolationClass, NetPolicy, SandboxDirective, SandboxRef,
};
use kata_types::tree_artifact::TreeManifest;
use kata_types::workflow::{ExecutionId, ProgressVisibility, StageId};
use serde::{Deserialize, Serialize};
use smol_str::SmolStr;
use ulid::Ulid;

const PERMISSIONS_DOMAIN: &str = "kata.capsule.permissions.v1";
const SHELL_PROGRAM: &str = "sh";

/// Input command for pure sans-IO canonical capsule & dispatch-frame assembly.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AssembleCapsuleDispatchCommand {
    pub program_json: String,
    pub base_stage_id: String,
    pub rendered_prompt: String,
    pub attempt_id: String,
    pub execution_id: String,
    pub command_id: String,
    pub lease_epoch: i64,
    pub placed_on: String,
    #[serde(default)]
    pub worker_incarnation: u64,
    #[serde(default)]
    pub control_generation: u64,
    #[serde(default)]
    pub control_incarnation: u64,
    #[serde(default)]
    pub start_deadline_ms: Option<u64>,
    pub environment_id_hex: String,
    pub platform_id_hex: String,
    #[serde(default)]
    pub work_tree: Option<ArtifactRef>,
    #[serde(default)]
    pub git_view: Option<CapsuleGitView>,
    #[serde(default)]
    pub node_memory_bytes: Option<u64>,
    #[serde(default)]
    pub node_process_count: Option<u32>,
    #[serde(default)]
    pub isolation: Option<IsolationClass>,
    #[serde(default)]
    pub agent_adapter: Option<AdapterKind>,
    #[serde(default)]
    pub agent_model: Option<String>,
    #[serde(default)]
    pub agent_credential: Option<TurnCredentialRef>,
    #[serde(default)]
    pub node_egress_allow: Vec<kata_types::execution_contract::EgressAuthority>,
}

/// Output of [`assemble_capsule_dispatch`] (single transient return value per
/// WASM dispatch call, never stored in collections).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum AssembleCapsuleDispatchDecision {
    Assembled {
        capsule_id_hex: String,
        occurrence_id_hex: String,
        capsule_object_id: String,
        capsule_bytes_b64: String,
        capsule_size_bytes: u64,
        empty_tree_artifact_id_hex: String,
        empty_tree_object_id: String,
        empty_tree_bytes_b64: String,
        empty_tree_size_bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt_artifact_id_hex: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt_object_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt_bytes_b64: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt_size_bytes: Option<u64>,
        dispatch_frame_json: String,
    },
    Refused {
        code: String,
        reason: String,
    },
}

/// Wire mirror of `kata_transport::types::TraceContext`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct WireTraceContext {
    traceparent: String,
    trace_state: String,
}

/// Wire mirror of `kata_transport::types::CapsuleRef` (`#[serde(deny_unknown_fields)]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WireCapsuleRef {
    id: CapsuleId,
    object: ObjectId,
    size_bytes: u64,
}

/// Wire mirror of `kata_transport::types::CapsuleAssignment` (`#[serde(deny_unknown_fields)]`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WireCapsuleAssignment {
    attempt_id: Ulid,
    execution_id: Ulid,
    occurrence_id: OccurrenceId,
    capsule: WireCapsuleRef,
    lease_epoch: i64,
    placed_on: SmolStr,
    command_id: Option<Ulid>,
    effect_domain: Option<kata_types::identity::WorkerEffectDomain>,
    start_deadline_ms: Option<u64>,
    progress_visibility: ProgressVisibility,
    trace: WireTraceContext,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    isolation: Option<IsolationClass>,
    worker_incarnation: u64,
    control_generation: u64,
    control_incarnation: u64,
}

/// Wire mirror of `ControlToNodeFrame::Dispatch(DispatchFrame::Capsule(CapsuleAssignment))`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WireControlDispatchFrame {
    frame: &'static str,
    capsule: WireCapsuleAssignment,
}

fn refuse(code: &str, reason: impl Into<String>) -> AssembleCapsuleDispatchDecision {
    AssembleCapsuleDispatchDecision::Refused {
        code: code.to_owned(),
        reason: reason.into(),
    }
}

fn parse_fixed_hex32(label: &str, raw: &str) -> Result<FixedBytes<32>, String> {
    let trimmed = raw.trim();
    let bytes = hex::decode(trimmed).map_err(|err| format!("invalid {label} hex: {err}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("{label} must be 32 bytes (64 hex chars)"))?;
    Ok(FixedBytes(arr))
}

fn resolve_stage_directive(
    stage: &ExecutionProgramStage,
    program: &ExecutionProgram,
) -> Result<(SandboxDirective, Option<IsolationClass>), String> {
    let profile = match stage.policies.sandbox.as_ref() {
        Some(SandboxRef::Inline(p)) => Some((**p).clone()),
        Some(SandboxRef::Named(name)) => Some(
            program
                .sandbox_profiles
                .get(name.as_str())
                .cloned()
                .ok_or_else(|| format!("unknown sandbox profile `{name}`"))?,
        ),
        None => None,
    };

    let (exec, fs, net, secret_tokens, image, isolation) = match profile {
        Some(p) => (p.exec, p.fs, p.net, p.secrets, p.image, p.isolation),
        None => (
            ExecBackend::Oci,
            FsPolicy::WorkspaceRo,
            NetPolicy::Offline,
            BTreeMap::new(),
            None,
            None,
        ),
    };

    let directive = SandboxDirective {
        exec,
        fs,
        net,
        env: BTreeMap::new(),
        secret_tokens,
        image,
        confine_to_declared_inputs: stage.should_confine_to_declared_inputs(),
        content_cacheable: stage.is_content_cacheable(),
        determinism_pinned: false,
        read_closure: Vec::new(),
        write_closure: Vec::new(),
    };
    Ok((directive, isolation))
}

fn sandbox_permissions_hash(directive: &SandboxDirective) -> Result<ContentHash, String> {
    let presumptions = directive.shared_filesystem_presumptions();
    if !presumptions.is_empty() {
        let carriers = presumptions
            .iter()
            .map(|p| p.wire_pointer.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "directive presumes main filesystem at [{carriers}]"
        ));
    }
    if let FsPolicy::Custom { mounts } = &directive.fs {
        let named = mounts
            .iter()
            .map(|m| m.host_path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "directive declares fs = custom with host mount(s) [{named}]"
        ));
    }
    let value = serde_json::to_value(directive)
        .map_err(|err| format!("sandbox directive serialization failed: {err}"))?;
    let mut hasher = blake3::Hasher::new();
    hash_field(&mut hasher, PERMISSIONS_DOMAIN, &[]);
    hash_field(&mut hasher, "directive", &canonicalize_args(&value));
    Ok(FixedBytes(*hasher.finalize().as_bytes()))
}

fn guest_mapping(
    guest_path: &str,
    artifact: ArtifactId,
    access: GuestAccess,
) -> Result<GuestMapping, String> {
    Ok(GuestMapping {
        artifact,
        guest_path: GuestPath::new(guest_path).map_err(|err| err.to_string())?,
        access,
    })
}

/// Pure sans-IO assembly of a canonical `Capsule` + empty `TreeManifest` + optional
/// agent prompt artifact + exact `ControlToNodeFrame::Dispatch(DispatchFrame::Capsule(...))`.
#[must_use]
pub fn assemble_capsule_dispatch(
    cmd: &AssembleCapsuleDispatchCommand,
) -> AssembleCapsuleDispatchDecision {
    let program = match crate::stepper::decode_validated_execution_program(&cmd.program_json) {
        Ok(p) => p,
        Err(err) => return refuse("invalid_program_json", err),
    };
    let attempt_id = match Ulid::from_string(cmd.attempt_id.trim()) {
        Ok(id) => id,
        Err(err) => {
            return refuse(
                "invalid_attempt_id",
                format!("invalid attempt_id ULID: {err}"),
            );
        }
    };
    let execution_id = match Ulid::from_string(cmd.execution_id.trim()) {
        Ok(id) => id,
        Err(err) => {
            return refuse(
                "invalid_execution_id",
                format!("invalid execution_id ULID: {err}"),
            );
        }
    };
    let command_id = match Ulid::from_string(cmd.command_id.trim()) {
        Ok(id) => id,
        Err(err) => {
            return refuse(
                "invalid_command_id",
                format!("invalid command_id ULID: {err}"),
            );
        }
    };
    let environment_id = match parse_fixed_hex32("environment_id_hex", &cmd.environment_id_hex) {
        Ok(id) => EnvironmentId(id),
        Err(err) => return refuse("invalid_environment_id", err),
    };
    let platform_id = match parse_fixed_hex32("platform_id_hex", &cmd.platform_id_hex) {
        Ok(id) => PlatformId(id),
        Err(err) => return refuse("invalid_platform_id", err),
    };

    let stage_id = StageId(SmolStr::new(cmd.base_stage_id.as_str()));
    let Some(stage) = program.stages.get(&stage_id) else {
        return refuse(
            "unknown_stage",
            format!(
                "stage `{}` not found in ExecutionProgram",
                cmd.base_stage_id
            ),
        );
    };
    let lowered = match lower_stage_operation(&program, &stage_id) {
        Ok(l) => l,
        Err(err) => return refuse("stage_lowering_failed", format!("{err:?}")),
    };

    let (directive, profile_isolation) = match resolve_stage_directive(stage, &program) {
        Ok(pair) => pair,
        Err(err) => return refuse("invalid_sandbox", err),
    };
    let permissions_hash = match sandbox_permissions_hash(&directive) {
        Ok(h) => h,
        Err(err) => return refuse("sandbox_refused", err),
    };

    let empty_tree_bytes = match TreeManifest::new(Vec::new()).and_then(|m| m.manifest_bytes()) {
        Ok(b) => b,
        Err(err) => return refuse("empty_tree_error", err.to_string()),
    };
    let empty_tree_object_id = object_id_for_canonical_bytes(&empty_tree_bytes);
    let empty_tree_ref = ArtifactRef::new(
        empty_tree_object_id,
        empty_tree_bytes.len() as u64,
        ArtifactPrivacy::Public,
    );

    let mut prompt_artifact_id_out: Option<String> = None;
    let mut prompt_object_id_out: Option<String> = None;
    let mut prompt_bytes_b64_out: Option<String> = None;
    let mut prompt_size_bytes_out: Option<u64> = None;

    let process = if is_shell_class(stage) {
        if cmd.rendered_prompt.trim().is_empty() {
            return refuse(
                "empty_command",
                format!("stage `{}` rendered an empty command", stage.stage_id.0),
            );
        }
        CapsuleProcess::Command {
            argv: vec![
                SmolStr::new(SHELL_PROGRAM),
                SmolStr::new("-c"),
                SmolStr::new(cmd.rendered_prompt.as_str()),
            ],
        }
    } else {
        let prompt_bytes = cmd.rendered_prompt.as_bytes();
        let prompt_oid = object_id_for_canonical_bytes(prompt_bytes);
        let prompt_ref = ArtifactRef::new(
            prompt_oid,
            prompt_bytes.len() as u64,
            ArtifactPrivacy::Private,
        );
        prompt_artifact_id_out = Some(hex::encode(prompt_ref.id().0.as_bytes()));
        prompt_object_id_out = Some(hex::encode(prompt_oid.as_bytes()));
        prompt_bytes_b64_out = Some(BASE64_STANDARD.encode(prompt_bytes));
        prompt_size_bytes_out = Some(prompt_bytes.len() as u64);

        let adapter = cmd.agent_adapter.unwrap_or(AdapterKind::NanocodeAnthropic);
        let model = cmd
            .agent_model
            .as_deref()
            .filter(|m| !m.trim().is_empty())
            .map(SmolStr::new)
            .or_else(|| stage.policies.model_hint.clone());
        let output_schema = if adapter.carries_strict_output_schema() {
            stage
                .policies
                .output_schema
                .as_ref()
                .and_then(|c| kata_types::strict_output_schema::strict_output_schema(c).ok())
        } else {
            None
        };
        CapsuleProcess::Agent(AgentTurnSpec {
            adapter,
            model,
            reasoning_effort: None,
            output_schema,
            prompt: prompt_ref.id(),
            credential: cmd.agent_credential.clone(),
            provider: None,
            env: BTreeMap::new(),
        })
    };

    let wall_time_ms = stage.policies.timeout_ms;
    if wall_time_ms == 0 {
        return refuse(
            "invalid_timeout",
            format!("stage `{}` carries timeout_ms = 0", stage.stage_id.0),
        );
    }
    let memory_bytes = cmd
        .node_memory_bytes
        .unwrap_or(CAPSULE_DEFAULT_MEMORY_BYTES);
    let process_count = cmd.node_process_count.unwrap_or(CAPSULE_PROCESS_COUNT);
    if memory_bytes == 0 || process_count == 0 {
        return refuse(
            "invalid_budgets",
            "node_memory_bytes and node_process_count must be > 0",
        );
    }

    let action = PreparedAction::new(
        lowered.contract.id(),
        stage.action_manifest(stage.contract_hash),
        environment_id,
        permissions_hash,
        platform_id,
    );
    let occurrence_id = OccurrenceRef::new(
        ExecutionId(execution_id),
        program.program_hash,
        lowered.contract.id(),
        lowered.path,
    )
    .id();

    let egress_set: BTreeSet<_> = cmd.node_egress_allow.iter().cloned().collect();
    let network = capsule_network_for(&directive.net, &egress_set);

    let work_tree_id = cmd
        .work_tree
        .as_ref()
        .map_or_else(|| empty_tree_ref.id(), ArtifactRef::id);
    let (work_mapped, work_access) = match directive.fs {
        FsPolicy::Scratch => (empty_tree_ref.id(), GuestAccess::ReadWriteScratch),
        _ => (work_tree_id, GuestAccess::ReadWrite),
    };
    let work_view =
        (stage.should_confine_to_declared_inputs() && !stage.reads.is_empty()).then(|| {
            let mut include = stage.reads.clone();
            if !matches!(directive.fs, FsPolicy::WorkspaceRo) {
                include.extend(stage.produces_files.iter().cloned());
            }
            CapsuleWorkView { include }
        });

    let mappings = match (
        guest_mapping("/work", work_mapped, work_access),
        guest_mapping("/out", empty_tree_ref.id(), GuestAccess::ReadWrite),
        guest_mapping("/tmp", empty_tree_ref.id(), GuestAccess::ReadWrite),
    ) {
        (Ok(m1), Ok(m2), Ok(m3)) => vec![m1, m2, m3],
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
            return refuse("invalid_guest_mapping", e);
        }
    };

    let mut capsule = match Capsule::new(
        occurrence_id,
        action.id(),
        environment_id,
        platform_id,
        mappings,
        process,
        network,
        cmd.git_view.clone(),
        CapsuleBudgets {
            wall_time_ms,
            output_bytes: stage.policies.output_bytes.unwrap_or(CAPSULE_OUTPUT_BYTES),
            memory_bytes,
            process_count,
            result_bytes: CAPSULE_RESULT_BYTES,
            result_entries: CAPSULE_RESULT_ENTRIES,
            work_delta_bytes: stage
                .policies
                .work_delta_bytes
                .unwrap_or(CAPSULE_WORK_DELTA_BYTES),
            work_delta_entries: stage
                .policies
                .work_delta_entries
                .unwrap_or(CAPSULE_WORK_DELTA_ENTRIES),
        },
        work_view,
    ) {
        Ok(c) => c,
        Err(err) => return refuse("capsule_construction_failed", err.to_string()),
    };
    if let Some(shell_capture) = stage.policies.shell_capture {
        match capsule.with_shell_capture(shell_capture) {
            Ok(c) => capsule = c,
            Err(err) => return refuse("invalid_shell_capture", err.to_string()),
        }
    }
    if let Some(build_cache) = stage.policies.build_cache.clone() {
        if !is_shell_class(stage) {
            return refuse(
                "build_cache_requires_shell",
                "build_cache is supported on shell stages only",
            );
        }
        if !matches!(capsule.network(), CapsuleNetwork::Offline) {
            return refuse(
                "build_cache_egress_unsupported",
                "build_cache is supported on Offline capsules only",
            );
        }
        capsule = capsule.with_build_cache(build_cache);
    }

    let capsule_bytes = match serde_json::to_vec(&capsule) {
        Ok(b) => b,
        Err(err) => return refuse("capsule_serialize_failed", err.to_string()),
    };
    let capsule_object_id = object_id_for_canonical_bytes(&capsule_bytes);
    let capsule_size_bytes = capsule_bytes.len() as u64;

    let wire_frame = WireControlDispatchFrame {
        frame: "dispatch",
        capsule: WireCapsuleAssignment {
            attempt_id,
            execution_id,
            occurrence_id,
            capsule: WireCapsuleRef {
                id: capsule.id(),
                object: capsule_object_id,
                size_bytes: capsule_size_bytes,
            },
            lease_epoch: cmd.lease_epoch,
            placed_on: SmolStr::new(cmd.placed_on.as_str()),
            command_id: Some(command_id),
            effect_domain: None,
            start_deadline_ms: cmd.start_deadline_ms,
            progress_visibility: stage.policies.progress_visibility,
            trace: WireTraceContext::default(),
            isolation: cmd.isolation.or(profile_isolation),
            worker_incarnation: cmd.worker_incarnation,
            control_generation: cmd.control_generation,
            control_incarnation: cmd.control_incarnation,
        },
    };
    let dispatch_frame_json = match serde_json::to_string(&wire_frame) {
        Ok(s) => s,
        Err(err) => return refuse("dispatch_frame_serialize_failed", err.to_string()),
    };

    AssembleCapsuleDispatchDecision::Assembled {
        capsule_id_hex: hex::encode(capsule.id().0.as_bytes()),
        occurrence_id_hex: hex::encode(occurrence_id.0.as_bytes()),
        capsule_object_id: hex::encode(capsule_object_id.as_bytes()),
        capsule_bytes_b64: BASE64_STANDARD.encode(&capsule_bytes),
        capsule_size_bytes,
        empty_tree_artifact_id_hex: hex::encode(empty_tree_ref.id().0.as_bytes()),
        empty_tree_object_id: hex::encode(empty_tree_object_id.as_bytes()),
        empty_tree_bytes_b64: BASE64_STANDARD.encode(&empty_tree_bytes),
        empty_tree_size_bytes: empty_tree_bytes.len() as u64,
        prompt_artifact_id_hex: prompt_artifact_id_out,
        prompt_object_id: prompt_object_id_out,
        prompt_bytes_b64: prompt_bytes_b64_out,
        prompt_size_bytes: prompt_size_bytes_out,
        dispatch_frame_json,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kata_effects_contract::{
        AppliedCandidate, CommittedEffect, ExecutionWorkspaceBackend, ExecutionWorkspaceHandle,
        ExecutionWorkspaceKey, ParkedWorkspace, PromotedWorkspace, RecordedTextDiff,
        RecordedWorkspaceStatus,
    };
    use kata_effects_rpc::protocol::{
        CallbackRequest, CallbackResponse, EffectsRpcRequest, EffectsRpcResponse, ServerFrame,
        WireKataError, WireRpcError,
    };
    use kata_node_session::protocol::ControlToNodeFrame;
    use kata_program_ir::execution_program::hashing::{
        prompt_template_hash, stage_contract_hash, workflow_class_identity,
    };
    use kata_program_ir::execution_program::{
        EXECUTION_PROGRAM_SCHEMA_VERSION, ExecutionExternalInputChannels,
        ExecutionHumanRequestQueue, ExecutionInvocationEnvelope, ExecutionMemorySelectors,
        ExecutionMemoryWritebacks, ExecutionProgram, ExecutionProgramSource, ExecutionProgramStage,
        ExecutionProgramSummary, ExecutionPromptRendering, ExecutionStageOp, ExecutionStageOpKind,
        ExecutionStagePolicies, ExecutionValidationCriteria, PayloadMarkers, StagePayload,
        VerifierReport, VerifierStatus, derive_execution_class_from_parts, rederive_program_hash,
    };
    use kata_program_ir::invocation_plan::{InvocationRoleKind, InvocationRolePreview};
    use kata_types::budget::BudgetPolicy;
    use kata_types::cache::CachePolicy;
    use kata_types::execution::CandidateTreePin;
    use kata_types::memory::MemoryScope;
    use kata_types::sandbox::SandboxProfile;
    use kata_types::workflow::{
        ProgressVisibility, ShellExitPolicy, WorkflowCompilerIdentity, WorkflowSourceFormat,
    };

    fn sample_shell_program_json() -> String {
        let stage_id = StageId(SmolStr::new("build"));
        let prompt = "echo hello-capsule";
        let op = ExecutionStageOp {
            kind: ExecutionStageOpKind::Stage,
            agent: SmolStr::new("shell"),
            agent_label: Some(SmolStr::new("shell")),
            agent_panel: Vec::new(),
            prompt_rendering: ExecutionPromptRendering::Literal,
            prompt_present: true,
            prompt_template: prompt.to_owned(),
            prompt_hash: prompt_template_hash(prompt, ExecutionPromptRendering::Literal),
        };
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
            sandbox: Some(SandboxRef::Inline(Box::new(SandboxProfile {
                exec: ExecBackend::Oci,
                fs: FsPolicy::WorkspaceRo,
                net: NetPolicy::Offline,
                secrets: BTreeMap::new(),
                locked: false,
                toolchain: None,
                rootfs: None,
                requires: Vec::new(),
                image: None,
                isolation: Some(IsolationClass::Oci),
            }))),
            working_tree: None,
            validate_retries: 0,
            validate_feedback_template: None,
            cost_budget: BudgetPolicy::Unlimited,
            progress_visibility: ProgressVisibility::Summary,
            exit_policy: ShellExitPolicy::ZeroSuccess,
            shell_capture: None,
            build_cache: None,
        };
        let invocation_envelope = ExecutionInvocationEnvelope {
            topology_kind: SmolStr::new("single"),
            root: InvocationRolePreview {
                kind: InvocationRoleKind::Root,
                role: SmolStr::new("build"),
                agent: Some(SmolStr::new("shell")),
                required: true,
            },
            children: Vec::new(),
            max_concurrency: None,
            fanout_limit: None,
            dynamic_fanout: false,
            mutation_policy: None,
            review_quorum: None,
        };
        let payload = StagePayload::of(PayloadMarkers {
            durable_sleep: false,
            synthesized: None,
            subworkflow: false,
            memory_snapshot: false,
        });
        let derived = derive_execution_class_from_parts(
            payload,
            &op,
            policies.sandbox.as_ref(),
            &BTreeMap::new(),
            &[],
        )
        .expect("valid stage execution class");
        let contract_hash = stage_contract_hash(
            &stage_id,
            &op,
            &[],
            &[],
            &policies,
            &invocation_envelope,
            derived.class,
        );
        let stage = ExecutionProgramStage {
            stage_id: stage_id.clone(),
            op,
            contract_hash,
            depends_on: Vec::new(),
            outputs: Vec::new(),
            policies,
            invocation_envelope,
            execution_class: derived.class,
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
        let mut stages = BTreeMap::new();
        stages.insert(stage_id, stage);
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
            stage_count: 1,
            edge_count: 0,
            review_loop_count: 0,
            sandbox_profile_count: 0,
            planned_invocation_count: 1,
            worktree_isolated: true,
            human_request_count: 0,
            external_input_channel_count: 0,
            memory_selector_count: 0,
            memory_writeback_count: 0,
            validation_criterion_count: 0,
        };
        let mut program = ExecutionProgram {
            schema_version: EXECUTION_PROGRAM_SCHEMA_VERSION,
            workflow_name: SmolStr::new("wire-interop-test"),
            source: source.clone(),
            program_hash: ContentHash::new([0u8; 32]),
            workflow_class: workflow_class_identity(&source, ContentHash::new([0u8; 32]), &stages),
            summary,
            workflow_budget: BudgetPolicy::Unlimited,
            bounds: Vec::new(),
            branch_routes: Vec::new(),
            max_concurrency: None,
            stages,
            edges: Vec::new(),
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
        program.program_hash = rederive_program_hash(&program);
        program.workflow_class =
            workflow_class_identity(&program.source, program.program_hash, &program.stages);
        serde_json::to_string(&program).expect("serialize ExecutionProgram")
    }

    #[test]
    fn assembled_dispatch_frame_and_capsule_round_trip_through_real_rust_wire_types() {
        let exec_ulid = Ulid::from_parts(1_730_000_000_000, 1);
        let att_ulid = Ulid::from_parts(1_730_000_000_001, 2);
        let cmd_ulid = Ulid::from_parts(1_730_000_000_002, 3);
        let decision = assemble_capsule_dispatch(&AssembleCapsuleDispatchCommand {
            program_json: sample_shell_program_json(),
            base_stage_id: "build".to_owned(),
            rendered_prompt: "echo hello-capsule".to_owned(),
            attempt_id: att_ulid.to_string(),
            execution_id: exec_ulid.to_string(),
            command_id: cmd_ulid.to_string(),
            lease_epoch: 1,
            placed_on: "node-live-1".to_owned(),
            worker_incarnation: 7,
            control_generation: 2,
            control_incarnation: 3,
            start_deadline_ms: Some(1_730_000_060_000),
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
            capsule_id_hex,
            occurrence_id_hex,
            capsule_object_id,
            capsule_bytes_b64,
            capsule_size_bytes,
            empty_tree_object_id,
            empty_tree_bytes_b64,
            dispatch_frame_json,
            ..
        } = decision
        else {
            panic!("expected Assembled, got {decision:?}");
        };

        // 1. Deserialize dispatch_frame_json directly via real `ControlToNodeFrame` (`deny_unknown_fields`).
        let parsed_frame: ControlToNodeFrame =
            serde_json::from_str(&dispatch_frame_json).expect("decode ControlToNodeFrame");
        let ControlToNodeFrame::Dispatch(kata_transport::types::DispatchFrame::Capsule(assignment)) =
            parsed_frame
        else {
            panic!("expected ControlToNodeFrame::Dispatch(Capsule)");
        };
        assert_eq!(assignment.attempt_id, att_ulid);
        assert_eq!(assignment.execution_id, exec_ulid);
        assert_eq!(assignment.command_id, Some(cmd_ulid));
        assert_eq!(assignment.lease_epoch, 1);
        assert_eq!(assignment.placed_on.as_str(), "node-live-1");
        assert_eq!(assignment.worker_incarnation, 7);
        assert_eq!(assignment.control_generation, 2);
        assert_eq!(assignment.control_incarnation, 3);
        assert_eq!(assignment.isolation, Some(IsolationClass::Oci));

        // 2. Deserialize canonical Capsule bytes directly and verify CapsuleId, OccurrenceId, ObjectId!
        let capsule_bytes = BASE64_STANDARD
            .decode(&capsule_bytes_b64)
            .expect("decode capsule b64");
        assert_eq!(capsule_bytes.len() as u64, capsule_size_bytes);
        let capsule: Capsule =
            serde_json::from_slice(&capsule_bytes).expect("decode canonical Capsule");
        assert_eq!(capsule.id(), assignment.capsule.id);
        assert_eq!(hex::encode(capsule.id().0.as_bytes()), capsule_id_hex);
        assert_eq!(capsule.occurrence(), assignment.occurrence_id);
        assert_eq!(
            hex::encode(capsule.occurrence().0.as_bytes()),
            occurrence_id_hex
        );
        let computed_oid = object_id_for_canonical_bytes(&capsule_bytes);
        assert_eq!(computed_oid, assignment.capsule.object);
        assert_eq!(hex::encode(computed_oid.as_bytes()), capsule_object_id);
        assert_eq!(assignment.capsule.size_bytes, capsule_size_bytes);

        // 3. Verify empty tree manifest bytes decode cleanly and match object id.
        let empty_tree_bytes = BASE64_STANDARD
            .decode(&empty_tree_bytes_b64)
            .expect("decode empty tree b64");
        assert_eq!(
            hex::encode(object_id_for_canonical_bytes(&empty_tree_bytes).as_bytes()),
            empty_tree_object_id
        );
    }

    #[test]
    fn control_do_effects_rpc_json_matches_real_rust_effects_rpc_protocol() {
        let exec_ulid = Ulid::from_parts(1_730_000_000_000, 9);
        let key_json = serde_json::json!({
            "execution_id": exec_ulid.to_string(),
            "invocation_id": null,
            "stage_name": null
        });

        let empty_tree_bytes = TreeManifest::new(Vec::new())
            .and_then(|m| m.manifest_bytes())
            .expect("empty tree");
        let empty_tree_ref = ArtifactRef::new(
            object_id_for_canonical_bytes(&empty_tree_bytes),
            empty_tree_bytes.len() as u64,
            ArtifactPrivacy::Public,
        );
        let empty_tree_ref_json = serde_json::to_value(&empty_tree_ref).expect("serialize ref");

        // Verify every request JSON shape emitted by ControlDO decodes into `EffectsRpcRequest`!
        let reqs = vec![
            serde_json::json!({ "method": "ping" }),
            serde_json::json!({ "method": "recorded_workspace_status", "key": key_json }),
            serde_json::json!({
                "method": "recorded_commit_text_diff",
                "base_commit": "0000000000000000000000000000000000000000",
                "head_commit": "1111111111111111111111111111111111111111",
                "max_bytes": 65536,
                "path": null
            }),
            serde_json::json!({
                "method": "commit_workspace_effect",
                "key": key_json,
                "expected_wc_commit": "abc123",
                "effect_tag": "eff-1"
            }),
            serde_json::json!({
                "method": "park_workspace_effect",
                "key": key_json,
                "expected_wc_commit": "abc123",
                "delivered_commit": "def456",
                "effect_tag": "eff-2"
            }),
            serde_json::json!({
                "method": "promote_workspace_effect",
                "key": key_json,
                "pin": { "pinned": "ccc" },
                "expected_wc_commit": "abc123",
                "delivered_commit": "def456",
                "effect_tag": "eff-3",
                "landing_branch": null
            }),
            serde_json::json!({
                "method": "park_workspace",
                "key": key_json,
                "label": "canary"
            }),
            serde_json::json!({
                "method": "promote_workspace",
                "key": key_json,
                "pin": "unpinned",
                "landing_branch": null
            }),
            serde_json::json!({
                "method": "apply_work_delta",
                "handle": {
                    "key": key_json,
                    "path": "/tmp/ws",
                    "backend": "Jj"
                },
                "expected_wc_commit": "abc123",
                "delta": {
                    "schema_version": 1,
                    "base": empty_tree_ref_json,
                    "changes": []
                },
                "effect_tag": "apply-1"
            }),
        ];
        for raw in reqs {
            let parsed: EffectsRpcRequest = serde_json::from_value(raw.clone())
                .unwrap_or_else(|err| panic!("failed to decode EffectsRpcRequest {raw}: {err}"));
            let _ = parsed.method_name();
        }

        // Verify ServerFrame::FinalOk and FinalErr wire shapes match ControlDO's unwrapper!
        let ok_frames = vec![
            ServerFrame::FinalOk(Box::new(EffectsRpcResponse::CommittedEffect {
                committed: CommittedEffect {
                    ref_name: "exec-1".to_owned(),
                    commit_sha: "c1".to_owned(),
                    new_wc_commit_id: "wc2".to_owned(),
                },
            })),
            ServerFrame::FinalOk(Box::new(EffectsRpcResponse::ParkedWorkspace {
                parked: ParkedWorkspace {
                    ref_name: "parked/1".to_owned(),
                    commit_sha: "c1".to_owned(),
                    identity: None,
                },
            })),
            ServerFrame::FinalOk(Box::new(EffectsRpcResponse::PromotedWorkspace {
                promoted: PromotedWorkspace {
                    ref_name: "main".to_owned(),
                    commit_sha: "c1".to_owned(),
                    identity: None,
                },
            })),
            ServerFrame::FinalOk(Box::new(EffectsRpcResponse::AppliedCandidate {
                applied: AppliedCandidate {
                    commit_id: "c2".to_owned(),
                    tree_id: "t2".to_owned(),
                },
            })),
            ServerFrame::FinalOk(Box::new(EffectsRpcResponse::RecordedTextDiff {
                diff: RecordedTextDiff {
                    text: "+hello\n".to_owned(),
                    truncated: false,
                },
            })),
            ServerFrame::FinalOk(Box::new(
                EffectsRpcResponse::OptionalRecordedWorkspaceStatus {
                    status: Some(RecordedWorkspaceStatus {
                        workspace_root: std::path::PathBuf::from("/ws"),
                        head: "h1".to_owned(),
                        tree_id: "t1".to_owned(),
                    }),
                },
            )),
            ServerFrame::FinalErr(WireRpcError::Kata(WireKataError {
                kind: "storage".to_owned(),
                message: "disk full".to_owned(),
            })),
        ];
        for sf in ok_frames {
            let encoded = serde_json::to_value(&sf).expect("encode ServerFrame");
            let frame_tag = encoded.get("frame").and_then(|v| v.as_str()).unwrap();
            assert!(frame_tag == "final_ok" || frame_tag == "final_err");
            let _roundtrip: ServerFrame =
                serde_json::from_value(encoded).expect("roundtrip ServerFrame");
        }

        // Verify CallbackRequest & CallbackResponse tags match ControlDO!
        let cb: CallbackRequest = serde_json::from_value(serde_json::json!({
            "cb": "request_presigned_put",
            "object_id": "aa".repeat(32),
            "size_bytes": 42
        }))
        .expect("decode CallbackRequest");
        assert!(matches!(cb, CallbackRequest::RequestPresignedPut { .. }));

        let cb_rep: CallbackResponse = serde_json::from_value(serde_json::json!({
            "cb_reply": "already_present",
            "object_id": "aa".repeat(32)
        }))
        .expect("decode CallbackResponse");
        assert!(matches!(cb_rep, CallbackResponse::AlreadyPresent { .. }));
        let _ = (
            CandidateTreePin::Pinned("ccc".to_owned()),
            ExecutionWorkspaceHandle {
                key: ExecutionWorkspaceKey::execution(exec_ulid),
                path: std::path::PathBuf::new(),
                backend: ExecutionWorkspaceBackend::Jj,
            },
        );
    }
}
