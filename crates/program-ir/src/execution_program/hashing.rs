//! Stable hashing, hash material, and cache-key derivation for the checked
//! execution program.
//!
//! The domain-separated blake3 hashers that mint the workflow-class identity,
//! stage contract hashes, and prompt hashes, plus the whole-program hash
//! material structs and [`rederive_program_hash`].

use std::collections::BTreeMap;

use kata_types::bound::Bound;
use kata_types::budget::BudgetPolicy;
use kata_types::execution::{WORKFLOW_CLASS_IDENTITY_SCHEMA_VERSION, WorkflowClassIdentity};
use kata_types::execution_class::CheckedExecutionClass;
use kata_types::primitives::{ContentHash, FixedBytes};
use kata_types::review_loop::ReviewLoop;
use kata_types::sandbox::SandboxProfile;
use kata_types::workflow::{BranchRoute, StageId};
use serde::Serialize;
use smol_str::SmolStr;

use super::{
    EXECUTION_PROGRAM_SCHEMA_VERSION, ExecutionExternalInputChannels, ExecutionHumanRequestQueue,
    ExecutionInvocationEnvelope, ExecutionMemorySelectors, ExecutionMemoryWritebacks,
    ExecutionOutputContract, ExecutionProgram, ExecutionProgramEdge, ExecutionProgramSource,
    ExecutionProgramStage, ExecutionPromptRendering, ExecutionStageOp, ExecutionStageOpKind,
    ExecutionStagePolicies, ExecutionValidationCriteria, ExecutionWorkflowPattern,
};

fn is_unlimited_budget_policy(value: &BudgetPolicy) -> bool {
    matches!(value, BudgetPolicy::Unlimited)
}

/// Whole-program hash material hashed by [`hash_program_material`] during
/// lowering (`kata_program::execution_program::lowering`) and re-derived by
/// [`rederive_program_hash`].
#[derive(Serialize)]
pub struct ExecutionProgramHashMaterial {
    pub schema_version: u32,
    pub workflow_name: SmolStr,
    pub source: ExecutionProgramSource,
    pub summary: ExecutionProgramHashSummaryMaterial,
    #[serde(default, skip_serializing_if = "is_unlimited_budget_policy")]
    pub workflow_budget: BudgetPolicy,
    // Workflow-scope bounds fold into the program hash in
    // canonical order. Skipped when empty so a pack without bounds hashes
    // identically.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bounds: Vec<Bound>,
    // Branch routes fold into the program hash in canonical
    // order. Skipped when empty so a pack without branches hashes identically.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub branch_routes: Vec<BranchRoute>,
    // The workflow-level concurrency throttle folds into
    // the program hash. Skipped when `None` so pre-`parallel` packs hash
    // identically.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<u32>,
    pub stages: BTreeMap<StageId, ExecutionProgramStage>,
    pub edges: Vec<ExecutionProgramEdge>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub review_loops: Vec<ReviewLoop>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub sandbox_profiles: BTreeMap<String, SandboxProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<ExecutionProgramExtensionHashMaterial>,
}

/// Summary projection folded into [`ExecutionProgramHashMaterial`].
#[derive(Serialize)]
pub struct ExecutionProgramHashSummaryMaterial {
    pub stage_count: usize,
    pub edge_count: usize,
    pub review_loop_count: usize,
    pub sandbox_profile_count: usize,
    pub planned_invocation_count: usize,
    pub worktree_isolated: bool,
}

/// Lowered extension block folded into [`ExecutionProgramHashMaterial`].
#[derive(Serialize)]
pub struct ExecutionProgramExtensionHashMaterial {
    pub human_request_queue: ExecutionHumanRequestQueue,
    #[serde(skip_serializing_if = "ExecutionExternalInputChannels::is_empty")]
    pub external_input_channels: ExecutionExternalInputChannels,
    // The typed invocation-param specs fold into the program hash.
    // Skipped when empty so a pack without params hashes identically.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<kata_types::params::WorkflowParamSpec>,
    #[serde(skip_serializing_if = "ExecutionMemorySelectors::is_empty")]
    pub memory_selectors: ExecutionMemorySelectors,
    #[serde(skip_serializing_if = "ExecutionMemoryWritebacks::is_empty")]
    pub memory_writebacks: ExecutionMemoryWritebacks,
    #[serde(skip_serializing_if = "ExecutionValidationCriteria::is_empty")]
    pub validation_criteria: ExecutionValidationCriteria,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow_pattern: Option<ExecutionWorkflowPattern>,
}

/// RE-DERIVE the whole-program hash from an already-lowered [`ExecutionProgram`],
/// over exactly the material lowering hashed.
///
/// # Invariant
///
/// This is the ONLY way to learn whether a checked program's `program_hash` field
/// describes the program BODY carried beside it. `ExecutionProgram::program_hash` is
/// a plain `Deserialize` field, so on any program that came back off disk or off the
/// wire the header is a CLAIM about bytes, never a fact about them; the
/// admission chokepoint calls this and refuses a body that does not produce the hash it
/// carries (see `kata_workflow::admission::checked_admission`).
///
/// # Enforcement
///
/// Every input below is a field of the lowered program, and the material structs are
/// the SAME types the lowering pass fills — so a new hashed field cannot be added
/// above without appearing here as a missing-field compile error. The one thing the
/// compiler cannot pin is the `extensions` GATE, mirrored by
/// [`program_extensions_affect_identity`] over the lowered types; the corpus test
/// `every_library_pack_reproduces_its_own_program_hash`
/// (`crates/workflow/tests/program_body_hash.rs`) re-derives every pack in
/// `workflows/**` and is what actually holds the mirror honest.
///
/// `schema_version` is taken from the program rather than the current constant, so
/// re-derivation is a pure function of the program and stays correct for an older-schema
/// program the compatibility membrane is classifying.
pub fn rederive_program_hash(program: &ExecutionProgram) -> ContentHash {
    let extensions = program_extensions_affect_identity(program).then(|| {
        ExecutionProgramExtensionHashMaterial {
            human_request_queue: program.human_request_queue.clone(),
            external_input_channels: program.external_input_channels.clone(),
            memory_selectors: program.memory_selectors.clone(),
            memory_writebacks: program.memory_writebacks.clone(),
            validation_criteria: program.validation_criteria.clone(),
            workflow_pattern: program.workflow_pattern.clone(),
            params: program.params.clone(),
        }
    });
    hash_program_material(&ExecutionProgramHashMaterial {
        schema_version: program.schema_version,
        workflow_name: program.workflow_name.clone(),
        source: program.source.clone(),
        summary: ExecutionProgramHashSummaryMaterial {
            stage_count: program.summary.stage_count,
            edge_count: program.summary.edge_count,
            review_loop_count: program.summary.review_loop_count,
            sandbox_profile_count: program.summary.sandbox_profile_count,
            planned_invocation_count: program.summary.planned_invocation_count,
            worktree_isolated: program.summary.worktree_isolated,
        },
        stages: program.stages.clone(),
        edges: program.edges.clone(),
        workflow_budget: program.workflow_budget,
        bounds: program.bounds.clone(),
        branch_routes: program.branch_routes.clone(),
        max_concurrency: program.max_concurrency,
        review_loops: program.review_loops.clone(),
        sandbox_profiles: program.sandbox_profiles.clone(),
        extensions,
    })
}

/// `WorkflowExtensions::affects_execution_identity` over the LOWERED types — the
/// gate that decides whether the extension block is part of the hash material at
/// all (skipping it keeps pre-extension packs byte-identical).
///
/// The authoring predicate cannot be reused here: the lowering pass consumes
/// `WorkflowExtensions` and the decoded program only carries the lowered mirrors. The
/// per-field mapping is 1:1 (`execution_human_request_queue` and friends copy
/// `max_items` and map each item), so this is the same predicate over the same data.
fn program_extensions_affect_identity(program: &ExecutionProgram) -> bool {
    program.human_request_queue.max_items != 0
        || !program.human_request_queue.requests.is_empty()
        || !program.external_input_channels.channels.is_empty()
        || !program.memory_selectors.selectors.is_empty()
        || !program.memory_writebacks.writebacks.is_empty()
        || !program.validation_criteria.criteria.is_empty()
        || program.workflow_pattern.is_some()
        || !program.params.is_empty()
}

#[derive(Serialize)]
struct WorkflowClassHashMaterial<'a> {
    schema_version: u32,
    source: &'a ExecutionProgramSource,
    program_hash: ContentHash,
    stage_identities: Vec<WorkflowClassStageIdentity<'a>>,
}

#[derive(Serialize)]
struct WorkflowClassStageIdentity<'a> {
    stage_id: &'a StageId,
    prompt_hash: Option<ContentHash>,
    contract_hash: ContentHash,
}

pub fn workflow_class_identity(
    source: &ExecutionProgramSource,
    program_hash: ContentHash,
    stages: &BTreeMap<StageId, ExecutionProgramStage>,
) -> WorkflowClassIdentity {
    let stage_identities = stages
        .values()
        .map(|stage| WorkflowClassStageIdentity {
            stage_id: &stage.stage_id,
            prompt_hash: stage.op.prompt_hash,
            contract_hash: stage.contract_hash,
        })
        .collect::<Vec<_>>();
    WorkflowClassIdentity {
        schema_version: WORKFLOW_CLASS_IDENTITY_SCHEMA_VERSION,
        id: hash_stable_json_with_domain(
            b"kata.workflow.workflow_class.v1\0",
            &WorkflowClassHashMaterial {
                schema_version: WORKFLOW_CLASS_IDENTITY_SCHEMA_VERSION,
                source,
                program_hash,
                stage_identities,
            },
        ),
    }
}

#[derive(Serialize)]
struct PromptHashMaterial<'a> {
    schema_version: u32,
    prompt_rendering: ExecutionPromptRendering,
    prompt_template: &'a str,
}

pub fn prompt_template_hash(
    prompt_template: &str,
    prompt_rendering: ExecutionPromptRendering,
) -> Option<ContentHash> {
    if prompt_template.trim().is_empty() {
        return None;
    }

    Some(hash_stable_json_with_domain(
        b"kata.workflow.stage_prompt.v1\0",
        &PromptHashMaterial {
            schema_version: EXECUTION_PROGRAM_SCHEMA_VERSION,
            prompt_rendering,
            prompt_template,
        },
    ))
}

#[derive(Serialize)]
struct StageContractHashMaterial<'a> {
    schema_version: u32,
    stage_id: &'a StageId,
    op_kind: ExecutionStageOpKind,
    agent: &'a SmolStr,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_label: Option<&'a SmolStr>,
    // Fold the agent fallback panel into the stage contract hash so the
    // checked contract commits to the full ordered panel — every member the
    // dispatcher may advance to at failure-retry is authorized under this one
    // hash. Skip-if-empty keeps single-agent stages free of the field.
    #[serde(skip_serializing_if = "<[SmolStr]>::is_empty")]
    agent_panel: &'a [SmolStr],
    prompt_rendering: ExecutionPromptRendering,
    depends_on: &'a [StageId],
    outputs: &'a [ExecutionOutputContract],
    // The hashed seven-axis execution class is part of the checked stage
    // contract — a semantic-axis change (containment/network/issuance/…) rotates
    // stage identity even when the authoring knobs are byte-identical.
    execution_class: CheckedExecutionClass,
    policies: &'a ExecutionStagePolicies,
    invocation_envelope: &'a ExecutionInvocationEnvelope,
}

pub fn stage_contract_hash(
    stage_id: &StageId,
    op: &ExecutionStageOp,
    depends_on: &[StageId],
    outputs: &[ExecutionOutputContract],
    policies: &ExecutionStagePolicies,
    invocation_envelope: &ExecutionInvocationEnvelope,
    execution_class: CheckedExecutionClass,
) -> ContentHash {
    hash_stable_json_projected(
        b"kata.workflow.stage_contract.v1\0",
        &StageContractHashMaterial {
            schema_version: EXECUTION_PROGRAM_SCHEMA_VERSION,
            stage_id,
            op_kind: op.kind,
            agent: &op.agent,
            agent_label: op.agent_label.as_ref(),
            agent_panel: &op.agent_panel,
            prompt_rendering: op.prompt_rendering,
            depends_on,
            outputs,
            execution_class,
            policies,
            invocation_envelope,
        },
        // The only SandboxProfile inside a stage contract is the
        // inline ref carried in `policies.sandbox` — strip its placement brand.
        |material| {
            if let Some(policies) = material.get_mut("policies") {
                project_policies_sandbox(policies);
            }
        },
    )
}

/// Hash the whole-program material after stripping the out-of-hash placement
/// brand from EVERY SandboxProfile projection it embeds — the named
/// `sandbox_profiles` map AND each stage's inline `policies.sandbox`.
pub fn hash_program_material<T: Serialize>(value: &T) -> ContentHash {
    hash_stable_json_projected(
        b"kata.workflow.execution_program.v1\0",
        value,
        project_program_hash_material,
    )
}

fn hash_stable_json_with_domain<T: Serialize>(domain: &[u8], value: &T) -> ContentHash {
    let bytes = serde_json::to_vec(value).expect("execution program hash material serializes");
    hash_domain_bytes(domain, &bytes)
}

/// Serialize `value`, apply a placement-brand `project`ion to the resulting JSON
/// tree, then hash the projected bytes. The projection is the ONE place the
/// out-of-hash brand (`exec`) is removed from a hashed SandboxProfile —
/// see [`strip_sandbox_placement_brand`].
fn hash_stable_json_projected<T: Serialize>(
    domain: &[u8],
    value: &T,
    project: impl FnOnce(&mut serde_json::Value),
) -> ContentHash {
    let mut json = serde_json::to_value(value).expect("execution program hash material serializes");
    project(&mut json);
    let bytes = serde_json::to_vec(&json).expect("projected hash material serializes");
    hash_domain_bytes(domain, &bytes)
}

fn hash_domain_bytes(domain: &[u8], bytes: &[u8]) -> ContentHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
    let digest = hasher.finalize();
    FixedBytes::new(*digest.as_bytes())
}

/// Strip the out-of-hash PLACEMENT BRAND from a
/// serialized SandboxProfile projection: `exec` (the containment-provider brand,
/// a placement hint chosen after checking requirements — never authored
/// identity). `fs`/`net`/`secrets`/
/// `image` STAY: workspace + secret + toolchain-identity contract. The
/// `SandboxProfile` struct KEEPS `exec` for dispatch equality; only the HASH
/// projection drops it, so re-placing a stage onto another backend never
/// rotates a program or contract hash.
#[doc(hidden)]
pub fn strip_sandbox_placement_brand(profile: &mut serde_json::Value) {
    if let Some(obj) = profile.as_object_mut() {
        obj.remove("exec");
    }
}

/// Strip the placement brand from the inline SandboxRef carried in a hashed
/// `policies.sandbox` — a `{"kind":"inline","data":<profile>}` tag/content
/// shape. A `named` ref carries no profile bytes here; its profile is projected
/// in the whole-program `sandbox_profiles` map instead.
fn project_policies_sandbox(policies: &mut serde_json::Value) {
    if let Some(sandbox) = policies.get_mut("sandbox")
        && sandbox.get("kind").and_then(serde_json::Value::as_str) == Some("inline")
        && let Some(data) = sandbox.get_mut("data")
    {
        strip_sandbox_placement_brand(data);
    }
}

/// Strip the placement brand from EVERY SandboxProfile inside the whole-program
/// hash material: the named `sandbox_profiles` map (each value is a profile) and
/// each embedded stage's inline `policies.sandbox`.
///
/// A subworkflow stage's bound child needs no projection: `BoundChildProgram` serializes
/// as its `program_hash` alone (`bound_children`), and the child's hash already folds its
/// body under this same projection. `BoundChildProgram`'s invariant is what makes the
/// hash a sufficient stand-in — no value of that type holds a body that does not
/// re-derive it.
#[doc(hidden)]
pub fn project_program_hash_material(material: &mut serde_json::Value) {
    if let Some(profiles) = material
        .get_mut("sandbox_profiles")
        .and_then(serde_json::Value::as_object_mut)
    {
        for profile in profiles.values_mut() {
            strip_sandbox_placement_brand(profile);
        }
    }
    if let Some(stages) = material
        .get_mut("stages")
        .and_then(serde_json::Value::as_object_mut)
    {
        for stage in stages.values_mut() {
            if let Some(policies) = stage.get_mut("policies") {
                project_policies_sandbox(policies);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLACEMENT_BRAND: &[&str] = &["exec"];

    const HASHED_CONTRACT: &[&str] = &[
        "fs",
        "net",
        "image",
        "secrets",
        "locked",
        "toolchain",
        "rootfs",
        "requires",
        "isolation",
    ];

    fn every_field_profile() -> serde_json::Value {
        let profile = kata_types::sandbox::SandboxProfile {
            exec: kata_types::sandbox::ExecBackend::Oci,
            fs: kata_types::sandbox::FsPolicy::WorkspaceRw,
            net: kata_types::sandbox::NetPolicy::Offline,
            secrets: [(
                "TOKEN".to_string(),
                kata_types::sandbox::SecretRef::Env("TOKEN".to_string()),
            )]
            .into_iter()
            .collect(),
            locked: false,
            image: Some(kata_types::sandbox::SandboxImage {
                reference: "toolchain:1".to_string(),
                cpus: None,
                memory_mb: None,
                pids: None,
            }),
            toolchain: kata_types::sandbox::ToolchainRequirement::parse(
                "store:1111111111111111111111111111111111111111111111111111111111111111",
            ),
            rootfs: kata_types::sandbox::ToolchainRequirement::parse(
                "store:2222222222222222222222222222222222222222222222222222222222222222",
            ),
            requires: vec!["cargo".to_owned()],
            isolation: Some(kata_types::sandbox::IsolationClass::MicroVm),
        };
        serde_json::to_value(profile).expect("a sandbox profile serializes")
    }

    #[test]
    fn projection_classifies_every_sandbox_profile_field() {
        let profile = every_field_profile();
        let serialized: std::collections::BTreeSet<&str> = profile
            .as_object()
            .expect("a profile serializes to an object")
            .keys()
            .map(String::as_str)
            .collect();
        let classified: std::collections::BTreeSet<&str> = PLACEMENT_BRAND
            .iter()
            .chain(HASHED_CONTRACT.iter())
            .copied()
            .collect();
        assert_eq!(serialized, classified);
    }

    #[test]
    fn projection_strips_only_the_placement_brand() {
        let profile = every_field_profile;
        let mut p = profile();
        strip_sandbox_placement_brand(&mut p);
        let obj = p.as_object().unwrap();
        for brand in PLACEMENT_BRAND {
            assert!(!obj.contains_key(*brand));
        }
        for kept in HASHED_CONTRACT {
            assert!(obj.contains_key(*kept));
        }
    }

    #[test]
    fn the_contract_hash_is_a_live_component_of_the_operation_identity() {
        use kata_types::execution_contract::{
            ActionExecutor, ExecuteOperation, OperationContract, RuntimeOperation,
        };
        use kata_types::workflow::StageId;

        let id = |contract: kata_types::primitives::ContentHash| {
            OperationContract::new(
                StageId(smol_str::SmolStr::new("s")),
                RuntimeOperation::Execute(ExecuteOperation {
                    executor: ActionExecutor::Command,
                    contract_hash: contract,
                }),
            )
            .id()
        };
        let a = kata_types::primitives::ContentHash::new([0x11; 32]);
        let b = kata_types::primitives::ContentHash::new([0x22; 32]);
        assert_ne!(id(a), id(b));
        assert_eq!(id(a), id(a));
    }
}
