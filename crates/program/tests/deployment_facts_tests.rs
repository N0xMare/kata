//! Pure `DeploymentFacts` compilation & preflight checks in `kata-program`:
//! proves that `build_starlark_workflow_compiled_artifact_with_facts` judges
//! all four node fact classes (agents, ceilings, egress, environment) strictly
//! from the explicit `Option<&DeploymentFacts>` value without reading or
//! mutating process-global node state.

use std::collections::{BTreeMap, BTreeSet};

use kata_program::preflight::build_starlark_workflow_compiled_artifact_with_facts;
use kata_types::config::{AgentBackendConfig, AgentCredentialDecl, ContainmentConfig};
use kata_types::deployment_facts::DeploymentFacts;
use kata_types::execution_contract::EgressAuthority;
use kata_types::node_profile::{DEFAULT_NODE_BUDGET_CEILINGS, NodeBudgetCeilings};

fn full_facts(env_programs: Option<BTreeSet<String>>) -> DeploymentFacts {
    DeploymentFacts::new(
        ContainmentConfig {
            require_contained_model_stages: true,
        },
        NodeBudgetCeilings {
            capsule_memory_bytes: Some(512 * 1024 * 1024),
            capsule_process_count: Some(64),
            ..DEFAULT_NODE_BUDGET_CEILINGS
        },
        BTreeMap::from([(
            "default".to_string(),
            AgentBackendConfig::Harness {
                model: Some("claude-sonnet-4-6".to_string()),
                reasoning_effort: None,
                adapter: Some("nanocode_anthropic".to_string()),
                credential: Some(AgentCredentialDecl {
                    mode: "api_key".to_string(),
                    source: "env:ANTHROPIC_API_KEY".to_string(),
                }),
                env: BTreeMap::new(),
            },
        )]),
        BTreeSet::from([EgressAuthority::from_authority_str("api.example.com:443").unwrap()]),
        env_programs,
    )
}

const SAMPLE_PACK: &str = r#"
work = stage(
    id = "work",
    agent = "default",
    prompt = "inspect the tree",
    sandbox = sandbox_profile(workspace = "ro", net = "host", requires = ["sh", "git"]),
)
workflow("facts-demo", root = [work])
"#;

#[test]
fn explicit_facts_judge_all_four_classes_without_process_globals() {
    // Node-less (`None`): defers agents, ceilings, environment (egress is
    // inside the agent door for an agent stage).
    let nodeless =
        build_starlark_workflow_compiled_artifact_with_facts(SAMPLE_PACK, "demo.star", &[], None)
            .expect("node-less check succeeds and defers");
    assert!(
        nodeless.deferred_node_facts.iter().any(|f| f == "agents"),
        "expected agents deferred: {:?}",
        nodeless.deferred_node_facts
    );
    assert!(
        nodeless
            .deferred_node_facts
            .iter()
            .any(|f| f == "environment"),
        "expected environment deferred: {:?}",
        nodeless.deferred_node_facts
    );
    assert!(
        nodeless.preflight.stages[0].capsule_networks.is_empty(),
        "node-less check predicts no capsule network"
    );

    // Full deployment facts WITH bound environment programs: zero deferred
    // classes, and capsule network predicted from the explicit facts.
    let facts = full_facts(Some(BTreeSet::from(["sh".to_string(), "git".to_string()])));
    let judged = build_starlark_workflow_compiled_artifact_with_facts(
        SAMPLE_PACK,
        "demo.star",
        &[],
        Some(&facts),
    )
    .expect("full facts admit the pack");
    assert!(
        judged.deferred_node_facts.is_empty(),
        "full facts defer nothing, got {:?}",
        judged.deferred_node_facts
    );
    assert_eq!(judged.preflight.stages[0].capsule_networks.len(), 1);

    // Missing `git` in the deployment's bound environment: refused by name.
    let missing_git = full_facts(Some(BTreeSet::from(["sh".to_string()])));
    let err = build_starlark_workflow_compiled_artifact_with_facts(
        SAMPLE_PACK,
        "demo.star",
        &[],
        Some(&missing_git),
    )
    .expect_err("missing required program must be refused");
    assert!(
        err.to_string().contains("environment_requirement_unmet"),
        "expected environment_requirement_unmet, got {err}"
    );

    // Config-only facts (`environment_programs: None`): defers ONLY environment.
    let config_only = full_facts(None);
    let partial = build_starlark_workflow_compiled_artifact_with_facts(
        SAMPLE_PACK,
        "demo.star",
        &[],
        Some(&config_only),
    )
    .expect("config-only facts admit pack and defer environment");
    assert_eq!(partial.deferred_node_facts, vec!["environment".to_string()]);
}
