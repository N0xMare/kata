//! End-to-end tests for `kata check --against <file|url>` and
//! `KataClient::deployment_facts()`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tokio::process::Command;

use kata_api::server::ApiServer;
use kata_api::state::AppState;
use kata_core::{SubsystemHealth, SubsystemId, SystemHealth};
use kata_types::config::{AgentBackendConfig, AgentCredentialDecl, ApiConfig, ContainmentConfig};
use kata_types::deployment_facts::{DEPLOYMENT_FACTS_DIGEST_MISMATCH, DeploymentFacts};
use kata_types::execution_contract::EgressAuthority;
use kata_types::node_profile::{DEFAULT_NODE_BUDGET_CEILINGS, NodeBudgetCeilings};

fn sample_facts(env_programs: Option<BTreeSet<String>>) -> DeploymentFacts {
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

const WORKFLOW_STAR: &str = r#"
work = stage(
    id = "work",
    agent = "default",
    prompt = "inspect the tree",
    sandbox = sandbox_profile(workspace = "ro", net = "host", requires = ["sh", "git"]),
)
workflow("against-demo", root = [work])
"#;

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn kata_check_against_live_url_and_file_judges_all_classes() {
    let dir = tempfile::tempdir().unwrap();
    let pack_path = dir.path().join("demo.star");
    std::fs::write(&pack_path, WORKFLOW_STAR).unwrap();

    // 1. Live HTTP server serving GET /api/v1/deployment/facts (with sh + git).
    let facts = sample_facts(Some(BTreeSet::from(["sh".to_string(), "git".to_string()])));
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::new(health).with_deployment_facts(facts.clone());
    let server = ApiServer::build(
        &ApiConfig {
            bind: "127.0.0.1:0".into(),
            auth: kata_types::config::ApiAuthConfig::Disabled {},
        },
        state,
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let _task = server.spawn_on(listener);

    // SDK round-trip verifies digest and fields.
    let client = kata_client::KataClient::new(&base_url).unwrap();
    let fetched = client.deployment_facts().await.unwrap();
    assert_eq!(fetched, facts);

    // CLI `kata check --against <url> --format json`: passes with ZERO deferred facts.
    let bin = env!("CARGO_BIN_EXE_kata");
    let output = Command::new(bin)
        .env_remove("KATA_CONFIG")
        .args([
            "--format",
            "json",
            "check",
            pack_path.to_str().unwrap(),
            "--against",
            &base_url,
        ])
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "expected success; stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["data"]["passed"], true);
    let deferred = envelope["data"]["deferred_node_facts"]
        .as_array()
        .map_or(0, Vec::len);
    assert_eq!(
        deferred, 0,
        "checking --against a booted deployment defers nothing: {envelope}"
    );

    // 2. Local JSON file missing `git`: CLI refuses with `environment_requirement_unmet`.
    let missing_git_path = dir.path().join("missing-git.json");
    let missing_git = sample_facts(Some(BTreeSet::from(["sh".to_string()])));
    std::fs::write(&missing_git_path, missing_git.to_json_pretty().unwrap()).unwrap();
    let refused = Command::new(bin)
        .env_remove("KATA_CONFIG")
        .args([
            "check",
            pack_path.to_str().unwrap(),
            "--against",
            missing_git_path.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !refused.status.success(),
        "missing required program must fail"
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("environment_requirement_unmet"),
        "expected environment_requirement_unmet in stderr, got: {stderr}"
    );

    // 3. Tampered JSON file: CLI refuses naming `deployment_facts_digest_mismatch`.
    let tampered_path = dir.path().join("tampered.json");
    let mut tampered_doc = facts.to_document();
    tampered_doc.containment.require_contained_model_stages = false;
    std::fs::write(
        &tampered_path,
        serde_json::to_string_pretty(&tampered_doc).unwrap(),
    )
    .unwrap();
    let tampered = Command::new(bin)
        .env_remove("KATA_CONFIG")
        .args([
            "check",
            pack_path.to_str().unwrap(),
            "--against",
            tampered_path.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(!tampered.status.success(), "tampered facts must fail");
    let tampered_err = String::from_utf8_lossy(&tampered.stderr);
    assert!(
        tampered_err.contains(DEPLOYMENT_FACTS_DIGEST_MISMATCH),
        "expected {DEPLOYMENT_FACTS_DIGEST_MISMATCH} in stderr, got: {tampered_err}"
    );

    // 4. Simultaneous `--against` and `--config`: refused as usage.
    let cfg_path = dir.path().join("kata.toml");
    std::fs::write(&cfg_path, "").unwrap();
    let both = Command::new(bin)
        .args([
            "check",
            pack_path.to_str().unwrap(),
            "--against",
            missing_git_path.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .await
        .unwrap();
    assert!(!both.status.success(), "--against + --config must fail");
    assert!(
        String::from_utf8_lossy(&both.stderr).contains("cannot specify both"),
        "expected mutual-exclusion refusal, got: {}",
        String::from_utf8_lossy(&both.stderr)
    );
}
