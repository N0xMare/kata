//! Deterministic regression tests for `GET /api/v1/deployment/facts`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use kata_api::server::ApiServer;
use kata_api::state::AppState;
use kata_core::{SubsystemHealth, SubsystemId, SystemHealth};
use kata_types::config::{AgentBackendConfig, AgentCredentialDecl, ApiConfig, ContainmentConfig};
use kata_types::deployment_facts::{
    DEPLOYMENT_FACTS_SCHEMA_VERSION, DeploymentFacts, DeploymentFactsDocument,
};
use kata_types::execution_contract::EgressAuthority;
use kata_types::node_profile::{DEFAULT_NODE_BUDGET_CEILINGS, NodeBudgetCeilings};
use tower::ServiceExt;

fn test_config() -> ApiConfig {
    ApiConfig {
        bind: "127.0.0.1:0".into(),
        auth: kata_types::config::ApiAuthConfig::Disabled {},
    }
}

fn fixture_facts() -> DeploymentFacts {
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
                provider: None,
                credential: Some(AgentCredentialDecl {
                    mode: "api_key".to_string(),
                    source: "env:ANTHROPIC_API_KEY".to_string(),
                }),
                env: BTreeMap::new(),
            },
        )]),
        BTreeSet::from([EgressAuthority::from_authority_str("api.example.com:443").unwrap()]),
        Some(BTreeSet::from(["sh".to_string(), "git".to_string()])),
    )
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn deployment_facts_endpoint_returns_200_with_verified_document() {
    let facts = fixture_facts();
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::new(health).with_deployment_facts(facts.clone());
    let router = ApiServer::build(&test_config(), state)
        .unwrap()
        .into_router();

    let req = Request::builder()
        .uri("/api/v1/deployment/facts")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let doc: DeploymentFactsDocument = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc.schema_version, DEPLOYMENT_FACTS_SCHEMA_VERSION);
    assert_eq!(doc.digest, facts.digest());
    let decoded = DeploymentFacts::from_document(doc).unwrap();
    assert_eq!(decoded, facts);
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn deployment_facts_endpoint_returns_503_when_not_wired() {
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::new(health);
    let router = ApiServer::build(&test_config(), state)
        .unwrap()
        .into_router();

    let req = Request::builder()
        .uri("/api/v1/deployment/facts")
        .body(Body::empty())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["error"], "deployment_facts_not_wired");
}
