//! Per-route-group authorization, v2 token constraint enforcement, and durable
//! `api_audit_log` proofs for the signed-token API.
//!
//! Asserts the full 4-tier RBAC matrix (`Viewer < Submitter < Operator < Admin`):
//!
//! * `Viewer`: read-only `GET` routes and read-only `/ops/*`, denied `403` on
//!   all mutations and `GET /api/v1/audit`.
//! * `Submitter`: `Viewer` + execution submit/cancel/pause/resume/external-inputs,
//!   agent runs, memory writes, and `/ops/{run,pause,resume,cancel}`; denied `403`
//!   on `Operator` human-gate mutations and `Admin` routes.
//! * `Operator`: `Submitter` + human-gate approvals/rejections/promote/park/
//!   human-request-answer/factory/discharge_stop/forge_reconcile; denied `403` on
//!   `GET /api/v1/audit`, trigger mutations, remote `/system/status`, and
//!   unclassified routes.
//! * `Admin`: `Operator` + `GET /api/v1/audit`, `POST`/`DELETE /api/v1/triggers`,
//!   remote `/system/status`, and fail-closed unclassified routes.
//! * Per-token `allowed_workflows` and `allowed_repos` fail-closed (`403`) at
//!   execution admission (`POST /api/v1/executions` and `POST /api/v1/ops/run`),
//!   tampered token constraints reject `401`, and allowed submissions persist
//!   `submitted_by` and `principal_spend_cap_micros`.
//! * Durable `api_audit_log` persists every mutating request and `401`/`403`
//!   refusal without leaking bearer tokens, queryable via `GET /api/v1/audit`.

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{self, Method, Request, StatusCode};
use kata_api::server::ApiServer;
use kata_api::state::AppState;
use kata_core::operational::ApiAuditEntry;
use kata_core::{SubsystemHealth, SubsystemId, SystemHealth};
use kata_crypto::api_token::{ApiTokenConstraints, mint_api_token_with_constraints};
use kata_crypto::{SigningKey, encode_api_token, mint_api_token};
use kata_types::config::{ApiAuthConfig, ApiConfig};
use kata_types::identity::ApiScope;
use rusqlite::{Connection, OpenFlags};
use smol_str::SmolStr;
use tower::ServiceExt;

kata_eval_child::eval_child_entry!();

/// A syntactically-valid ULID for the `{id}` path segment.
const EID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

/// Deterministic home signing key.
fn home_key() -> SigningKey {
    SigningKey::from_seed([7u8; 32])
}

/// A DIFFERENT key, standing in for a forger who does not hold the home key.
fn attacker_key() -> SigningKey {
    SigningKey::from_seed([0xAAu8; 32])
}

fn verifying_key_file(hex_key: &str) -> std::path::PathBuf {
    let parent = std::env::temp_dir().join("kata-test-verifying-keys");
    std::fs::create_dir_all(&parent).expect("verifying-key parent");
    let file = tempfile::NamedTempFile::new_in(&parent).expect("create verifying-key file");
    std::fs::write(file.path(), hex_key).expect("write verifying-key file");
    file.into_temp_path()
        .keep()
        .expect("persist verifying-key file")
}

fn signed_config() -> ApiConfig {
    let hex_key = hex::encode(home_key().verifying_key().to_bytes());
    ApiConfig {
        bind: "127.0.0.1:0".into(),
        auth: ApiAuthConfig::SignedToken {
            verifying_key_env: None,
            verifying_key_file: Some(verifying_key_file(&hex_key)),
        },
    }
}

fn disabled_config() -> ApiConfig {
    ApiConfig {
        bind: "127.0.0.1:0".into(),
        auth: ApiAuthConfig::Disabled {},
    }
}

fn test_state() -> AppState {
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    AppState::new(health).with_runtime_status("authz-test-node")
}

/// A `Bearer` header carrying a token minted at `scope` by the home key.
fn bearer(scope: ApiScope) -> String {
    bearer_for(scope, "authz-test", ApiTokenConstraints::default())
}

fn bearer_for(scope: ApiScope, issued_for: &str, constraints: ApiTokenConstraints) -> String {
    let issued_at = chrono::Utc::now() - chrono::Duration::hours(1);
    let token = mint_api_token_with_constraints(
        &home_key(),
        scope,
        issued_for,
        issued_at,
        None,
        constraints,
    )
    .expect("mint token");
    format!("Bearer {}", encode_api_token(&token))
}

/// A `Bearer` header carrying an otherwise well-formed `Submitter` token signed by
/// the WRONG key — a forgery the verifying key must reject.
fn forged_bearer() -> String {
    let issued_at = chrono::Utc::now() - chrono::Duration::hours(1);
    let token = mint_api_token(
        &attacker_key(),
        ApiScope::Submitter,
        "forger",
        issued_at,
        None,
    )
    .expect("mint forged token");
    format!("Bearer {}", encode_api_token(&token))
}

/// Fire one request through a freshly-built server and return only the status.
async fn status(cfg: &ApiConfig, method: Method, uri: &str, bearer: Option<&str>) -> StatusCode {
    let server = ApiServer::build(cfg, test_state()).expect("server builds");
    let router = server.into_router();

    let is_post = method == Method::POST;
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(value) = bearer {
        builder = builder.header(http::header::AUTHORIZATION, value);
    }
    let body = if is_post {
        builder = builder.header(http::header::CONTENT_TYPE, "application/json");
        Body::from("{}")
    } else {
        Body::empty()
    };
    let req = builder.body(body).unwrap();
    router.oneshot(req).await.unwrap().status()
}

/// A matched route whose scope fails closed to `Admin`.
const FAIL_CLOSED_ROUTE: &str = "/api/v1/ops/not-an-operation";

/// The human-gate mutation routes (`Operator` scope), as `(method, uri)`.
fn human_gate_routes() -> Vec<(Method, String)> {
    vec![
        (Method::POST, format!("/api/v1/executions/{EID}/approve")),
        (Method::POST, format!("/api/v1/approvals/{EID}/approve")),
        (Method::POST, format!("/api/v1/executions/{EID}/steer")),
        (Method::POST, format!("/api/v1/executions/{EID}/reject")),
        (Method::POST, format!("/api/v1/executions/{EID}/promote")),
        (Method::POST, format!("/api/v1/executions/{EID}/park")),
        (
            Method::POST,
            format!("/api/v1/executions/{EID}/human-request-answer"),
        ),
        (
            Method::POST,
            format!("/api/v1/executions/{EID}/factory/apply"),
        ),
        (
            Method::POST,
            format!("/api/v1/executions/{EID}/factory/finalize"),
        ),
    ]
}

// (a) A SUBMITTER token is REJECTED (403) on every human-gate route.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn operate_token_is_forbidden_on_human_gate_routes() {
    let cfg = signed_config();
    let submitter = bearer(ApiScope::Submitter);
    for (method, uri) in human_gate_routes() {
        let got = status(&cfg, method.clone(), &uri, Some(&submitter)).await;
        assert_eq!(
            got,
            StatusCode::FORBIDDEN,
            "{method} {uri} must 403 for a Submitter token"
        );
    }
}

// (a) A SUBMITTER token is REJECTED (403) on a route that fails closed to Admin.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn operate_token_is_forbidden_on_a_fail_closed_route() {
    let cfg = signed_config();
    let submitter = bearer(ApiScope::Submitter);
    let got = status(&cfg, Method::POST, FAIL_CLOSED_ROUTE, Some(&submitter)).await;
    assert_eq!(
        got,
        StatusCode::FORBIDDEN,
        "a fail-closed route must 403 for Submitter"
    );
}

// (a)+ The unified `/ops/{operation}` route closes the escalation hole: a
// SUBMITTER token cannot POST /ops/approve to resolve its own gate, but CAN
// POST /ops/run.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn operate_token_cannot_reach_approve_via_ops_route() {
    let cfg = signed_config();
    let submitter = bearer(ApiScope::Submitter);

    for op in [
        "approve",
        "reject",
        "promote",
        "discharge_stop",
        "forge_reconcile",
    ] {
        let got = status(
            &cfg,
            Method::POST,
            &format!("/api/v1/ops/{op}"),
            Some(&submitter),
        )
        .await;
        assert_eq!(
            got,
            StatusCode::FORBIDDEN,
            "/ops/{op} must 403 for a Submitter token"
        );
    }

    for op in [
        "run",
        "wait",
        "pause",
        "resume",
        "cancel",
        "stage_output",
        "candidate_diff",
        "cluster_status",
    ] {
        let got = status(
            &cfg,
            Method::POST,
            &format!("/api/v1/ops/{op}"),
            Some(&submitter),
        )
        .await;
        assert_ne!(
            got,
            StatusCode::FORBIDDEN,
            "/ops/{op} must not 403 for Submitter"
        );
        assert_ne!(got, StatusCode::UNAUTHORIZED);
    }
}

// (b) A VIEWER (and SUBMITTER) token is ACCEPTED on read routes.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn operate_token_is_accepted_on_operate_routes() {
    let cfg = signed_config();
    let viewer = bearer(ApiScope::Viewer);
    for uri in ["/api/v1/executions", "/api/v1/workers"] {
        let got = status(&cfg, Method::GET, uri, Some(&viewer)).await;
        assert_eq!(got, StatusCode::OK, "GET {uri} must be accepted for Viewer");
    }
    for uri in [
        format!("/api/v1/executions/{EID}/graph"),
        format!("/api/v1/executions/{EID}/timeline"),
        format!("/api/v1/executions/{EID}/diff"),
    ] {
        let got = status(&cfg, Method::GET, &uri, Some(&viewer)).await;
        assert_ne!(
            got,
            StatusCode::UNAUTHORIZED,
            "GET {uri} must authenticate for Viewer"
        );
        assert_ne!(
            got,
            StatusCode::FORBIDDEN,
            "GET {uri} must be authorized for Viewer"
        );
    }
}

#[tokio::test]
async fn installed_discovery_status_is_public_but_non_mutating() {
    let got = status(&signed_config(), Method::GET, "/api/v1/system/status", None).await;
    assert_eq!(got, StatusCode::OK);
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn the_attachment_handshake_on_a_remote_bind_requires_admin() {
    let hex_key = hex::encode(home_key().verifying_key().to_bytes());
    let remote = ApiConfig {
        bind: "0.0.0.0:0".into(),
        auth: ApiAuthConfig::SignedToken {
            verifying_key_env: None,
            verifying_key_file: Some(verifying_key_file(&hex_key)),
        },
    };
    let uri = "/api/v1/system/status";
    for scope in [ApiScope::Viewer, ApiScope::Submitter, ApiScope::Operator] {
        assert_eq!(
            status(&remote, Method::GET, uri, Some(&bearer(scope))).await,
            StatusCode::FORBIDDEN,
            "a {scope:?} token cannot read the handshake on a remote bind"
        );
    }
    assert_eq!(
        status(&remote, Method::GET, uri, Some(&forged_bearer())).await,
        StatusCode::UNAUTHORIZED,
        "a forged token is not authenticated"
    );
    assert_eq!(
        status(&remote, Method::GET, uri, None).await,
        StatusCode::UNAUTHORIZED,
        "no token is not authenticated"
    );
    assert_eq!(
        status(&remote, Method::GET, uri, Some(&bearer(ApiScope::Admin))).await,
        StatusCode::OK,
        "an Admin token reads the handshake"
    );
}

// (c) An OPERATOR token is accepted on the human-gate routes.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn approve_token_is_accepted_on_human_gate_routes() {
    let cfg = signed_config();
    let operator = bearer(ApiScope::Operator);
    for (method, uri) in human_gate_routes() {
        let got = status(&cfg, method.clone(), &uri, Some(&operator)).await;
        assert_ne!(got, StatusCode::UNAUTHORIZED, "{method} {uri} authz");
        assert_ne!(
            got,
            StatusCode::FORBIDDEN,
            "{method} {uri} must be accepted for an Operator token"
        );
    }
}

// (d) A fail-closed route requires ADMIN: an OPERATOR token is rejected, an
// ADMIN token is accepted.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn a_fail_closed_route_requires_admin_scope() {
    let cfg = signed_config();

    let operator = bearer(ApiScope::Operator);
    let got = status(&cfg, Method::POST, FAIL_CLOSED_ROUTE, Some(&operator)).await;
    assert_eq!(
        got,
        StatusCode::FORBIDDEN,
        "a fail-closed route must 403 for an Operator token"
    );

    let admin = bearer(ApiScope::Admin);
    let got = status(&cfg, Method::POST, FAIL_CLOSED_ROUTE, Some(&admin)).await;
    assert_ne!(got, StatusCode::UNAUTHORIZED);
    assert_ne!(
        got,
        StatusCode::FORBIDDEN,
        "a fail-closed route must be accepted for an Admin token"
    );
}

// (e) The loopback Disabled {} path allows everything with no token.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn disabled_auth_allows_every_route_without_a_token() {
    let cfg = disabled_config();
    let got = status(&cfg, Method::GET, "/api/v1/workers", None).await;
    assert_eq!(got, StatusCode::OK);
    for (method, uri) in human_gate_routes() {
        let got = status(&cfg, method.clone(), &uri, None).await;
        assert_ne!(
            got,
            StatusCode::UNAUTHORIZED,
            "{method} {uri} under Disabled"
        );
        assert_ne!(got, StatusCode::FORBIDDEN, "{method} {uri} under Disabled");
    }
    let got = status(&cfg, Method::POST, FAIL_CLOSED_ROUTE, None).await;
    assert_ne!(got, StatusCode::UNAUTHORIZED);
    assert_ne!(got, StatusCode::FORBIDDEN);
}

// (g) Deleted routes answer generic 404.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn deleted_routes_answer_the_routers_generic_not_found() {
    let admin = bearer(ApiScope::Admin);
    for (cfg, token) in [
        (signed_config(), Some(admin.as_str())),
        (disabled_config(), None),
    ] {
        let never = status(&cfg, Method::POST, "/api/v1/never-registered", token).await;
        assert_eq!(never, StatusCode::NOT_FOUND);
        for uri in [
            "/api/v1/admin/prune".to_string(),
            format!("/api/v1/executions/{EID}/factory/preview"),
        ] {
            let got = status(&cfg, Method::POST, &uri, token).await;
            assert_eq!(got, never, "POST {uri} must answer the generic 404");
        }
        let never_get = status(&cfg, Method::GET, "/never-registered", token).await;
        assert_eq!(never_get, StatusCode::NOT_FOUND);
        for uri in [
            "/",
            "/api/v1/agents/demo",
            "/api/v1/workflows",
            "/api/v1/workflows/demo",
        ] {
            let got = status(&cfg, Method::GET, uri, token).await;
            assert_eq!(got, never_get, "GET {uri} must answer the generic 404");
        }
        let post_to_an_execution = status(
            &cfg,
            Method::POST,
            &format!("/api/v1/executions/{EID}"),
            token,
        )
        .await;
        let got = status(
            &cfg,
            Method::POST,
            "/api/v1/executions/signal-with-start",
            token,
        )
        .await;
        assert_eq!(
            got, post_to_an_execution,
            "POST /api/v1/executions/signal-with-start must answer what a POST to any \
             execution id answers"
        );
    }
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn webhook_ingress_is_signature_authenticated_and_fails_closed() {
    let hex_key = hex::encode(home_key().verifying_key().to_bytes());
    let remote = ApiConfig {
        bind: "0.0.0.0:0".into(),
        auth: ApiAuthConfig::SignedToken {
            verifying_key_env: None,
            verifying_key_file: Some(verifying_key_file(&hex_key)),
        },
    };
    for cfg in [signed_config(), remote, disabled_config()] {
        for bearer in [None, Some(forged_bearer())] {
            let got = status(
                &cfg,
                Method::POST,
                "/api/v1/webhooks/github",
                bearer.as_deref(),
            )
            .await;
            assert_eq!(
                got,
                StatusCode::SERVICE_UNAVAILABLE,
                "an unconfigured ingress fails closed on {}",
                cfg.bind
            );
        }
    }
}

/// The trigger routes: listing is `Viewer`, registering and removing is `Admin`.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn trigger_routes_list_at_operate_and_mutate_at_admin() {
    let cfg = signed_config();
    let viewer = bearer(ApiScope::Viewer);
    let submitter = bearer(ApiScope::Submitter);
    let operator = bearer(ApiScope::Operator);
    let admin = bearer(ApiScope::Admin);
    let got = status(&cfg, Method::GET, "/api/v1/triggers", Some(&viewer)).await;
    assert_ne!(got, StatusCode::UNAUTHORIZED);
    assert_ne!(got, StatusCode::FORBIDDEN, "GET /triggers is Viewer");
    for (method, uri) in [
        (Method::POST, "/api/v1/triggers"),
        (Method::DELETE, "/api/v1/triggers/nightly"),
    ] {
        for token in [&viewer, &submitter, &operator] {
            assert_eq!(
                status(&cfg, method.clone(), uri, Some(token)).await,
                StatusCode::FORBIDDEN,
                "{method} {uri} must 403 below Admin"
            );
        }
        let got = status(&cfg, method.clone(), uri, Some(&admin)).await;
        assert_ne!(got, StatusCode::UNAUTHORIZED);
        assert_ne!(got, StatusCode::FORBIDDEN, "{method} {uri} accepts Admin");
        assert_eq!(
            status(&cfg, method.clone(), uri, None).await,
            StatusCode::UNAUTHORIZED,
            "{method} {uri} needs a token"
        );
    }
}

// (f) A forged / corrupt signature is rejected with 401.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn forged_or_corrupt_signature_is_rejected() {
    let cfg = signed_config();

    let got = status(&cfg, Method::GET, "/api/v1/workers", Some(&forged_bearer())).await;
    assert_eq!(got, StatusCode::UNAUTHORIZED, "a forged token must 401");

    let mut corrupt = bearer(ApiScope::Submitter);
    corrupt.push('x');
    let got = status(&cfg, Method::GET, "/api/v1/workers", Some(&corrupt)).await;
    assert_eq!(got, StatusCode::UNAUTHORIZED, "a corrupt token must 401");
}

// Full 4-tier matrix across Viewer / Submitter / Operator / Admin routes.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn four_tier_rbac_matrix_enforces_exact_monotone_boundaries() {
    let cfg = signed_config();
    let tokens = [
        (ApiScope::Viewer, bearer(ApiScope::Viewer)),
        (ApiScope::Submitter, bearer(ApiScope::Submitter)),
        (ApiScope::Operator, bearer(ApiScope::Operator)),
        (ApiScope::Admin, bearer(ApiScope::Admin)),
    ];
    let routes: Vec<(Method, String, ApiScope)> = vec![
        (Method::GET, "/api/v1/executions".into(), ApiScope::Viewer),
        (Method::GET, "/api/v1/workers".into(), ApiScope::Viewer),
        (Method::POST, "/api/v1/ops/list".into(), ApiScope::Viewer),
        (
            Method::POST,
            "/api/v1/executions".into(),
            ApiScope::Submitter,
        ),
        (
            Method::POST,
            format!("/api/v1/executions/{EID}/cancel"),
            ApiScope::Submitter,
        ),
        (
            Method::POST,
            format!("/api/v1/executions/{EID}/pause"),
            ApiScope::Submitter,
        ),
        (Method::POST, "/api/v1/ops/run".into(), ApiScope::Submitter),
        (
            Method::POST,
            format!("/api/v1/executions/{EID}/approve"),
            ApiScope::Operator,
        ),
        (
            Method::POST,
            "/api/v1/ops/approve".into(),
            ApiScope::Operator,
        ),
        (
            Method::POST,
            "/api/v1/ops/discharge_stop".into(),
            ApiScope::Operator,
        ),
        (Method::GET, "/api/v1/audit".into(), ApiScope::Admin),
        (Method::POST, "/api/v1/triggers".into(), ApiScope::Admin),
        (
            Method::DELETE,
            "/api/v1/triggers/nightly".into(),
            ApiScope::Admin,
        ),
    ];

    for (method, uri, required) in routes {
        for (held, token) in &tokens {
            let got = status(&cfg, method.clone(), &uri, Some(token)).await;
            if held.permits(required) {
                assert_ne!(
                    got,
                    StatusCode::UNAUTHORIZED,
                    "{held:?} must authenticate for {method} {uri}"
                );
                assert_ne!(
                    got,
                    StatusCode::FORBIDDEN,
                    "{held:?} must be permitted on {method} {uri} (requires {required:?})"
                );
            } else {
                assert_eq!(
                    got,
                    StatusCode::FORBIDDEN,
                    "{held:?} must be 403 Forbidden on {method} {uri} (requires {required:?})"
                );
            }
        }
    }
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn allowlist_enforcement_tamper_rejection_principal_persistence_and_durable_audit_log() {
    let stack = common::boot_executor();
    let cfg = signed_config();
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, Arc::clone(&stack.executor))
        .with_eval_child_program(kata_eval_child::EvalChildProgram::this_executable())
        .with_runtime_status("rbac-audit-node")
        .with_repo_name("org/allowed-repo");
    let router = ApiServer::build(&cfg, state)
        .expect("server builds")
        .into_router();

    let allowed_bundle = common::source_bundle_for_starlark(
        "s = stage(id = \"s\", prompt = \"hi\")\nworkflow(\"ci-gate\", root = [s])\n",
    );
    let forbidden_bundle = common::source_bundle_for_starlark(
        "s = stage(id = \"s\", prompt = \"hi\")\nworkflow(\"prod-deploy\", root = [s])\n",
    );

    // 1. Submitter token constrained to workflow "ci-gate", repo "org/allowed-repo", cap $2.50.
    let raw_submitter = bearer_for(
        ApiScope::Submitter,
        "alice",
        ApiTokenConstraints {
            allowed_repos: Some(vec![SmolStr::new("org/allowed-repo")]),
            allowed_workflows: Some(vec![SmolStr::new("ci-gate")]),
            spend_cap_micros: Some(2_500_000),
        },
    );
    let wrong_repo_token = bearer_for(
        ApiScope::Submitter,
        "bob",
        ApiTokenConstraints {
            allowed_repos: Some(vec![SmolStr::new("org/other-repo")]),
            allowed_workflows: Some(vec![SmolStr::new("ci-gate")]),
            spend_cap_micros: None,
        },
    );
    let admin_token = bearer_for(
        ApiScope::Admin,
        "root-admin",
        ApiTokenConstraints::default(),
    );
    let operator_token = bearer_for(
        ApiScope::Operator,
        "ops-user",
        ApiTokenConstraints::default(),
    );

    // 2. Tampered constraint on an otherwise valid token -> 401 Unauthorized.
    let mut tampered = mint_api_token_with_constraints(
        &home_key(),
        ApiScope::Submitter,
        "alice",
        chrono::Utc::now() - chrono::Duration::hours(1),
        None,
        ApiTokenConstraints {
            allowed_repos: Some(vec![SmolStr::new("org/allowed-repo")]),
            allowed_workflows: Some(vec![SmolStr::new("ci-gate")]),
            spend_cap_micros: Some(2_500_000),
        },
    )
    .expect("mint tampered base token");
    tampered.allowed_workflows = None; // tamper after signing
    let tampered_bearer = format!("Bearer {}", encode_api_token(&tampered));
    let tampered_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/executions")
                .header(http::header::AUTHORIZATION, &tampered_bearer)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "source_bundle": forbidden_bundle }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tampered_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Disallowed workflow on POST /api/v1/executions -> 403 Forbidden.
    let bad_wf_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/executions")
                .header(http::header::AUTHORIZATION, &raw_submitter)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "source_bundle": forbidden_bundle }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_wf_resp.status(), StatusCode::FORBIDDEN);

    // 4. Disallowed workflow on POST /api/v1/ops/run -> 403 Forbidden.
    let bad_op_wf_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/ops/run")
                .header(http::header::AUTHORIZATION, &raw_submitter)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "source_bundle": forbidden_bundle }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_op_wf_resp.status(), StatusCode::FORBIDDEN);

    // 5. Disallowed repo on POST /api/v1/executions -> 403 Forbidden.
    let bad_repo_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/executions")
                .header(http::header::AUTHORIZATION, &wrong_repo_token)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "source_bundle": allowed_bundle }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_repo_resp.status(), StatusCode::FORBIDDEN);

    // 6. Allowed workflow & repo -> 202 Accepted and persists `submitted_by` + `principal_spend_cap_micros`.
    let ok_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/executions")
                .header(http::header::AUTHORIZATION, &raw_submitter)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "source_bundle": allowed_bundle }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::ACCEPTED);
    let ok_bytes = axum::body::to_bytes(ok_resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_bytes).unwrap();
    let exec_id = ulid::Ulid::from_string(ok_json["id"].as_str().unwrap()).unwrap();

    // Independent read-only SQLite verification of `execution_lifecycle` columns.
    let db_path = stack
        .db
        .path()
        .expect("on-disk operational.db")
        .to_path_buf();
    let ro = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (submitted_by, spend_cap): (Option<String>, Option<i64>) = ro
        .query_row(
            "SELECT submitted_by, principal_spend_cap_micros FROM execution_lifecycle WHERE execution_id = ?1",
            [exec_id.to_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(submitted_by.as_deref(), Some("alice"));
    assert_eq!(spend_cap, Some(2_500_000));

    // 7. Non-admin GET /api/v1/audit -> 403 Forbidden (and itself audited!).
    let ops_audit = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/audit")
                .header(http::header::AUTHORIZATION, &operator_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ops_audit.status(), StatusCode::FORBIDDEN);

    // 8. Admin GET /api/v1/audit -> 200 OK with full durable rows & query filtering.
    let admin_audit = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/audit?limit=50")
                .header(http::header::AUTHORIZATION, &admin_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(admin_audit.status(), StatusCode::OK);
    let audit_bytes = axum::body::to_bytes(admin_audit.into_body(), 256 * 1024)
        .await
        .unwrap();
    let entries: Vec<ApiAuditEntry> = serde_json::from_slice(&audit_bytes).unwrap();
    assert!(
        entries.len() >= 6,
        "expected >= 6 audited requests (1x401, 3x403 allowlist, 1x202 allow, 1x403 audit), got {}",
        entries.len()
    );
    // Security invariant: raw bearer tokens MUST NEVER appear in any audit row.
    let raw_secret_fragment = &raw_submitter["Bearer ".len()..];
    for entry in &entries {
        assert!(!entry.detail.contains(raw_secret_fragment));
        assert!(!entry.principal.contains(raw_secret_fragment));
    }
    assert!(entries.iter().any(|e| {
        e.principal == "alice"
            && e.status_code == 202
            && e.decision == "allow"
            && e.target_id.as_deref() == Some(&exec_id.to_string())
    }));
    assert!(entries.iter().any(|e| {
        e.principal == "alice"
            && e.status_code == 403
            && e.decision == "deny"
            && e.detail.contains("allowed_workflows")
    }));
    assert!(entries.iter().any(|e| {
        e.principal == "bob"
            && e.status_code == 403
            && e.decision == "deny"
            && e.detail.contains("allowed_repos")
    }));
    assert!(entries.iter().any(|e| {
        e.principal == "ops-user" && e.route_template == "/api/v1/audit" && e.status_code == 403
    }));

    // Verify `?principal=bob&method=POST` filtering works accurately.
    let bob_audit = router
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/audit?principal=bob&method=POST")
                .header(http::header::AUTHORIZATION, &admin_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_audit.status(), StatusCode::OK);
    let bob_bytes = axum::body::to_bytes(bob_audit.into_body(), 64 * 1024)
        .await
        .unwrap();
    let bob_entries: Vec<ApiAuditEntry> = serde_json::from_slice(&bob_bytes).unwrap();
    assert_eq!(bob_entries.len(), 1);
    assert_eq!(bob_entries[0].principal, "bob");
    assert_eq!(bob_entries[0].status_code, 403);
}

#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn direct_agent_run_enforces_rbac_allowlists_and_persists_principal_atomically() {
    let stack =
        common::boot_executor_for_agent_run("default", kata_test_utils::MockAgentBackend::new());
    let cfg = signed_config();
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, Arc::clone(&stack.executor))
        .with_runtime_status("agent-rbac-node")
        .with_repo_name("org/allowed-repo");
    let router = ApiServer::build(&cfg, state)
        .expect("server builds")
        .into_router();

    let body_json = serde_json::json!({
        "agent": "default",
        "prompt": "say hello"
    })
    .to_string();

    // 1. Viewer cannot call POST /api/v1/agents/run -> 403.
    let viewer = bearer_for(ApiScope::Viewer, "viewer-1", ApiTokenConstraints::default());
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/agents/run")
                .header(http::header::AUTHORIZATION, &viewer)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body_json.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 2. Submitter restricted to `allowed_workflows = ["ci-gate"]` cannot escape
    //    into direct agent runs -> 403 Forbidden (fail-closed).
    let wf_restricted = bearer_for(
        ApiScope::Submitter,
        "alice-wf-only",
        ApiTokenConstraints {
            allowed_repos: Some(vec![SmolStr::new("org/allowed-repo")]),
            allowed_workflows: Some(vec![SmolStr::new("ci-gate")]),
            spend_cap_micros: Some(1_000_000),
        },
    );
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/agents/run")
                .header(http::header::AUTHORIZATION, &wf_restricted)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body_json.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 3. Submitter with empty `allowed_workflows = []` -> 403 Forbidden.
    let empty_wf = bearer_for(
        ApiScope::Submitter,
        "alice-empty-wf",
        ApiTokenConstraints {
            allowed_repos: None,
            allowed_workflows: Some(Vec::new()),
            spend_cap_micros: None,
        },
    );
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/agents/run")
                .header(http::header::AUTHORIZATION, &empty_wf)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body_json.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 4. Submitter restricted to a different repo -> 403 Forbidden.
    let bad_repo = bearer_for(
        ApiScope::Submitter,
        "bob-bad-repo",
        ApiTokenConstraints {
            allowed_repos: Some(vec![SmolStr::new("org/other-repo")]),
            allowed_workflows: None,
            spend_cap_micros: Some(1_000_000),
        },
    );
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/agents/run")
                .header(http::header::AUTHORIZATION, &bad_repo)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body_json.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 5. Submitter explicitly permitting `api.agent_run` + `org/allowed-repo`
    //    with a spend cap -> 200 OK AND persists `(submitted_by, principal_spend_cap_micros)`
    //    atomically on `execution_lifecycle` + records `target_id` in `api_audit_log`.
    let permitted = bearer_for(
        ApiScope::Submitter,
        "agent-caller",
        ApiTokenConstraints {
            allowed_repos: Some(vec![SmolStr::new("org/allowed-repo")]),
            allowed_workflows: Some(vec![SmolStr::new("api.agent_run")]),
            spend_cap_micros: Some(3_500_000),
        },
    );
    let ok_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/agents/run")
                .header(http::header::AUTHORIZATION, &permitted)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_bytes = axum::body::to_bytes(ok_resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_bytes).unwrap();
    let run_id = ulid::Ulid::from_string(ok_json["run_id"].as_str().unwrap()).unwrap();

    // Independent read-only SQLite verification of `execution_lifecycle` + `api_audit_log`.
    let db_path = stack
        .db
        .path()
        .expect("on-disk operational.db")
        .to_path_buf();
    let ro = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let (submitted_by, spend_cap): (Option<String>, Option<i64>) = ro
        .query_row(
            "SELECT submitted_by, principal_spend_cap_micros
               FROM execution_lifecycle WHERE execution_id = ?1",
            [run_id.to_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(submitted_by.as_deref(), Some("agent-caller"));
    assert_eq!(spend_cap, Some(3_500_000));

    let audit_allow_count: i64 = ro
        .query_row(
            "SELECT COUNT(*) FROM api_audit_log
              WHERE principal = 'agent-caller'
                AND route_template = '/api/v1/agents/run'
                AND target_id = ?1
                AND status_code = 200
                AND decision = 'allow'",
            [run_id.to_string()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(audit_allow_count, 1);

    let audit_deny_count: i64 = ro
        .query_row(
            "SELECT COUNT(*) FROM api_audit_log
              WHERE route_template = '/api/v1/agents/run'
                AND status_code = 403
                AND decision = 'deny'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(audit_deny_count, 4);
}
