//! Signed, scoped bearer-token authentication + 4-tier RBAC authorization.
//!
//! Each protected request must present an `Authorization: Bearer <token>` whose
//! `<token>` is a v2 [`kata_types::identity::ApiToken`] minted by the main's
//! ed25519 signing key. The middleware:
//!
//! 1. verifies the token's signature against the configured verifying key
//!    (rejecting forged, tampered, or expired tokens with `401`), then
//! 2. classifies the matched route into a required
//!    [`ApiScope`][kata_types::identity::ApiScope] and rejects the request with
//!    `403` when the token's authenticated scope is insufficient, and
//! 3. attaches [`VerifiedApiToken`] (carrying `allowed_repos`,
//!    `allowed_workflows`, and `spend_cap_micros`) alongside [`ApiPrincipal`] so
//!    execution admission enforces per-token allowlists fail-closed and persists
//!    per-principal spend caps.
//!
//! The scope ladder is `Admin ⊇ Operator ⊇ Submitter ⊇ Viewer`:
//! * `Viewer` — read-only `GET` endpoints (excluding `GET /api/v1/audit`).
//! * `Submitter` — `Viewer` + execution submit/cancel/pause/resume/external-inputs,
//!   one-shot agent runs, memory writes, and MCP submit/observe operations.
//! * `Operator` — `Submitter` + human-gate approvals/rejections, promote, park,
//!   human-request answers, factory apply/finalize, `discharge_stop`, and
//!   `forge_reconcile`.
//! * `Admin` — `Operator` + webhook trigger mutations (`POST`/`DELETE /triggers`),
//!   `GET /api/v1/audit`, remote `GET /api/v1/system/status`, and the fail-closed
//!   default for any unclassified protected route.
//!
//! The `ApiAuthConfig::Disabled` loopback-dev path is handled in
//! [`crate::server`]: it never installs this middleware, so loopback requests
//! need no token.

use std::path::Path;
use std::sync::Arc;

use axum::Json;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use kata_crypto::{VerifyingKey, decode_api_token, verify_api_token};
use kata_op_contract::Operation;
use kata_types::config::ApiAuthConfig;
use kata_types::error::{KataError, KataResult};
use kata_types::identity::ApiScope;
use serde_json::{Value, json};
use smol_str::SmolStr;

use crate::op_dispatch::operation_required_scope;

/// WHO a protected request is, as far as its transport PROVED it — the request
/// extension the approve / reject handlers read and record on the decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiPrincipal(pub kata_types::approval::ApprovalPrincipal);

/// Authenticated v2 token claims attached to request extensions after signature
/// and validity verification succeed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedApiToken {
    pub scope: ApiScope,
    pub issued_for: SmolStr,
    pub allowed_repos: Option<Vec<SmolStr>>,
    pub allowed_workflows: Option<Vec<SmolStr>>,
    pub spend_cap_micros: Option<u64>,
}

/// Metadata attached to response extensions so [`crate::server`]'s audit
/// middleware can persist exact principal/scope/decision/detail without ever
/// re-parsing bearer tokens or response bodies.
#[derive(Clone, Debug)]
pub(crate) struct AuditMetadata {
    pub principal: String,
    pub scope: String,
    pub decision: String,
    pub detail: String,
    pub target_id: Option<String>,
}

/// Optional target identifier attached by handlers (e.g. a newly minted
/// execution ULID on `POST /api/v1/executions`) for the audit middleware.
#[derive(Clone, Debug)]
pub(crate) struct AuditTargetId(pub String);

/// Optional denial detail attached by handlers that return `403 Forbidden`
/// (e.g. workflow/repo allowlist refusal) for the audit middleware.
#[derive(Clone, Debug)]
pub(crate) struct AuditDenialDetail(pub String);

/// Optional structured audit detail attached by handlers (e.g. steering/guidance
/// length and BLAKE3 digest — never raw guidance text) for the audit middleware.
#[derive(Clone, Debug)]
pub(crate) struct AuditDetail(pub String);

/// Enforce token-signed `allowed_workflows` and `allowed_repos` constraints at
/// execution admission (fail-closed).
pub(crate) fn enforce_admission_constraints(
    token: Option<&VerifiedApiToken>,
    workflow_name: &str,
    target_repo: Option<&str>,
) -> Result<(), String> {
    let Some(token) = token else {
        return Ok(());
    };
    if let Some(allowed_workflows) = token.allowed_workflows.as_deref()
        && !allowed_workflows
            .iter()
            .any(|name| name.as_str() == workflow_name)
    {
        return Err(format!(
            "workflow {workflow_name:?} is not permitted by token allowed_workflows"
        ));
    }
    if let Some(allowed_repos) = token.allowed_repos.as_deref() {
        let Some(repo) = target_repo.filter(|r| !r.trim().is_empty()) else {
            return Err(
                "token restricts allowed_repos, but no target repository is configured on this node"
                    .to_owned(),
            );
        };
        if !allowed_repos.iter().any(|allowed| allowed.as_str() == repo) {
            return Err(format!(
                "repository {repo:?} is not permitted by token allowed_repos"
            ));
        }
    }
    Ok(())
}

/// Build a `403 Forbidden` response for an admission-policy refusal, tagged
/// with [`AuditDenialDetail`] so the audit middleware persists the refusal cause.
pub(crate) fn forbidden_policy(reason: String) -> Response {
    let mut resp = (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "forbidden",
            "reason": reason,
        })),
    )
        .into_response();
    resp.extensions_mut().insert(AuditDenialDetail(reason));
    resp
}

/// The disabled-auth (loopback-only) path's principal layer: attach
/// `UnauthenticatedLoopback`, which states that no identity was proved.
pub async fn loopback_principal(mut req: Request, next: Next) -> Response {
    req.extensions_mut().insert(ApiPrincipal(
        kata_types::approval::ApprovalPrincipal::UnauthenticatedLoopback,
    ));
    let mut resp = next.run(req).await;
    let status = resp.status();
    let target_id = resp
        .extensions()
        .get::<AuditTargetId>()
        .map(|t| t.0.clone());
    let denial = resp
        .extensions()
        .get::<AuditDenialDetail>()
        .map(|d| d.0.clone());
    let custom_detail = resp.extensions().get::<AuditDetail>().map(|d| d.0.clone());
    let decision = if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        "deny"
    } else {
        "allow"
    };
    let detail = denial
        .or(custom_detail)
        .unwrap_or_else(|| format!("status {}", status.as_u16()));
    resp.extensions_mut().insert(AuditMetadata {
        principal: "loopback".to_owned(),
        scope: "loopback".to_owned(),
        decision: decision.to_owned(),
        detail,
        target_id,
    });
    resp
}

/// Authentication state captured by the protected-route middleware: the
/// verifying key every presented token's signature is checked against.
#[derive(Clone, Debug)]
pub struct ApiAuthState {
    verifying_key: Arc<VerifyingKey>,
}

impl ApiAuthState {
    /// Build protected-route auth state from API auth config.
    ///
    /// Only [`ApiAuthConfig::SignedToken`] reaches here — [`crate::server`]
    /// skips the middleware entirely for the loopback-only
    /// [`ApiAuthConfig::Disabled`] path.
    pub fn from_config(config: &ApiAuthConfig) -> KataResult<Self> {
        match config {
            ApiAuthConfig::Disabled {} => Err(KataError::Config(
                "api.auth.type = \"disabled\" does not build authenticated middleware".into(),
            )),
            ApiAuthConfig::SignedToken {
                verifying_key_env,
                verifying_key_file,
                ..
            } => {
                let verifying_key = match (verifying_key_env, verifying_key_file) {
                    (Some(env), None) => read_verifying_key_env(env)?,
                    (None, Some(path)) => read_verifying_key_file(path)?,
                    (None, None) => {
                        return Err(KataError::Config(
                            "api.auth.type = \"signed_token\" requires verifying_key_env or \
                             verifying_key_file"
                                .into(),
                        ));
                    }
                    (Some(_), Some(_)) => {
                        return Err(KataError::Config(
                            "api.auth.type = \"signed_token\" must configure at most one \
                             verifying-key source"
                                .into(),
                        ));
                    }
                };
                Ok(Self {
                    verifying_key: Arc::new(verifying_key),
                })
            }
        }
    }
}

/// Verify the presented token and authorize it against the matched route's
/// required scope.
///
/// Returns `401` for a missing / malformed / forged / expired token and `403`
/// for a valid token whose authenticated scope is insufficient for the route.
pub async fn auth_middleware(
    State(auth): State<ApiAuthState>,
    mut req: Request,
    next: Next,
) -> Response {
    // The required scope is computed from the matched route *template* (so
    // dynamic ids never leak into the classification) plus, for the unified
    // `/ops/{operation}` route, the concrete operation name.
    let required = required_scope(
        req.method(),
        req.extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str),
        req.uri().path(),
    );

    let auth_header = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    let token_str = match auth_header {
        Some(value) if value.starts_with("Bearer ") => {
            let token = value["Bearer ".len()..].trim();
            if token.is_empty() {
                return unauthorized("empty bearer token");
            }
            token
        }
        Some(_) => return unauthorized("invalid authorization scheme, expected Bearer"),
        None => return unauthorized("missing Authorization header"),
    };

    // Authenticate the token (signature + validity window) BEFORE trusting any
    // claimed field — least of all its scope.
    let Ok(token) = decode_api_token(token_str) else {
        return unauthorized("malformed bearer token");
    };
    if verify_api_token(&auth.verifying_key, &token, chrono::Utc::now()).is_err() {
        return unauthorized("invalid or expired bearer token");
    }

    // Authorize: the authenticated scope must sit at or above the route's
    // required scope on the ladder.
    if !token.scope.permits(required) {
        return forbidden_scope(&token.issued_for, required, token.scope);
    }

    let principal_name = token.issued_for.to_string();
    let scope_name = token.scope.as_str().to_owned();

    // The label and constraints the SIGNATURE binds — proved, not claimed —
    // travel on request extensions into handlers.
    req.extensions_mut().insert(ApiPrincipal(
        kata_types::approval::ApprovalPrincipal::Token {
            issued_for: principal_name.clone(),
        },
    ));
    req.extensions_mut().insert(VerifiedApiToken {
        scope: token.scope,
        issued_for: token.issued_for,
        allowed_repos: token.allowed_repos,
        allowed_workflows: token.allowed_workflows,
        spend_cap_micros: token.spend_cap_micros,
    });

    let mut resp = next.run(req).await;
    let status = resp.status();
    let target_id = resp
        .extensions()
        .get::<AuditTargetId>()
        .map(|t| t.0.clone());
    let denial = resp
        .extensions()
        .get::<AuditDenialDetail>()
        .map(|d| d.0.clone());
    let custom_detail = resp.extensions().get::<AuditDetail>().map(|d| d.0.clone());
    let decision = if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        "deny"
    } else {
        "allow"
    };
    let detail = denial
        .or(custom_detail)
        .unwrap_or_else(|| format!("status {}", status.as_u16()));
    resp.extensions_mut().insert(AuditMetadata {
        principal: principal_name,
        scope: scope_name,
        decision: decision.to_owned(),
        detail,
        target_id,
    });
    resp
}

/// Classify a matched route into the [`ApiScope`] required to reach it.
///
/// Keyed on the matched-route *template* (`matched`) so dynamic path segments
/// (execution ids, agent names) never influence the decision. The unified
/// `POST /api/v1/ops/{operation}` route is special-cased: its required scope is
/// read from the concrete operation name in `uri_path` via
/// [`operation_required_scope`].
///
/// **Fail-closed**: any protected route not matched below — including a route
/// with no `MatchedPath` (`matched == None`) — defaults to [`ApiScope::Admin`].
/// A newly-added protected route is therefore unreachable until it is classified
/// here, never silently reachable at a lower tier.
fn required_scope(method: &Method, matched: Option<&str>, uri_path: &str) -> ApiScope {
    let Some(matched) = matched else {
        return ApiScope::Admin;
    };
    match (method, matched) {
        // --- VIEWER: read-only GET endpoints (excluding /api/v1/audit) ----
        (
            &Method::GET,
            "/api/v1/executions"
            | "/api/v1/executions/compare"
            | "/api/v1/executions/{id}"
            | "/api/v1/executions/{id}/graph"
            | "/api/v1/executions/{id}/timeline"
            | "/api/v1/executions/{id}/diff"
            | "/api/v1/executions/{id}/workspace"
            | "/api/v1/executions/{id}/stages/{stage}/output"
            | "/api/v1/approvals"
            | "/api/v1/agents"
            | "/api/v1/agents/run"
            | "/api/v1/events"
            | "/api/v1/memory"
            | "/api/v1/memory/{id}"
            | "/api/v1/version"
            | "/api/v1/deployment/facts"
            | "/api/v1/workers"
            | "/api/v1/workspace"
            | "/api/v1/triggers",
        ) => ApiScope::Viewer,

        // --- SUBMITTER: workload-driving mutations ------------------------
        (
            &Method::POST,
            "/api/v1/executions"
            | "/api/v1/executions/{id}/cancel"
            | "/api/v1/executions/{id}/pause"
            | "/api/v1/executions/{id}/resume"
            | "/api/v1/executions/{id}/external-inputs"
            | "/api/v1/agents/run"
            | "/api/v1/memory",
        ) => ApiScope::Submitter,

        // --- OPERATOR: human-gate & lifecycle-authority mutations ---------
        (
            &Method::POST,
            "/api/v1/executions/{id}/approve"
            | "/api/v1/executions/{id}/reject"
            | "/api/v1/executions/{id}/steer"
            | "/api/v1/executions/{id}/promote"
            | "/api/v1/executions/{id}/park"
            | "/api/v1/executions/{id}/human-request-answer"
            | "/api/v1/executions/{id}/factory/apply"
            | "/api/v1/executions/{id}/factory/finalize"
            | "/api/v1/approvals/{gate_id}/approve",
        ) => ApiScope::Operator,

        // --- ADMIN: trigger mutations and durable audit log reads ---------
        #[allow(clippy::match_same_arms)]
        (&Method::GET, "/api/v1/audit")
        | (&Method::POST, "/api/v1/triggers")
        | (&Method::DELETE, "/api/v1/triggers/{id}") => ApiScope::Admin,

        // --- Unified operation route: scope is per-operation --------------
        (&Method::POST, "/api/v1/ops/{operation}") => ops_required_scope(uri_path),

        // Fail closed: an unclassified protected route requires Admin.
        _ => ApiScope::Admin,
    }
}

/// Required scope for the unified `POST /api/v1/ops/{operation}` route: read the
/// concrete operation from the path and defer to [`operation_required_scope`].
/// An unknown operation name fails closed to [`ApiScope::Admin`] (the route
/// handler will separately return `404`).
fn ops_required_scope(uri_path: &str) -> ApiScope {
    uri_path
        .strip_prefix("/api/v1/ops/")
        .and_then(|rest| rest.split('/').next())
        .and_then(operation_from_name)
        .map_or(ApiScope::Admin, operation_required_scope)
}

/// Resolve a path segment to an [`Operation`] via the contract's snake_case
/// serde representation — the same resolution [`crate::rest::ops`] uses, so the
/// authz classification cannot drift from the route's own dispatch.
fn operation_from_name(name: &str) -> Option<Operation> {
    serde_json::from_value(Value::String(name.to_string())).ok()
}

fn read_verifying_key_env(env: &str) -> KataResult<VerifyingKey> {
    let hex = std::env::var(env).map_err(|_| {
        KataError::Config(format!("api auth verifying-key env var {env} is not set"))
    })?;
    parse_verifying_key(&hex, format!("api auth verifying-key env var {env}"))
}

fn read_verifying_key_file(path: &Path) -> KataResult<VerifyingKey> {
    // The verifying key is PUBLIC, so — unlike a shared secret / signing key —
    // it carries no file-permission requirement.
    let hex = std::fs::read_to_string(path).map_err(|e| {
        KataError::Config(format!(
            "failed to read api auth verifying-key file {}: {e}",
            path.display()
        ))
    })?;
    parse_verifying_key(
        &hex,
        format!("api auth verifying-key file {}", path.display()),
    )
}

fn parse_verifying_key(hex_str: &str, source: String) -> KataResult<VerifyingKey> {
    let hex_str = hex_str.trim();
    if hex_str.is_empty() {
        return Err(KataError::Config(format!("{source} is empty")));
    }
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut bytes).map_err(|e| {
        KataError::Config(format!(
            "{source} must be a 64-char hex-encoded ed25519 public key: {e}"
        ))
    })?;
    VerifyingKey::from_bytes(bytes)
        .map_err(|e| KataError::Config(format!("{source} is not a valid ed25519 public key: {e}")))
}

fn unauthorized(reason: &str) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized", "reason": reason })),
    )
        .into_response();
    resp.extensions_mut().insert(AuditMetadata {
        principal: "anonymous".to_owned(),
        scope: "none".to_owned(),
        decision: "deny".to_owned(),
        detail: reason.to_owned(),
        target_id: None,
    });
    resp
}

fn forbidden_scope(principal: &str, required: ApiScope, held: ApiScope) -> Response {
    let mut resp = (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "forbidden",
            "reason": "insufficient token scope for this route",
            "required_scope": required,
            "token_scope": held,
        })),
    )
        .into_response();
    resp.extensions_mut().insert(AuditMetadata {
        principal: principal.to_owned(),
        scope: held.as_str().to_owned(),
        decision: "deny".to_owned(),
        detail: format!(
            "insufficient token scope: required {}, held {}",
            required.as_str(),
            held.as_str()
        ),
        target_id: None,
    });
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unclassified_route_fails_closed_to_admin() {
        assert_eq!(
            required_scope(&Method::GET, None, "/whatever"),
            ApiScope::Admin
        );
        assert_eq!(
            required_scope(
                &Method::DELETE,
                Some("/api/v1/some/new/route"),
                "/api/v1/some/new/route"
            ),
            ApiScope::Admin
        );
    }

    #[test]
    fn operate_routes_classify_as_operate() {
        // Read-only routes require Viewer.
        assert_eq!(
            required_scope(
                &Method::GET,
                Some("/api/v1/executions"),
                "/api/v1/executions"
            ),
            ApiScope::Viewer
        );
        for tmpl in [
            "/api/v1/executions/compare",
            "/api/v1/executions/{id}/graph",
            "/api/v1/executions/{id}/timeline",
            "/api/v1/executions/{id}/diff",
        ] {
            assert_eq!(
                required_scope(&Method::GET, Some(tmpl), "/api/v1/executions/01H/x"),
                ApiScope::Viewer,
                "{tmpl} must require Viewer"
            );
        }
        // Removed server-side workflow discovery route fails closed to Admin.
        assert_eq!(
            required_scope(&Method::GET, Some("/api/v1/workflows"), "/api/v1/workflows"),
            ApiScope::Admin
        );
        // Audit log reads require Admin.
        assert_eq!(
            required_scope(&Method::GET, Some("/api/v1/audit"), "/api/v1/audit"),
            ApiScope::Admin
        );
        // Workload-driving mutations require Submitter.
        assert_eq!(
            required_scope(
                &Method::POST,
                Some("/api/v1/executions"),
                "/api/v1/executions"
            ),
            ApiScope::Submitter
        );
        assert_eq!(
            required_scope(
                &Method::POST,
                Some("/api/v1/executions/{id}/external-inputs"),
                "/api/v1/executions/01H/external-inputs"
            ),
            ApiScope::Submitter
        );
        for tmpl in [
            "/api/v1/executions/{id}/cancel",
            "/api/v1/executions/{id}/pause",
            "/api/v1/executions/{id}/resume",
        ] {
            assert_eq!(
                required_scope(&Method::POST, Some(tmpl), "/api/v1/executions/01H/x"),
                ApiScope::Submitter,
                "{tmpl} must require Submitter"
            );
        }
    }

    #[test]
    fn human_gate_routes_classify_as_approve() {
        for tmpl in [
            "/api/v1/executions/{id}/approve",
            "/api/v1/executions/{id}/reject",
            "/api/v1/executions/{id}/steer",
            "/api/v1/executions/{id}/promote",
            "/api/v1/executions/{id}/park",
            "/api/v1/executions/{id}/human-request-answer",
            "/api/v1/executions/{id}/factory/apply",
            "/api/v1/executions/{id}/factory/finalize",
            "/api/v1/approvals/{gate_id}/approve",
        ] {
            assert_eq!(
                required_scope(&Method::POST, Some(tmpl), "/api/v1/executions/01H/x"),
                ApiScope::Operator,
                "{tmpl} must require Operator"
            );
        }
    }

    #[test]
    fn an_unclassified_route_classifies_as_admin() {
        assert_eq!(
            required_scope(
                &Method::POST,
                Some("/api/v1/never-classified"),
                "/api/v1/never-classified"
            ),
            ApiScope::Admin
        );
        assert_eq!(
            required_scope(&Method::POST, None, "/api/v1/never-classified"),
            ApiScope::Admin
        );
    }

    #[test]
    fn trigger_routes_read_at_operate_and_mutate_at_admin() {
        assert_eq!(
            required_scope(&Method::GET, Some("/api/v1/triggers"), "/api/v1/triggers"),
            ApiScope::Viewer
        );
        assert_eq!(
            required_scope(&Method::POST, Some("/api/v1/triggers"), "/api/v1/triggers"),
            ApiScope::Admin
        );
        assert_eq!(
            required_scope(
                &Method::DELETE,
                Some("/api/v1/triggers/{id}"),
                "/api/v1/triggers/nightly"
            ),
            ApiScope::Admin
        );
    }

    #[test]
    fn ops_route_scope_is_per_operation() {
        let tmpl = Some("/api/v1/ops/{operation}");
        for op in [
            "observe",
            "check",
            "author",
            "list",
            "wait",
            "stage_output",
            "candidate_diff",
            "cluster_status",
        ] {
            assert_eq!(
                required_scope(&Method::POST, tmpl, &format!("/api/v1/ops/{op}")),
                ApiScope::Viewer,
                "/ops/{op} must require Viewer"
            );
        }
        for op in ["run", "pause", "resume", "cancel"] {
            assert_eq!(
                required_scope(&Method::POST, tmpl, &format!("/api/v1/ops/{op}")),
                ApiScope::Submitter,
                "/ops/{op} must require Submitter"
            );
        }
        for op in [
            "approve",
            "reject",
            "promote",
            "discharge_stop",
            "forge_reconcile",
        ] {
            assert_eq!(
                required_scope(&Method::POST, tmpl, &format!("/api/v1/ops/{op}")),
                ApiScope::Operator,
                "/ops/{op} must require Operator"
            );
        }
        assert_eq!(
            required_scope(&Method::POST, tmpl, "/api/v1/ops/bogus"),
            ApiScope::Admin
        );
    }

    #[test]
    fn admission_constraints_enforce_workflow_and_repo_allowlists_fail_closed() {
        let token = VerifiedApiToken {
            scope: ApiScope::Submitter,
            issued_for: SmolStr::new("ci-bot"),
            allowed_repos: Some(vec![SmolStr::new("org/allowed")]),
            allowed_workflows: Some(vec![SmolStr::new("ci-gate")]),
            spend_cap_micros: Some(1_000_000),
        };
        assert!(
            enforce_admission_constraints(Some(&token), "ci-gate", Some("org/allowed")).is_ok()
        );
        assert!(
            enforce_admission_constraints(Some(&token), "deploy", Some("org/allowed"))
                .unwrap_err()
                .contains("allowed_workflows")
        );
        assert!(
            enforce_admission_constraints(Some(&token), "ci-gate", Some("org/other"))
                .unwrap_err()
                .contains("allowed_repos")
        );
        assert!(
            enforce_admission_constraints(Some(&token), "ci-gate", None)
                .unwrap_err()
                .contains("allowed_repos")
        );
    }
}
