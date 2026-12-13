//! RBAC API token authentication and route authorization (`kata.v2.api.token`).
//!
//! Wraps [`kata_crypto::api_token::decode_api_token`] and
//! [`kata_crypto::api_token::verify_api_token`] directly with an explicit
//! `now_ms` timestamp — zero duplicated cryptographic or token-parsing logic.

use chrono::DateTime;
use kata_crypto::VerifyingKey;
use kata_crypto::api_token::{decode_api_token, verify_api_token};
use kata_types::identity::ApiScope;
use serde::{Deserialize, Serialize};

/// Decode a 64-char hex Ed25519 verifying key.
pub fn decode_verifying_key_hex(hex_str: &str) -> Result<VerifyingKey, String> {
    let raw = hex::decode(hex_str.trim()).map_err(|_| "invalid verifying key hex".to_owned())?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| "verifying key must be 32 bytes (64 hex chars)".to_owned())?;
    VerifyingKey::from_bytes(arr).map_err(|err| format!("invalid verifying key: {err}"))
}

/// Request to authenticate a v2 API bearer token and authorize a REST route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthRequest {
    /// Control plane's Ed25519 verifying key (64 lowercase hex chars).
    pub verifying_key_hex: String,
    /// Raw bearer token value (with or without leading `Bearer ` prefix).
    pub bearer_token: String,
    /// HTTP method (`GET`, `POST`, `DELETE`, ...).
    pub method: String,
    /// Request URL path (query string stripped or ignored).
    pub path: String,
    /// Explicit caller wall-clock timestamp in Unix milliseconds.
    pub now_ms: u64,
    /// Target repository identifier for submission routes, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_repo: Option<String>,
    /// Target workflow name for submission routes, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_workflow: Option<String>,
}

/// Authorization verdict returned by [`authorize_request`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum AuthDecision {
    /// Request is authenticated and authorized for the route and constraints.
    Allow {
        principal: String,
        scope: ApiScope,
        required_scope: ApiScope,
        normalized_route: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowed_repos: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowed_workflows: Option<Vec<String>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        spend_cap_micros: Option<u64>,
    },
    /// Request is refused fail-closed (`401` unauthenticated or `403` forbidden).
    Deny {
        status_code: u16,
        code: String,
        reason: String,
        required_scope: ApiScope,
        normalized_route: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        principal: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        held_scope: Option<ApiScope>,
    },
}

/// Canonical synthetic workflow name for `POST /api/v1/agents/run`
/// (matches `crates/api/src/rest/agents.rs::DIRECT_AGENT_WORKFLOW_NAME`).
pub const DIRECT_AGENT_WORKFLOW_NAME: &str = "api.agent_run";

/// True iff `raw_path` contains a dot-segment, encoded dot/slash traversal,
/// backslash, or NUL byte.
#[must_use]
pub fn has_unsafe_path_segment(raw_path: &str) -> bool {
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    if path.contains('\\') || path.contains('\0') {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return true;
    }
    path.split('/').any(|seg| seg == "." || seg == "..")
}

/// Normalize a concrete REST path into its canonical route template for RBAC.
///
/// Paths containing dot-segments or encoded traversal sequences (`..`, `%2e`,
/// `%2f`, `\\`, `\0`) and unknown paths are returned unnormalized so
/// [`required_scope_for_route`] always fails closed to [`ApiScope::Admin`].
#[must_use]
pub fn normalize_api_route(raw_path: &str) -> String {
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    let trimmed = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    if has_unsafe_path_segment(trimmed) {
        return trimmed.to_owned();
    }
    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    match segs.as_slice() {
        ["api", "v1", "health"] => "/api/v1/health".to_owned(),
        ["api", "v1", "version"] => "/api/v1/version".to_owned(),
        ["api", "v1", "system", "status"] => "/api/v1/system/status".to_owned(),
        ["api", "v1", "cluster", "status"] => "/api/v1/cluster/status".to_owned(),
        ["api", "v1", "nodes"] => "/api/v1/nodes".to_owned(),
        ["api", "v1", "nodes", "admit"] => "/api/v1/nodes/admit".to_owned(),
        ["api", "v1", "nodes", _, "revoke"] => "/api/v1/nodes/:id/revoke".to_owned(),
        ["api", "v1", "workers"] => "/api/v1/workers".to_owned(),
        ["api", "v1", "escrow"] => "/api/v1/escrow".to_owned(),
        ["api", "v1", "executions"] => "/api/v1/executions".to_owned(),
        ["api", "v1", "executions", "compare"] => "/api/v1/executions/compare".to_owned(),
        ["api", "v1", "executions", _] => "/api/v1/executions/:id".to_owned(),
        ["api", "v1", "executions", _, "graph"] => "/api/v1/executions/:id/graph".to_owned(),
        ["api", "v1", "executions", _, "timeline"] => "/api/v1/executions/:id/timeline".to_owned(),
        ["api", "v1", "executions", _, "diff"] => "/api/v1/executions/:id/diff".to_owned(),
        ["api", "v1", "executions", _, "workspace"] => {
            "/api/v1/executions/:id/workspace".to_owned()
        }
        ["api", "v1", "executions", _, "escrow"] => "/api/v1/executions/:id/escrow".to_owned(),
        ["api", "v1", "executions", _, "stages", _, "output"] => {
            "/api/v1/executions/:id/stages/:stage/output".to_owned()
        }
        ["api", "v1", "executions", _, "cancel"] => "/api/v1/executions/:id/cancel".to_owned(),
        ["api", "v1", "executions", _, "pause"] => "/api/v1/executions/:id/pause".to_owned(),
        ["api", "v1", "executions", _, "resume"] => "/api/v1/executions/:id/resume".to_owned(),
        ["api", "v1", "executions", _, "external-inputs"] => {
            "/api/v1/executions/:id/external-inputs".to_owned()
        }
        ["api", "v1", "executions", _, "approve"] => "/api/v1/executions/:id/approve".to_owned(),
        ["api", "v1", "executions", _, "reject"] => "/api/v1/executions/:id/reject".to_owned(),
        ["api", "v1", "executions", _, "steer"] => "/api/v1/executions/:id/steer".to_owned(),
        ["api", "v1", "executions", _, "promote"] => "/api/v1/executions/:id/promote".to_owned(),
        ["api", "v1", "executions", _, "park"] => "/api/v1/executions/:id/park".to_owned(),
        ["api", "v1", "executions", _, "human-request-answer"] => {
            "/api/v1/executions/:id/human-request-answer".to_owned()
        }
        ["api", "v1", "approvals"] => "/api/v1/approvals".to_owned(),
        ["api", "v1", "approvals", _, "approve"] => "/api/v1/approvals/:gate_id/approve".to_owned(),
        ["api", "v1", "events"] => "/api/v1/events".to_owned(),
        ["api", "v1", "events", "ws"] => "/api/v1/events/ws".to_owned(),
        ["api", "v1", "audit"] => "/api/v1/audit".to_owned(),
        ["api", "v1", "triggers"] => "/api/v1/triggers".to_owned(),
        ["api", "v1", "triggers", _] => "/api/v1/triggers/:id".to_owned(),
        ["api", "v1", "agents"] => "/api/v1/agents".to_owned(),
        ["api", "v1", "agents", "run"] => "/api/v1/agents/run".to_owned(),
        ["api", "v1", "memory"] => "/api/v1/memory".to_owned(),
        ["api", "v1", "memory", _] => "/api/v1/memory/:id".to_owned(),
        ["api", "v1", "deployment", "facts"] => "/api/v1/deployment/facts".to_owned(),
        ["api", "v1", "admin", "backup"] => "/api/v1/admin/backup".to_owned(),
        ["api", "v1", "ops", op] if !op.is_empty() => format!("/api/v1/ops/{op}"),
        _ => trimmed.to_owned(),
    }
}

/// Whether `(method, normalized_route)` is an unauthenticated health probe.
#[must_use]
pub fn is_public_route(method: &str, normalized_route: &str) -> bool {
    method.eq_ignore_ascii_case("GET") && normalized_route == "/api/v1/health"
}

/// Map `(method, normalized_route)` to the minimum required [`ApiScope`].
///
/// Mirrors `crates/api/src/auth.rs`: `Viewer < Submitter < Operator < Admin`,
/// failing closed to [`ApiScope::Admin`] for any unclassified route.
#[must_use]
pub fn required_scope_for_route(method: &str, normalized_route: &str) -> ApiScope {
    let m = method.to_ascii_uppercase();
    match (m.as_str(), normalized_route) {
        (
            "GET",
            "/api/v1/health"
            | "/api/v1/version"
            | "/api/v1/system/status"
            | "/api/v1/cluster/status"
            | "/api/v1/nodes"
            | "/api/v1/workers"
            | "/api/v1/escrow"
            | "/api/v1/executions"
            | "/api/v1/executions/compare"
            | "/api/v1/executions/:id"
            | "/api/v1/executions/:id/graph"
            | "/api/v1/executions/:id/timeline"
            | "/api/v1/executions/:id/diff"
            | "/api/v1/executions/:id/workspace"
            | "/api/v1/executions/:id/escrow"
            | "/api/v1/executions/:id/stages/:stage/output"
            | "/api/v1/approvals"
            | "/api/v1/events"
            | "/api/v1/events/ws"
            | "/api/v1/agents"
            | "/api/v1/agents/run"
            | "/api/v1/memory"
            | "/api/v1/memory/:id"
            | "/api/v1/deployment/facts"
            | "/api/v1/triggers",
        )
        | (
            "POST",
            "/api/v1/ops/check"
            | "/api/v1/ops/observe"
            | "/api/v1/ops/list"
            | "/api/v1/ops/wait"
            | "/api/v1/ops/stage_output"
            | "/api/v1/ops/candidate_diff"
            | "/api/v1/ops/cluster_status",
        ) => ApiScope::Viewer,

        (
            "POST",
            "/api/v1/executions"
            | "/api/v1/executions/:id/cancel"
            | "/api/v1/executions/:id/pause"
            | "/api/v1/executions/:id/resume"
            | "/api/v1/executions/:id/external-inputs"
            | "/api/v1/agents/run"
            | "/api/v1/memory"
            | "/api/v1/ops/run"
            | "/api/v1/ops/pause"
            | "/api/v1/ops/resume"
            | "/api/v1/ops/cancel",
        ) => ApiScope::Submitter,

        (
            "POST",
            "/api/v1/executions/:id/approve"
            | "/api/v1/executions/:id/reject"
            | "/api/v1/executions/:id/steer"
            | "/api/v1/executions/:id/promote"
            | "/api/v1/executions/:id/park"
            | "/api/v1/executions/:id/human-request-answer"
            | "/api/v1/approvals/:gate_id/approve"
            | "/api/v1/ops/approve"
            | "/api/v1/ops/reject"
            | "/api/v1/ops/promote"
            | "/api/v1/ops/discharge_stop"
            | "/api/v1/ops/forge_reconcile",
        ) => ApiScope::Operator,

        // Audit log reads, node admission/revocation, trigger mutations, admin
        // backup, and every unclassified route fail closed to Admin.
        _ => ApiScope::Admin,
    }
}

/// Authenticate a v2 API bearer token and authorize the requested route and
/// policy constraints (`allowed_repos`, `allowed_workflows`, `spend_cap_micros`).
#[must_use]
pub fn authorize_request(req: &AuthRequest) -> AuthDecision {
    let normalized_route = normalize_api_route(&req.path);
    let required_scope = required_scope_for_route(&req.method, &normalized_route);

    if has_unsafe_path_segment(&req.path) {
        return AuthDecision::Deny {
            status_code: 400,
            code: "invalid_route".to_owned(),
            reason: "request path contains disallowed traversal or control characters".to_owned(),
            required_scope: ApiScope::Admin,
            normalized_route,
            principal: None,
            held_scope: None,
        };
    }

    let verifying_key = match decode_verifying_key_hex(&req.verifying_key_hex) {
        Ok(k) => k,
        Err(reason) => {
            return AuthDecision::Deny {
                status_code: 401,
                code: "invalid_verifying_key".to_owned(),
                reason,
                required_scope,
                normalized_route,
                principal: None,
                held_scope: None,
            };
        }
    };

    let raw_token = req
        .bearer_token
        .trim()
        .strip_prefix("Bearer ")
        .or_else(|| req.bearer_token.trim().strip_prefix("bearer "))
        .unwrap_or(req.bearer_token.trim());

    let token = match decode_api_token(raw_token) {
        Ok(t) => t,
        Err(err) => {
            return AuthDecision::Deny {
                status_code: 401,
                code: "invalid_token".to_owned(),
                reason: err.to_string(),
                required_scope,
                normalized_route,
                principal: None,
                held_scope: None,
            };
        }
    };

    let Ok(now_i64) = i64::try_from(req.now_ms) else {
        return AuthDecision::Deny {
            status_code: 401,
            code: "invalid_timestamp".to_owned(),
            reason: "now_ms exceeds i64 range".to_owned(),
            required_scope,
            normalized_route,
            principal: None,
            held_scope: None,
        };
    };
    let Some(now_dt) = DateTime::from_timestamp_millis(now_i64) else {
        return AuthDecision::Deny {
            status_code: 401,
            code: "invalid_timestamp".to_owned(),
            reason: "now_ms is not a valid UTC timestamp".to_owned(),
            required_scope,
            normalized_route,
            principal: None,
            held_scope: None,
        };
    };

    if let Err(err) = verify_api_token(&verifying_key, &token, now_dt) {
        return AuthDecision::Deny {
            status_code: 401,
            code: "authentication_failed".to_owned(),
            reason: err.to_string(),
            required_scope,
            normalized_route,
            principal: None,
            held_scope: None,
        };
    }

    let principal = token.issued_for.to_string();

    if !token.scope.permits(required_scope) {
        return AuthDecision::Deny {
            status_code: 403,
            code: "insufficient_scope".to_owned(),
            reason: format!(
                "route {} {} requires scope {}, token holds {}",
                req.method.to_ascii_uppercase(),
                normalized_route,
                required_scope.as_str(),
                token.scope.as_str()
            ),
            required_scope,
            normalized_route,
            principal: Some(principal),
            held_scope: Some(token.scope),
        };
    }

    let is_agent_run_submit =
        req.method.eq_ignore_ascii_case("POST") && normalized_route == "/api/v1/agents/run";
    let is_submit = (req.method.eq_ignore_ascii_case("POST")
        && normalized_route == "/api/v1/executions")
        || is_agent_run_submit;
    let effective_workflow: Option<&str> = req
        .target_workflow
        .as_deref()
        .or(is_agent_run_submit.then_some(DIRECT_AGENT_WORKFLOW_NAME));

    if let Some(ref allowed_repos) = token.allowed_repos {
        match req.target_repo.as_deref() {
            Some(repo) if allowed_repos.iter().any(|r| r.as_str() == repo) => {}
            Some(repo) => {
                return AuthDecision::Deny {
                    status_code: 403,
                    code: "repo_not_allowed".to_owned(),
                    reason: format!("repository {repo:?} is not in token allowed_repos"),
                    required_scope,
                    normalized_route,
                    principal: Some(principal),
                    held_scope: Some(token.scope),
                };
            }
            None if is_submit => {
                return AuthDecision::Deny {
                    status_code: 403,
                    code: "repo_not_allowed".to_owned(),
                    reason: "token restricts allowed_repos but submission declared no repository"
                        .to_owned(),
                    required_scope,
                    normalized_route,
                    principal: Some(principal),
                    held_scope: Some(token.scope),
                };
            }
            None => {}
        }
    }

    if let Some(ref allowed_workflows) = token.allowed_workflows {
        match effective_workflow {
            Some(wf) if allowed_workflows.iter().any(|w| w.as_str() == wf) => {}
            Some(wf) => {
                return AuthDecision::Deny {
                    status_code: 403,
                    code: "workflow_not_allowed".to_owned(),
                    reason: format!("workflow {wf:?} is not in token allowed_workflows"),
                    required_scope,
                    normalized_route,
                    principal: Some(principal),
                    held_scope: Some(token.scope),
                };
            }
            None if is_submit => {
                return AuthDecision::Deny {
                    status_code: 403,
                    code: "workflow_not_allowed".to_owned(),
                    reason: "token restricts allowed_workflows but submission declared no workflow"
                        .to_owned(),
                    required_scope,
                    normalized_route,
                    principal: Some(principal),
                    held_scope: Some(token.scope),
                };
            }
            None => {}
        }
    }

    AuthDecision::Allow {
        principal,
        scope: token.scope,
        required_scope,
        normalized_route,
        allowed_repos: token
            .allowed_repos
            .map(|list| list.into_iter().map(|s| s.to_string()).collect()),
        allowed_workflows: token
            .allowed_workflows
            .map(|list| list.into_iter().map(|s| s.to_string()).collect()),
        spend_cap_micros: token.spend_cap_micros,
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;
    use kata_crypto::SigningKey;
    use kata_crypto::api_token::{
        ApiTokenConstraints, encode_api_token, mint_api_token_with_constraints,
    };

    use super::*;

    #[test]
    fn rbac_scope_ladder_and_constraints_enforce_fail_closed() {
        let sk = SigningKey::from_seed([0x42; 32]);
        let vk_hex = hex::encode(sk.verifying_key().to_bytes());
        let issued = chrono::Utc.timestamp_millis_opt(1_700_000_000_000).unwrap();
        let expires = chrono::Utc.timestamp_millis_opt(1_700_003_600_000).unwrap();

        let sub_tok = mint_api_token_with_constraints(
            &sk,
            ApiScope::Submitter,
            "ci-bot",
            issued,
            Some(expires),
            ApiTokenConstraints::from_strings(
                Some(vec!["org/kata".to_owned()]),
                Some(vec!["ci-gate".to_owned()]),
                Some(2_500_000),
            ),
        )
        .unwrap();
        let wire = format!("Bearer {}", encode_api_token(&sub_tok));

        // Allowed submit matching repo & workflow.
        let allow = authorize_request(&AuthRequest {
            verifying_key_hex: vk_hex.clone(),
            bearer_token: wire.clone(),
            method: "POST".to_owned(),
            path: "/api/v1/executions".to_owned(),
            now_ms: 1_700_001_000_000,
            target_repo: Some("org/kata".to_owned()),
            target_workflow: Some("ci-gate".to_owned()),
        });
        assert!(matches!(
            allow,
            AuthDecision::Allow {
                spend_cap_micros: Some(2_500_000),
                ..
            }
        ));

        // Disallowed repo refused 403.
        let bad_repo = authorize_request(&AuthRequest {
            verifying_key_hex: vk_hex.clone(),
            bearer_token: wire.clone(),
            method: "POST".to_owned(),
            path: "/api/v1/executions".to_owned(),
            now_ms: 1_700_001_000_000,
            target_repo: Some("org/other".to_owned()),
            target_workflow: Some("ci-gate".to_owned()),
        });
        assert!(matches!(
            bad_repo,
            AuthDecision::Deny {
                status_code: 403,
                ref code,
                ..
            } if code == "repo_not_allowed"
        ));

        // Operator route refused 403 for Submitter.
        let bad_scope = authorize_request(&AuthRequest {
            verifying_key_hex: vk_hex.clone(),
            bearer_token: wire.clone(),
            method: "POST".to_owned(),
            path: "/api/v1/executions/exec-1/steer".to_owned(),
            now_ms: 1_700_001_000_000,
            target_repo: None,
            target_workflow: None,
        });
        assert!(matches!(
            bad_scope,
            AuthDecision::Deny {
                status_code: 403,
                ref code,
                required_scope: ApiScope::Operator,
                ..
            } if code == "insufficient_scope"
        ));

        // Audit route fails closed to Admin.
        let audit_denied = authorize_request(&AuthRequest {
            verifying_key_hex: vk_hex.clone(),
            bearer_token: wire.clone(),
            method: "GET".to_owned(),
            path: "/api/v1/audit".to_owned(),
            now_ms: 1_700_001_000_000,
            target_repo: None,
            target_workflow: None,
        });
        assert!(matches!(
            audit_denied,
            AuthDecision::Deny {
                status_code: 403,
                required_scope: ApiScope::Admin,
                ..
            }
        ));

        // POST /api/v1/agents/run enforces allowed_repos + synthetic "api.agent_run" workflow!
        let agent_run_no_repo = authorize_request(&AuthRequest {
            verifying_key_hex: vk_hex.clone(),
            bearer_token: wire.clone(),
            method: "POST".to_owned(),
            path: "/api/v1/agents/run".to_owned(),
            now_ms: 1_700_001_000_000,
            target_repo: None,
            target_workflow: None,
        });
        assert!(matches!(
            agent_run_no_repo,
            AuthDecision::Deny {
                status_code: 403,
                ref code,
                ..
            } if code == "repo_not_allowed"
        ));

        let agent_run_bad_wf = authorize_request(&AuthRequest {
            verifying_key_hex: vk_hex.clone(),
            bearer_token: wire.clone(),
            method: "POST".to_owned(),
            path: "/api/v1/agents/run".to_owned(),
            now_ms: 1_700_001_000_000,
            target_repo: Some("org/kata".to_owned()),
            target_workflow: None,
        });
        assert!(matches!(
            agent_run_bad_wf,
            AuthDecision::Deny {
                status_code: 403,
                ref code,
                ..
            } if code == "workflow_not_allowed"
        ));

        // Path traversal segments fail closed to Admin / invalid_route (never Viewer `:id`).
        assert_eq!(
            required_scope_for_route("GET", &normalize_api_route("/api/v1/executions/..")),
            ApiScope::Admin
        );
        assert_eq!(
            required_scope_for_route("GET", &normalize_api_route("/api/v1/executions/%2e%2e")),
            ApiScope::Admin
        );
        let traversal = authorize_request(&AuthRequest {
            verifying_key_hex: vk_hex.clone(),
            bearer_token: wire.clone(),
            method: "GET".to_owned(),
            path: "/api/v1/executions/%2e%2e".to_owned(),
            now_ms: 1_700_001_000_000,
            target_repo: None,
            target_workflow: None,
        });
        assert!(matches!(
            traversal,
            AuthDecision::Deny {
                status_code: 400,
                ref code,
                required_scope: ApiScope::Admin,
                ..
            } if code == "invalid_route"
        ));

        // Expired token refused 401.
        let expired_decision = authorize_request(&AuthRequest {
            verifying_key_hex: vk_hex,
            bearer_token: wire,
            method: "GET".to_owned(),
            path: "/api/v1/executions".to_owned(),
            now_ms: 1_700_003_600_001,
            target_repo: None,
            target_workflow: None,
        });
        assert!(matches!(
            expired_decision,
            AuthDecision::Deny {
                status_code: 401,
                ..
            }
        ));
    }

    #[test]
    fn wave3_route_normalization_and_rbac_scopes() {
        let cases: &[(&str, &str, &str, ApiScope)] = &[
            (
                "GET",
                "/api/v1/workers",
                "/api/v1/workers",
                ApiScope::Viewer,
            ),
            ("GET", "/api/v1/escrow", "/api/v1/escrow", ApiScope::Viewer),
            (
                "GET",
                "/api/v1/executions/ex-1/graph",
                "/api/v1/executions/:id/graph",
                ApiScope::Viewer,
            ),
            (
                "GET",
                "/api/v1/executions/ex-1/timeline",
                "/api/v1/executions/:id/timeline",
                ApiScope::Viewer,
            ),
            (
                "GET",
                "/api/v1/executions/ex-1/diff",
                "/api/v1/executions/:id/diff",
                ApiScope::Viewer,
            ),
            (
                "GET",
                "/api/v1/executions/ex-1/workspace",
                "/api/v1/executions/:id/workspace",
                ApiScope::Viewer,
            ),
            (
                "GET",
                "/api/v1/executions/ex-1/escrow",
                "/api/v1/executions/:id/escrow",
                ApiScope::Viewer,
            ),
            (
                "GET",
                "/api/v1/executions/ex-1/stages/build/output",
                "/api/v1/executions/:id/stages/:stage/output",
                ApiScope::Viewer,
            ),
            (
                "POST",
                "/api/v1/executions/ex-1/reject",
                "/api/v1/executions/:id/reject",
                ApiScope::Operator,
            ),
            (
                "POST",
                "/api/v1/executions/ex-1/park",
                "/api/v1/executions/:id/park",
                ApiScope::Operator,
            ),
            (
                "POST",
                "/api/v1/executions/ex-1/promote",
                "/api/v1/executions/:id/promote",
                ApiScope::Operator,
            ),
            (
                "POST",
                "/api/v1/executions/ex-1/human-request-answer",
                "/api/v1/executions/:id/human-request-answer",
                ApiScope::Operator,
            ),
            (
                "POST",
                "/api/v1/executions/ex-1/external-inputs",
                "/api/v1/executions/:id/external-inputs",
                ApiScope::Submitter,
            ),
            ("GET", "/api/v1/agents", "/api/v1/agents", ApiScope::Viewer),
            (
                "GET",
                "/api/v1/agents/run",
                "/api/v1/agents/run",
                ApiScope::Viewer,
            ),
            (
                "POST",
                "/api/v1/agents/run",
                "/api/v1/agents/run",
                ApiScope::Submitter,
            ),
            (
                "GET",
                "/api/v1/events/ws",
                "/api/v1/events/ws",
                ApiScope::Viewer,
            ),
            (
                "GET",
                "/api/v1/triggers",
                "/api/v1/triggers",
                ApiScope::Viewer,
            ),
            (
                "POST",
                "/api/v1/triggers",
                "/api/v1/triggers",
                ApiScope::Admin,
            ),
            (
                "DELETE",
                "/api/v1/triggers/trg-1",
                "/api/v1/triggers/:id",
                ApiScope::Admin,
            ),
            (
                "POST",
                "/api/v1/admin/backup",
                "/api/v1/admin/backup",
                ApiScope::Admin,
            ),
            (
                "POST",
                "/api/v1/ops/cluster_status",
                "/api/v1/ops/cluster_status",
                ApiScope::Viewer,
            ),
            (
                "GET",
                "/api/v1/system/status",
                "/api/v1/system/status",
                ApiScope::Viewer,
            ),
            (
                "POST",
                "/api/v1/ops/observe",
                "/api/v1/ops/observe",
                ApiScope::Viewer,
            ),
            (
                "POST",
                "/api/v1/ops/run",
                "/api/v1/ops/run",
                ApiScope::Submitter,
            ),
            (
                "POST",
                "/api/v1/ops/approve",
                "/api/v1/ops/approve",
                ApiScope::Operator,
            ),
            (
                "POST",
                "/api/v1/ops/unknown_op",
                "/api/v1/ops/unknown_op",
                ApiScope::Admin,
            ),
        ];

        for &(method, raw_path, expected_route, expected_scope) in cases {
            let norm = normalize_api_route(raw_path);
            assert_eq!(norm, expected_route, "normalize {method} {raw_path}");
            assert_eq!(
                required_scope_for_route(method, &norm),
                expected_scope,
                "scope for {method} {raw_path}"
            );
        }
    }
}
