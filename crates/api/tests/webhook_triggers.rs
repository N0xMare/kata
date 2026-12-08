//! Signed webhook and cron trigger ingress, end to end.
//!
//! Every cell drives the REAL router (`ApiServer::build(..).into_router()`)
//! over a real `WorkflowExecutor` whose admissions compile in a live confined
//! `kata-eval-child`. Outcomes are read from places that do not share the code
//! under test:
//!
//! * admitted executions — `operational.db`'s `invocations` table through a
//!   second, read-only SQLite handle (and the executor's own lifecycle read);
//! * the delivery ledger — `webhooks.db` through a second, read-only handle;
//! * GitHub reports — the request log and resource state of a local mock
//!   GitHub REST server the reporter talks to over real HTTP.

#[path = "common/mod.rs"]
mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::{self, HeaderMap, Method, Request, StatusCode};
use axum::routing::{get, patch, post};
use kata_api::server::ApiServer;
use kata_api::state::AppState;
use kata_api::webhooks::github::signature_header_value;
use kata_api::webhooks::reporter::{ReportStatus, RunReport, UpsertOutcome};
use kata_api::webhooks::{
    GitHubReporter, GitHubReporterConfig, WebhookConfig, WebhookSecret, WebhookService, sweep,
};
use kata_core::{SubsystemHealth, SubsystemId, SystemHealth};
use kata_eval_child::EvalChildProgram;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use tower::ServiceExt;

kata_eval_child::eval_child_entry!();

const SECRET: &str = "webhook-test-secret";
const TOKEN: &str = "test-installation-token";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

/// A parameterized pack: the trigger maps `repo` and `pr` from the event and
/// sets `mode` constant.
const PACK: &str = r#"
run = stage(id = "run", prompt = "review the pull request", agent = "default")
workflow(
    "pr-review",
    root = run,
    params = {
        "repo": field("string"),
        "pr": field("integer"),
        "mode": field("string", default = "full"),
    },
)
"#;

/// A pack whose only param is the cron slot label.
const CRON_PACK: &str = r#"
tick = stage(id = "tick", prompt = "nightly", agent = "default")
workflow("nightly", root = tick, params = {"slot": field("string")})
"#;

struct Rig {
    router: Router,
    state: AppState,
    stack: common::ExecutorStack,
    webhook_dir: tempfile::TempDir,
}

impl Rig {
    fn op_db(&self) -> Connection {
        let path = self
            .stack
            .op_path
            .as_ref()
            .expect("the oci rig runs on a file operational.db");
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap()
    }

    /// Admitted executions, counted out of `operational.db` directly.
    fn invocation_count(&self) -> i64 {
        self.op_db()
            .query_row("SELECT count(*) FROM invocations", [], |row| row.get(0))
            .unwrap()
    }

    /// The durable invocation JSON of `execution_id`.
    fn invocation_json(&self, execution_id: &str) -> String {
        let id = ulid::Ulid::from_string(execution_id).unwrap();
        let bytes: Vec<u8> = self
            .op_db()
            .query_row(
                "SELECT invocation_json FROM invocations WHERE execution_id = ?1",
                [id.to_bytes().as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        String::from_utf8(bytes).unwrap()
    }

    fn webhook_state_dir(&self) -> std::path::PathBuf {
        self.webhook_dir.path().join("webhooks")
    }

    fn webhook_db(&self) -> Connection {
        Connection::open_with_flags(
            self.webhook_state_dir().join("webhooks.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
    }

    /// `(trigger_id, status, execution_id)` rows of `delivery_id`, from
    /// `webhooks.db` directly.
    fn ledger(&self, delivery_id: &str) -> Vec<(String, String, Option<String>)> {
        let conn = self.webhook_db();
        let mut stmt = conn
            .prepare(
                "SELECT trigger_id, status, execution_id FROM webhook_deliveries
                 WHERE delivery_id = ?1 ORDER BY trigger_id",
            )
            .unwrap();
        stmt.query_map([delivery_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
    }
}

fn service(
    dir: &Path,
    secret: Option<&str>,
    reporter: Option<GitHubReporterConfig>,
) -> WebhookService {
    WebhookService::open(WebhookConfig {
        state_dir: dir.to_path_buf(),
        github_secret: secret.map(|s| WebhookSecret::new(s).unwrap()),
        reporter,
    })
    .expect("open webhook service")
}

fn state_for(stack: &common::ExecutorStack, webhooks: Option<WebhookService>) -> AppState {
    let health = Arc::new(SystemHealth::new());
    health.report(SubsystemId::Api, SubsystemHealth::Healthy);
    let state = AppState::with_executor(health, Arc::clone(&stack.executor))
        .with_eval_child_program(EvalChildProgram::this_executable());
    match webhooks {
        Some(service) => state.with_webhooks(Arc::new(service)),
        None => state,
    }
}

fn rig_with(secret: Option<&str>, reporter: Option<GitHubReporterConfig>) -> Rig {
    let stack = common::boot_executor();
    let webhook_dir = tempfile::tempdir().unwrap();
    let state = state_for(
        &stack,
        Some(service(
            &webhook_dir.path().join("webhooks"),
            secret,
            reporter,
        )),
    );
    let router = ApiServer::build(&kata_test_utils::disabled_auth_config(), state.clone())
        .unwrap()
        .into_router();
    Rig {
        router,
        state,
        stack,
        webhook_dir,
    }
}

fn rig() -> Rig {
    rig_with(Some(SECRET), None)
}

async fn send(router: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// POST a GitHub delivery. `signature: None` signs `body` with [`SECRET`].
async fn deliver(
    router: &Router,
    event: &str,
    delivery: &str,
    body: &[u8],
    signature: Option<&str>,
) -> (StatusCode, Value) {
    let signature = signature.map_or_else(
        || signature_header_value(SECRET.as_bytes(), body),
        ToOwned::to_owned,
    );
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/webhooks/github")
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("X-GitHub-Event", event)
        .header("X-GitHub-Delivery", delivery);
    if !signature.is_empty() {
        builder = builder.header("X-Hub-Signature-256", signature);
    }
    send(router, builder.body(Body::from(body.to_vec())).unwrap()).await
}

async fn register(router: &Router, rule: &Value) -> (StatusCode, Value) {
    common::post_json(router, "/api/v1/triggers", rule.clone()).await
}

fn pr_rule(id: &str, report: Value) -> Value {
    json!({
        "id": id,
        "github": {
            "event": "pull_request",
            "actions": ["opened", "synchronize"],
            "repos": ["acme/widgets"],
        },
        "source_bundle": common::source_bundle_for_starlark_named("pr-review.star", PACK),
        "params": {"mode": "quick"},
        "event_params": {"repo": "repo", "pr": "pr_number"},
        "report": report,
    })
}

fn pr_payload(action: &str, repo: &str, number: u64) -> Vec<u8> {
    json!({
        "action": action,
        "number": number,
        "pull_request": {
            "number": number,
            "head": {"sha": SHA, "ref": "topic"},
            "base": {"ref": "main"},
            "labels": [],
            "author_association": "CONTRIBUTOR",
        },
        "repository": {"full_name": repo},
        "sender": {"login": "octocat"},
    })
    .to_string()
    .into_bytes()
}

// --- fail closed and authentication ------------------------------------------

/// No webhook subsystem, or one with no secret, refuses every delivery `503` —
/// even one signed correctly under some key — and admits nothing.
///
/// **Would red if:** an unset secret fell back to an empty HMAC key (which
/// anyone can compute) or let the delivery through.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn ingress_without_a_secret_fails_closed() {
    let stack = common::boot_executor();
    let body = br#"{"zen":"z"}"#;
    let unconfigured = ApiServer::build(
        &kata_test_utils::disabled_auth_config(),
        state_for(&stack, None),
    )
    .unwrap()
    .into_router();
    let (status, _) = deliver(&unconfigured, "ping", "d-1", body, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let dir = tempfile::tempdir().unwrap();
    let secretless = ApiServer::build(
        &kata_test_utils::disabled_auth_config(),
        state_for(
            &stack,
            Some(service(&dir.path().join("webhooks"), None, None)),
        ),
    )
    .unwrap()
    .into_router();
    for signature in [
        signature_header_value(b"", body),
        signature_header_value(SECRET.as_bytes(), body),
    ] {
        let (status, body) = deliver(&secretless, "ping", "d-1", body, Some(&signature)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    }
    assert!(
        WebhookSecret::new("").is_err(),
        "an empty secret is refused at config"
    );
}

/// A missing, malformed, wrong-key or body-mismatched signature is `401`, and
/// no execution is admitted (counted out of `operational.db`).
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn bad_signatures_are_refused_401_and_admit_nothing() {
    let rig = rig();
    let (status, body) = register(&rig.router, &pr_rule("pr", json!({}))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let payload = pr_payload("opened", "acme/widgets", 7);
    let tampered = pr_payload("opened", "acme/widgets", 8);
    let cases = [
        ("missing", String::new(), payload.clone()),
        ("malformed", "sha256=nothex".to_owned(), payload.clone()),
        ("sha1", "sha1=0000".to_owned(), payload.clone()),
        (
            "wrong key",
            signature_header_value(b"not-the-secret", &payload),
            payload.clone(),
        ),
        (
            "body mismatch",
            signature_header_value(SECRET.as_bytes(), &payload),
            tampered,
        ),
    ];
    for (name, signature, body) in cases {
        let (status, response) = deliver(
            &rig.router,
            "pull_request",
            "d-sig",
            &body,
            Some(&signature),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {response}");
    }
    assert_eq!(rig.invocation_count(), 0);
    assert!(rig.ledger("d-sig").is_empty());
}

/// A body over 1 MiB is `413`; a missing delivery id or event header is `400`.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn oversized_and_unidentified_deliveries_are_refused() {
    let rig = rig();
    let huge = vec![b' '; 1024 * 1024 + 1];
    let (status, _) = deliver(&rig.router, "ping", "d-big", &huge, None).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let body = br#"{"zen":"z"}"#;
    let signature = signature_header_value(SECRET.as_bytes(), body);
    let no_delivery = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/webhooks/github")
        .header("X-GitHub-Event", "ping")
        .header("X-Hub-Signature-256", &signature)
        .body(Body::from(body.to_vec()))
        .unwrap();
    assert_eq!(
        send(&rig.router, no_delivery).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, _) = deliver(&rig.router, "ping", "bad id!", body, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// `ping` answers `{"ok":true,"zen":..}`; an event type that is not a trigger
/// source answers `200` ignored. Neither admits.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn ping_and_foreign_events_admit_nothing() {
    let rig = rig();
    let (status, body) = deliver(
        &rig.router,
        "ping",
        "d-ping",
        br#"{"zen":"Keep it logically awesome.","hook_id":1}"#,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"ok": true, "zen": "Keep it logically awesome."})
    );
    let (status, body) = deliver(&rig.router, "star", "d-star", b"{}", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["ignored"].is_string(), "{body}");
    assert_eq!(rig.invocation_count(), 0);
}

// --- dedupe and checked admission ------------------------------------------

/// A matching delivery admits exactly one execution through the checked
/// admission, with the event fields mapped into its params; redelivering the
/// same `X-GitHub-Delivery` — serially or eight at once — answers
/// `deduplicated` with the same execution and admits nothing more.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn a_delivery_admits_once_and_redeliveries_deduplicate() {
    let rig = rig();
    assert_eq!(
        register(&rig.router, &pr_rule("pr", json!({}))).await.0,
        StatusCode::CREATED
    );
    let payload = pr_payload("opened", "acme/widgets", 42);
    let (status, body) = deliver(&rig.router, "pull_request", "d-1", &payload, None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["deduplicated"], json!(false));
    let execution_id = body["execution_id"].as_str().unwrap().to_owned();

    // The execution is real: the executor's lifecycle knows it, and its durable
    // invocation carries the mapped params.
    let record = rig
        .stack
        .executor
        .try_get_execution(&execution_id)
        .unwrap()
        .expect("admitted execution exists");
    assert_eq!(record.workflow_name, "pr-review");
    assert_eq!(rig.invocation_count(), 1);
    let invocation = rig.invocation_json(&execution_id);
    for needle in ["acme/widgets", "42", "quick"] {
        assert!(invocation.contains(needle), "{needle} not in {invocation}");
    }
    assert_eq!(
        rig.ledger("d-1"),
        [(
            "pr".to_owned(),
            "admitted".to_owned(),
            Some(execution_id.clone())
        )]
    );

    let (status, body) = deliver(&rig.router, "pull_request", "d-1", &payload, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["deduplicated"], json!(true));
    assert_eq!(body["execution_id"], json!(execution_id));
    assert_eq!(rig.invocation_count(), 1);

    // Eight concurrent deliveries of one NEW delivery id admit exactly once.
    let payload = pr_payload("synchronize", "acme/widgets", 42);
    let racers = (0..8).map(|_| deliver(&rig.router, "pull_request", "d-2", &payload, None));
    let answers = futures::future::join_all(racers).await;
    let admitted: Vec<_> = answers
        .iter()
        .filter(|(status, _)| *status == StatusCode::ACCEPTED)
        .collect();
    assert_eq!(admitted.len(), 1, "{answers:?}");
    let winner = admitted[0].1["execution_id"].clone();
    for (status, body) in &answers {
        if *status == StatusCode::ACCEPTED {
            continue;
        }
        assert_eq!(*status, StatusCode::OK, "{body}");
        assert_eq!(body["deduplicated"], json!(true), "{body}");
        // A loser that read the claim mid-admission sees no id yet; one that read
        // it after sees the winner's.
        assert!(
            body["execution_id"].is_null() || body["execution_id"] == winner,
            "{body}"
        );
    }
    assert_eq!(rig.invocation_count(), 2);
    assert_eq!(rig.ledger("d-2").len(), 1);
}

/// The same delivery id over DIFFERENT bytes is `409`, never deduplicated as if
/// it were the recorded delivery.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn a_reused_delivery_id_over_a_different_payload_conflicts() {
    let rig = rig();
    register(&rig.router, &pr_rule("pr", json!({}))).await;
    let first = pr_payload("opened", "acme/widgets", 1);
    assert_eq!(
        deliver(&rig.router, "pull_request", "d-x", &first, None)
            .await
            .0,
        StatusCode::ACCEPTED
    );
    let other = pr_payload("opened", "acme/widgets", 2);
    let (status, body) = deliver(&rig.router, "pull_request", "d-x", &other, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(rig.invocation_count(), 1);
}

/// Unlisted actions, other repos and unsupported actions match nothing; a
/// rule whose `event_params` names a field the event lacks records `refused`
/// (and a redelivery does not retry it); a bundle whose params the workflow
/// refuses records the checked admission's own `400` as `refused`.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn filters_and_refusals_are_recorded_without_admitting() {
    let rig = rig();
    register(&rig.router, &pr_rule("pr", json!({}))).await;
    for (delivery, payload) in [
        ("d-closed", pr_payload("closed", "acme/widgets", 3)),
        ("d-reopen", pr_payload("reopened", "acme/widgets", 3)),
        ("d-repo", pr_payload("opened", "evil/fork", 3)),
    ] {
        let (status, body) = deliver(&rig.router, "pull_request", delivery, &payload, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["matched"], json!(0), "{delivery}: {body}");
    }
    assert_eq!(rig.invocation_count(), 0);

    // `issue_number` is absent from a pull_request event.
    let mut missing = pr_rule("missing-field", json!({}));
    missing["id"] = json!("missing-field");
    missing["event_params"] = json!({"repo": "repo", "pr": "issue_number"});
    assert_eq!(register(&rig.router, &missing).await.0, StatusCode::CREATED);
    // `pr` mapped from a STRING field: the workflow's integer param refuses it.
    let mut mistyped = pr_rule("mistyped", json!({}));
    mistyped["event_params"] = json!({"repo": "repo", "pr": "head_ref"});
    assert_eq!(
        register(&rig.router, &mistyped).await.0,
        StatusCode::CREATED
    );

    let payload = pr_payload("opened", "acme/widgets", 5);
    let (status, body) = deliver(&rig.router, "pull_request", "d-r", &payload, None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let ledger = rig.ledger("d-r");
    assert_eq!(ledger.len(), 3, "{ledger:?}");
    let by_trigger: BTreeMap<_, _> = ledger
        .iter()
        .map(|(t, s, e)| (t.as_str(), (s.as_str(), e.is_some())))
        .collect();
    assert_eq!(by_trigger["pr"], ("admitted", true));
    assert_eq!(by_trigger["missing-field"], ("refused", false));
    assert_eq!(by_trigger["mistyped"], ("refused", false));
    assert_eq!(rig.invocation_count(), 1);

    let (status, body) = deliver(&rig.router, "pull_request", "d-r", &payload, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["deduplicated"], json!(true));
    assert_eq!(rig.invocation_count(), 1);
}

/// A `/kata run` comment admits only from an allowed `author_association`,
/// and only on a word boundary; the rest of the line is `command_args`.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn comment_commands_admit_only_from_allowed_authors() {
    let rig = rig();
    let pack = r#"
run = stage(id = "run", prompt = "x", agent = "default")
workflow("cmd", root = run, params = {"args": field("string"), "pr": field("integer")})
"#;
    let rule = json!({
        "id": "kata-run",
        "github": {
            "event": "issue_comment",
            "command": "/kata run",
            "author_associations": ["OWNER", "MEMBER"],
        },
        "source_bundle": common::source_bundle_for_starlark_named("cmd.star", pack),
        "event_params": {"args": "command_args", "pr": "pr_number"},
    });
    assert_eq!(register(&rig.router, &rule).await.0, StatusCode::CREATED);
    let comment = |body: &str, association: &str| {
        json!({
            "action": "created",
            "issue": {"number": 11, "pull_request": {"url": "u"}},
            "comment": {"body": body, "author_association": association},
            "repository": {"full_name": "acme/widgets"},
        })
        .to_string()
        .into_bytes()
    };
    for (delivery, body, association) in [
        ("c-none", "/kata run fast", "NONE"),
        ("c-word", "/kata runner", "OWNER"),
        ("c-plain", "looks good", "OWNER"),
    ] {
        let (status, response) = deliver(
            &rig.router,
            "issue_comment",
            delivery,
            &comment(body, association),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{delivery}: {response}");
        assert_eq!(response["matched"], json!(0), "{delivery}");
    }
    let (status, response) = deliver(
        &rig.router,
        "issue_comment",
        "c-ok",
        &comment("/kata run fast lane\nthanks", "MEMBER"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    let execution_id = response["execution_id"].as_str().unwrap();
    assert!(rig.invocation_json(execution_id).contains("fast lane"));
    assert_eq!(rig.invocation_count(), 1);
}

// --- trigger management ------------------------------------------------------

/// Registration validates, is idempotent for an identical rule, refuses a
/// different rule under a held id, lists without file bodies, and removes.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn trigger_routes_validate_list_and_remove() {
    let rig = rig();
    let rule = pr_rule("pr", json!({"comment": true, "check_run": true}));
    assert_eq!(register(&rig.router, &rule).await.0, StatusCode::CREATED);
    assert_eq!(register(&rig.router, &rule).await.0, StatusCode::OK);
    let mut changed = rule.clone();
    changed["params"] = json!({"mode": "other"});
    assert_eq!(
        register(&rig.router, &changed).await.0,
        StatusCode::CONFLICT
    );

    for bad in [
        json!({"id": "x", "source_bundle": rule["source_bundle"]}),
        json!({"id": "x", "cron": "61 * * * *", "source_bundle": rule["source_bundle"]}),
        json!({"id": "x", "github": {"event": "issue_comment"}, "source_bundle": rule["source_bundle"]}),
        json!({"id": "x", "github": {"event": "pull_request"}, "source_bundle": rule["source_bundle"], "surprise": 1}),
    ] {
        let (status, body) = register(&rig.router, &bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }

    let (status, listing) = common::get_json(&rig.router, "/api/v1/triggers").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listing.as_array().unwrap().len(), 1);
    assert_eq!(listing[0]["id"], json!("pr"));
    assert_eq!(
        listing[0]["source_bundle"]["digest"],
        rule["source_bundle"]["digest"]
    );
    assert!(!listing.to_string().contains("review the pull request"));

    let remove = |id: &str| {
        Request::builder()
            .method(Method::DELETE)
            .uri(format!("/api/v1/triggers/{id}"))
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(
        send(&rig.router, remove("pr")).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send(&rig.router, remove("pr")).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, listing) = common::get_json(&rig.router, "/api/v1/triggers").await;
    assert_eq!(listing, json!([]));
}

// --- cron --------------------------------------------------------------------

fn instant_ms(rfc3339: &str) -> u64 {
    u64::try_from(
        chrono::DateTime::parse_from_rfc3339(rfc3339)
            .unwrap()
            .timestamp_millis(),
    )
    .unwrap()
}

/// A cron slot admits at most once: two sweeps in the minute, a concurrent
/// pair, and a sweep from a freshly opened service on the same state directory
/// (a control restart) each find the claim. The next matching minute admits
/// again, and a non-matching minute admits nothing.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn a_cron_slot_admits_at_most_once_across_sweeps_and_restarts() {
    let rig = rig();
    let rule = json!({
        "id": "nightly",
        "cron": "*/5 * * * *",
        "source_bundle": common::source_bundle_for_starlark_named("nightly.star", CRON_PACK),
        "event_params": {"slot": "slot"},
    });
    assert_eq!(register(&rig.router, &rule).await.0, StatusCode::CREATED);
    let (_, listing) = common::get_json(&rig.router, "/api/v1/triggers").await;
    assert!(listing[0]["next_fire_at"].is_string(), "{listing}");

    let at = instant_ms("2026-12-08T10:05:10Z");
    let first = sweep(&rig.state, at).await;
    assert_eq!(first.fired.len(), 1, "{first:?}");
    assert_eq!(first.fired[0].slot, "cron:nightly:2026-12-08T10:05Z");
    assert_eq!(first.fired[0].admission.status, "admitted", "{first:?}");
    let execution_id = first.fired[0].admission.execution_id.clone().unwrap();
    assert!(
        rig.invocation_json(&execution_id)
            .contains("2026-12-08T10:05Z")
    );

    let again = sweep(&rig.state, at + 40_000).await;
    assert!(again.fired.is_empty(), "{again:?}");
    let (a, b) = tokio::join!(sweep(&rig.state, at + 1), sweep(&rig.state, at + 2));
    assert!(a.fired.is_empty() && b.fired.is_empty());

    // A control restart: a new service over the same state directory.
    let restarted = state_for(
        &rig.stack,
        Some(service(&rig.webhook_state_dir(), Some(SECRET), None)),
    );
    assert!(sweep(&restarted, at + 50_000).await.fired.is_empty());
    assert_eq!(rig.invocation_count(), 1);

    assert!(
        sweep(&rig.state, instant_ms("2026-12-08T10:06:00Z"))
            .await
            .fired
            .is_empty()
    );
    let next = sweep(&restarted, instant_ms("2026-12-08T10:10:59Z")).await;
    assert_eq!(next.fired.len(), 1, "{next:?}");
    assert_eq!(rig.invocation_count(), 2);
    assert_eq!(
        rig.ledger("cron:nightly:2026-12-08T10:05Z"),
        [(
            "nightly".to_owned(),
            "admitted".to_owned(),
            Some(execution_id)
        )]
    );
}

// --- the GitHub reporter against a mock GitHub ------------------------------

#[derive(Default)]
struct MockGitHub {
    next_id: u64,
    /// `(id, issue number, body)`.
    comments: Vec<(u64, u64, String)>,
    check_runs: Vec<Value>,
    /// `METHOD path` of every request.
    log: Vec<String>,
    unauthorized: usize,
    /// Answer every listing with this status and [`FAILURE_BODY`].
    fail_listings: Option<StatusCode>,
    /// Hold every listing this long before answering.
    listing_delay: std::time::Duration,
}

/// An error body whose byte 512 falls inside a 3-byte `—`.
fn failure_body() -> String {
    format!("{}{}", "x".repeat(511), "—".repeat(64))
}

/// The mock's listing preamble: log, apply the configured delay, and answer the
/// configured failure (or `None` to proceed).
async fn listing_gate(
    gh: &Gh,
    headers: &HeaderMap,
    line: String,
) -> Option<axum::response::Response> {
    use axum::response::IntoResponse;
    record(gh, headers, line);
    let (delay, fail) = {
        let gh = gh.lock().unwrap();
        (gh.listing_delay, gh.fail_listings)
    };
    tokio::time::sleep(delay).await;
    fail.map(|status| (status, failure_body()).into_response())
}

type Gh = Arc<Mutex<MockGitHub>>;

fn record(gh: &Gh, headers: &HeaderMap, line: String) {
    let mut gh = gh.lock().unwrap();
    if headers.get("authorization").and_then(|v| v.to_str().ok())
        != Some(&format!("Bearer {TOKEN}"))
    {
        gh.unauthorized += 1;
    }
    gh.log.push(line);
}

async fn list_comments(
    State(gh): State<Gh>,
    headers: HeaderMap,
    AxPath((_owner, _repo, number)): AxPath<(String, String, u64)>,
    Query(query): Query<BTreeMap<String, String>>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if let Some(failure) = listing_gate(&gh, &headers, format!("GET comments {number}")).await {
        return failure;
    }
    let page: usize = query.get("page").and_then(|p| p.parse().ok()).unwrap_or(1);
    let per_page: usize = query
        .get("per_page")
        .and_then(|p| p.parse().ok())
        .unwrap_or(30);
    let gh = gh.lock().unwrap();
    let items: Vec<Value> = gh
        .comments
        .iter()
        .filter(|(_, n, _)| *n == number)
        .skip((page - 1) * per_page)
        .take(per_page)
        .map(|(id, _, body)| json!({"id": id, "body": body}))
        .collect();
    axum::Json(json!(items)).into_response()
}

async fn create_comment(
    State(gh): State<Gh>,
    headers: HeaderMap,
    AxPath((_owner, _repo, number)): AxPath<(String, String, u64)>,
    axum::Json(body): axum::Json<Value>,
) -> (StatusCode, axum::Json<Value>) {
    record(&gh, &headers, format!("POST comment {number}"));
    let mut gh = gh.lock().unwrap();
    gh.next_id += 1;
    let id = gh.next_id;
    let text = body["body"].as_str().unwrap().to_owned();
    gh.comments.push((id, number, text));
    (StatusCode::CREATED, axum::Json(json!({"id": id})))
}

async fn update_comment(
    State(gh): State<Gh>,
    headers: HeaderMap,
    AxPath((_owner, _repo, id)): AxPath<(String, String, u64)>,
    axum::Json(body): axum::Json<Value>,
) -> axum::Json<Value> {
    record(&gh, &headers, format!("PATCH comment {id}"));
    let mut gh = gh.lock().unwrap();
    let comment = gh.comments.iter_mut().find(|c| c.0 == id).unwrap();
    body["body"].as_str().unwrap().clone_into(&mut comment.2);
    axum::Json(json!({"id": id}))
}

async fn list_check_runs(
    State(gh): State<Gh>,
    headers: HeaderMap,
    AxPath((_owner, _repo, sha)): AxPath<(String, String, String)>,
    Query(query): Query<BTreeMap<String, String>>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if let Some(failure) = listing_gate(&gh, &headers, "GET check-runs".to_owned()).await {
        return failure;
    }
    let gh = gh.lock().unwrap();
    let runs: Vec<Value> = gh
        .check_runs
        .iter()
        .filter(|run| {
            run["head_sha"] == json!(sha)
                && query
                    .get("check_name")
                    .is_none_or(|n| run["name"] == json!(n))
        })
        .cloned()
        .collect();
    axum::Json(json!({"total_count": runs.len(), "check_runs": runs})).into_response()
}

async fn create_check_run(
    State(gh): State<Gh>,
    headers: HeaderMap,
    axum::Json(mut body): axum::Json<Value>,
) -> (StatusCode, axum::Json<Value>) {
    record(&gh, &headers, "POST check-run".to_owned());
    let mut gh = gh.lock().unwrap();
    gh.next_id += 1;
    body["id"] = json!(gh.next_id);
    gh.check_runs.push(body.clone());
    (StatusCode::CREATED, axum::Json(body))
}

async fn update_check_run(
    State(gh): State<Gh>,
    headers: HeaderMap,
    AxPath((_owner, _repo, id)): AxPath<(String, String, u64)>,
    axum::Json(body): axum::Json<Value>,
) -> axum::Json<Value> {
    record(&gh, &headers, format!("PATCH check-run {id}"));
    let mut gh = gh.lock().unwrap();
    let run = gh
        .check_runs
        .iter_mut()
        .find(|run| run["id"] == json!(id))
        .unwrap();
    assert!(
        body.get("head_sha").is_none(),
        "GitHub refuses head_sha on update"
    );
    for (key, value) in body.as_object().unwrap() {
        run[key] = value.clone();
    }
    axum::Json(run.clone())
}

async fn mock_github() -> (Gh, String, tokio::task::JoinHandle<()>) {
    let gh: Gh = Arc::default();
    let app = Router::new()
        .route(
            "/repos/{owner}/{repo}/issues/{number}/comments",
            get(list_comments).post(create_comment),
        )
        .route(
            "/repos/{owner}/{repo}/issues/comments/{id}",
            patch(update_comment),
        )
        .route(
            "/repos/{owner}/{repo}/commits/{sha}/check-runs",
            get(list_check_runs),
        )
        .route("/repos/{owner}/{repo}/check-runs", post(create_check_run))
        .route(
            "/repos/{owner}/{repo}/check-runs/{id}",
            patch(update_check_run),
        )
        .with_state(Arc::clone(&gh));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (gh, base, task)
}

fn reporter_config(base: &str) -> GitHubReporterConfig {
    GitHubReporterConfig {
        api_base: base.to_owned(),
        token: TOKEN.to_owned(),
        check_name: "kata run".to_owned(),
    }
}

fn count(gh: &Gh, prefix: &str) -> usize {
    gh.lock()
        .unwrap()
        .log
        .iter()
        .filter(|line| line.starts_with(prefix))
        .count()
}

/// An admitted PR execution gets ONE marked comment and ONE Check Run
/// (`external_id = kata:<id>`), created on admission and updated IN PLACE as it
/// reaches `completed: success`; a further sweep writes nothing; and a crash
/// that lost the last report's record (simulated by clearing it in
/// `webhooks.db`) is answered by the observer finding both effects — no second
/// comment or check run, and no rewrite of an identical body.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn reports_are_created_once_and_updated_in_place() {
    let (gh, base, _server) = mock_github().await;
    let rig = rig_with(Some(SECRET), Some(reporter_config(&base)));
    let rule = pr_rule("pr", json!({"comment": true, "check_run": true}));
    assert_eq!(register(&rig.router, &rule).await.0, StatusCode::CREATED);
    let payload = pr_payload("opened", "acme/widgets", 42);
    let (status, body) = deliver(&rig.router, "pull_request", "d-rep", &payload, None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let execution_id = body["execution_id"].as_str().unwrap().to_owned();
    assert_eq!(count(&gh, "POST comment 42"), 1);
    assert_eq!(count(&gh, "POST check-run"), 1);

    let record = common::wait_terminal(&rig.stack.executor, &execution_id).await;
    assert_eq!(
        record.status,
        kata_api::executor::ExecutionStatus::Completed
    );
    let swept = sweep(&rig.state, 0).await;
    assert!(swept.errors.is_empty(), "{swept:?}");

    {
        let gh = gh.lock().unwrap();
        assert_eq!(gh.unauthorized, 0, "every request carries the token");
        assert_eq!(gh.comments.len(), 1, "{:?}", gh.comments);
        let (_, number, text) = &gh.comments[0];
        assert_eq!(*number, 42);
        assert!(
            text.starts_with(&format!(
                "<!-- kata-run-v1 execution={execution_id} workflow=pr-review stage=run -->\n"
            )),
            "{text}"
        );
        assert!(text.contains("completed: success"), "{text}");
        assert_eq!(gh.check_runs.len(), 1);
        let run = &gh.check_runs[0];
        assert_eq!(run["external_id"], json!(format!("kata:{execution_id}")));
        assert_eq!(run["head_sha"], json!(SHA));
        assert_eq!(run["name"], json!("kata run"));
        assert_eq!(run["status"], json!("completed"));
        assert_eq!(run["conclusion"], json!("success"));
    }
    assert_eq!(count(&gh, "POST"), 2, "nothing was created twice");

    let before = gh.lock().unwrap().log.len();
    let quiet = sweep(&rig.state, 0).await;
    assert_eq!(quiet.reports_updated, 0);
    assert_eq!(
        gh.lock().unwrap().log.len(),
        before,
        "a settled report writes nothing"
    );

    // Lose the record of the last report, as a crash after the write would.
    let conn = Connection::open(rig.webhook_state_dir().join("webhooks.db")).unwrap();
    conn.execute(
        "UPDATE webhook_reports SET last_reported = NULL, terminal = 0",
        [],
    )
    .unwrap();
    drop(conn);
    let replay = sweep(&rig.state, 0).await;
    assert!(replay.errors.is_empty(), "{replay:?}");
    assert_eq!(count(&gh, "POST"), 2, "the observer found both effects");
    let patches_after_replay = count(&gh, "PATCH");
    let gh_state = gh.lock().unwrap();
    assert_eq!(gh_state.comments.len(), 1);
    assert_eq!(gh_state.check_runs.len(), 1);
    drop(gh_state);
    // The replayed report matched the settled effects byte for byte.
    let replay_patches: Vec<_> = gh
        .lock()
        .unwrap()
        .log
        .iter()
        .skip(before)
        .filter(|l| l.starts_with("PATCH"))
        .cloned()
        .collect();
    assert!(
        replay_patches.is_empty(),
        "{replay_patches:?} ({patches_after_replay})"
    );
}

/// An existing marked comment (from an earlier main, or a lost record) is
/// PATCHed in place — no POST — and other executions' comments are untouched.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn an_existing_marker_is_updated_in_place_not_duplicated() {
    let (gh, base, _server) = mock_github().await;
    let execution = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    {
        let mut gh = gh.lock().unwrap();
        gh.next_id = 100;
        // 150 unrelated comments push the marker onto page two.
        for i in 0..150 {
            gh.comments.push((i + 1, 9, format!("unrelated {i}")));
        }
        gh.comments.push((
            500,
            9,
            format!("<!-- kata-run-v1 execution={execution} workflow=old stage=run -->\nold"),
        ));
        gh.comments.push((
            501,
            9,
            "<!-- kata-run-v1 execution=01ARZ3NDEKTSV4RRFFQ69G5FAW workflow=x stage=run -->"
                .to_owned(),
        ));
    }
    let reporter = GitHubReporter::new(reporter_config(&base)).unwrap();
    let report = RunReport {
        execution_id: execution.to_owned(),
        workflow: "pr-review".to_owned(),
        stage: "run".to_owned(),
        status: ReportStatus::InProgress,
        summary: "running".to_owned(),
    };
    assert_eq!(
        reporter
            .upsert_comment("acme/widgets", 9, &report)
            .await
            .unwrap(),
        UpsertOutcome::Updated(500)
    );
    assert_eq!(
        reporter
            .upsert_comment("acme/widgets", 9, &report)
            .await
            .unwrap(),
        UpsertOutcome::Unchanged(500)
    );
    let gh = gh.lock().unwrap();
    assert_eq!(gh.log.iter().filter(|l| l.starts_with("POST")).count(), 0);
    assert_eq!(gh.comments.len(), 152);
    assert!(
        gh.comments
            .iter()
            .any(|c| c.0 == 500 && c.2.contains("in progress"))
    );
    assert!(
        gh.comments
            .iter()
            .any(|c| c.0 == 501 && !c.2.contains("in progress"))
    );
}

/// A comment listing at its bound proves no absence: with every page full and
/// no marker, the reporter refuses to create rather than risk a duplicate.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn a_full_comment_listing_refuses_to_create() {
    let (gh, base, _server) = mock_github().await;
    {
        let mut gh = gh.lock().unwrap();
        for i in 0..1000 {
            gh.comments.push((i + 1, 3, format!("noise {i}")));
        }
    }
    let reporter = GitHubReporter::new(reporter_config(&base)).unwrap();
    let report = RunReport {
        execution_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
        workflow: "w".to_owned(),
        stage: "run".to_owned(),
        status: ReportStatus::Queued,
        summary: "s".to_owned(),
    };
    let error = reporter
        .upsert_comment("acme/widgets", 3, &report)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("bound"), "{error}");
    assert_eq!(count(&gh, "POST"), 0);
}

/// A GitHub error body whose truncation point falls inside a multi-byte
/// character is reported as an error, never a panic.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn a_multibyte_github_error_body_is_an_error_not_a_panic() {
    let (gh, base, _server) = mock_github().await;
    gh.lock().unwrap().fail_listings = Some(StatusCode::UNPROCESSABLE_ENTITY);
    let reporter = GitHubReporter::new(reporter_config(&base)).unwrap();
    let report = RunReport {
        execution_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
        workflow: "w".to_owned(),
        stage: "run".to_owned(),
        status: ReportStatus::Queued,
        summary: "s".to_owned(),
    };
    let error = reporter
        .upsert_comment("acme/widgets", 3, &report)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("422"), "{error}");
    assert!(error.len() < 1024, "the body is bounded: {error}");
    let error = reporter
        .upsert_check_run("acme/widgets", SHA, &report)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("422"), "{error}");
}

/// Reports for one execution are reconciled one at a time: four concurrent
/// sweeps over a report nobody has made yet (the first attempt at admission
/// failed) create ONE comment and ONE Check Run, even with GitHub's listings slow
/// enough that every sweep would otherwise observe "absent" before any writes.
#[kata_test_utils::kata_timeout]
#[tokio::test]
async fn concurrent_reconcilers_create_each_report_once() {
    let (gh, base, _server) = mock_github().await;
    gh.lock().unwrap().fail_listings = Some(StatusCode::SERVICE_UNAVAILABLE);
    let rig = rig_with(Some(SECRET), Some(reporter_config(&base)));
    let rule = pr_rule("pr", json!({"comment": true, "check_run": true}));
    assert_eq!(register(&rig.router, &rule).await.0, StatusCode::CREATED);
    let payload = pr_payload("opened", "acme/widgets", 42);
    let (status, body) = deliver(&rig.router, "pull_request", "d-race", &payload, None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(
        count(&gh, "POST"),
        0,
        "the first report failed at the listing"
    );

    {
        let mut gh = gh.lock().unwrap();
        gh.fail_listings = None;
        gh.listing_delay = std::time::Duration::from_millis(150);
    }
    let (a, b, c, d) = tokio::join!(
        sweep(&rig.state, 0),
        sweep(&rig.state, 0),
        sweep(&rig.state, 0),
        sweep(&rig.state, 0)
    );
    for report in [&a, &b, &c, &d] {
        assert!(report.errors.is_empty(), "{report:?}");
    }
    assert_eq!(
        count(&gh, "POST comment"),
        1,
        "{:?}",
        gh.lock().unwrap().log
    );
    assert_eq!(
        count(&gh, "POST check-run"),
        1,
        "{:?}",
        gh.lock().unwrap().log
    );
    let gh = gh.lock().unwrap();
    assert_eq!(gh.comments.len(), 1);
    assert_eq!(gh.check_runs.len(), 1);
}
