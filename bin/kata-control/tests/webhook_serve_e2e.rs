//! End-to-end tests driving the REAL spawned `kata-control serve` binary with
//! webhook & cron trigger boot wiring:
//!
//! 1. Spawns `kata-control serve` with `--webhook-secret-file`,
//!    `--webhook-state-dir`, `--github-token-file`, `--github-api-base`, and
//!    `--webhook-sweep-interval-secs`.
//! 2. Connects a host-free `RemoteNodeClient` over WebSocket so workflow
//!    admission succeeds without needing rootless OCI/KVM on the test host.
//! 3. Registers a GitHub `pull_request` trigger via `POST /api/v1/triggers`.
//! 4. Delivers an HMAC-SHA256 signed `pull_request` opened webhook to
//!    `POST /api/v1/webhooks/github`, verifies refusal on bad signature (`401`),
//!    verifies admission in a second read-only `operational.db` handle and
//!    `webhooks.db` handle, verifies deduplication (`200 {"deduplicated": true}`)
//!    on replay, verifies mock GitHub received the exact ADR 0002 marked PR
//!    comment and Check Run (with zero duplicates across sweeper ticks), and
//!    verifies clean shutdown on `SIGTERM`.
//! 5. Proves fail-closed startup refusals for partial/invalid webhook flags
//!    (`--github-token-file` without `--webhook-secret-file`, loose `0644`
//!    secret permissions, empty secret, `--webhook-state-dir == data_dir`, and
//!    `--webhook-sweep-interval-secs 0`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, patch, post};
use kata_api::webhooks::github::signature_header_value;
use kata_api::webhooks::reporter::{check_run_external_id, comment_marker};
use kata_crypto::{SigningKey, VerifyingKey};
use kata_node_session::{HelloMode, NodeIsolationClass, NodeSessionClientConfig, RemoteNodeClient};
use kata_transport::WorkerSideTransport as _;
use kata_types::bundle::SourceBundle;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::process::{Child, Command};

const WEBHOOK_SECRET: &str = "e2e-spawned-daemon-webhook-secret";
const GITHUB_TOKEN: &str = "ghs_e2e_installation_token_012345";
const HEAD_SHA: &str = "0123456789abcdef0123456789abcdef01234567";

const PR_PACK: &str = r#"
run = stage(id = "run", run = "echo reviewing pull request")
workflow(
    "pr-review",
    root = [run],
    params = {
        "repo": field("string"),
        "pr": field("integer"),
        "mode": field("string", default = "full"),
    },
)
"#;

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn take(&mut self) -> Option<Child> {
        self.0.take()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
        }
    }
}

#[derive(Default)]
struct MockGitHubState {
    next_id: u64,
    auth_headers: Vec<String>,
    comments: Vec<(u64, u64, String)>,
    check_runs: Vec<Value>,
}

type GhState = Arc<Mutex<MockGitHubState>>;

fn record_auth(gh: &GhState, headers: &HeaderMap) {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    gh.lock().unwrap().auth_headers.push(auth);
}

async fn list_comments(
    State(gh): State<GhState>,
    headers: HeaderMap,
    AxPath((_owner, _repo, number)): AxPath<(String, String, u64)>,
    Query(query): Query<BTreeMap<String, String>>,
) -> axum::Json<Value> {
    record_auth(&gh, &headers);
    let page: usize = query.get("page").and_then(|v| v.parse().ok()).unwrap_or(1);
    let per_page: usize = query
        .get("per_page")
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let gh = gh.lock().unwrap();
    let items: Vec<Value> = gh
        .comments
        .iter()
        .filter(|(_, n, _)| *n == number)
        .skip((page - 1) * per_page)
        .take(per_page)
        .map(|(id, _, body)| json!({ "id": id, "body": body }))
        .collect();
    axum::Json(json!(items))
}

async fn create_comment(
    State(gh): State<GhState>,
    headers: HeaderMap,
    AxPath((_owner, _repo, number)): AxPath<(String, String, u64)>,
    axum::Json(body): axum::Json<Value>,
) -> (StatusCode, axum::Json<Value>) {
    record_auth(&gh, &headers);
    let mut gh = gh.lock().unwrap();
    gh.next_id += 1;
    let id = gh.next_id;
    let text = body["body"].as_str().unwrap().to_owned();
    gh.comments.push((id, number, text));
    (StatusCode::CREATED, axum::Json(json!({ "id": id })))
}

async fn update_comment(
    State(gh): State<GhState>,
    headers: HeaderMap,
    AxPath((_owner, _repo, id)): AxPath<(String, String, u64)>,
    axum::Json(body): axum::Json<Value>,
) -> axum::Json<Value> {
    record_auth(&gh, &headers);
    let mut gh = gh.lock().unwrap();
    let comment = gh.comments.iter_mut().find(|c| c.0 == id).unwrap();
    body["body"].as_str().unwrap().clone_into(&mut comment.2);
    axum::Json(json!({ "id": id }))
}

async fn list_check_runs(
    State(gh): State<GhState>,
    headers: HeaderMap,
    AxPath((_owner, _repo, sha)): AxPath<(String, String, String)>,
    Query(query): Query<BTreeMap<String, String>>,
) -> axum::Json<Value> {
    record_auth(&gh, &headers);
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
    axum::Json(json!({ "total_count": runs.len(), "check_runs": runs }))
}

async fn create_check_run(
    State(gh): State<GhState>,
    headers: HeaderMap,
    axum::Json(mut body): axum::Json<Value>,
) -> (StatusCode, axum::Json<Value>) {
    record_auth(&gh, &headers);
    let mut gh = gh.lock().unwrap();
    gh.next_id += 1;
    body["id"] = json!(gh.next_id);
    gh.check_runs.push(body.clone());
    (StatusCode::CREATED, axum::Json(body))
}

async fn update_check_run(
    State(gh): State<GhState>,
    headers: HeaderMap,
    AxPath((_owner, _repo, id)): AxPath<(String, String, u64)>,
    axum::Json(body): axum::Json<Value>,
) -> axum::Json<Value> {
    record_auth(&gh, &headers);
    let mut gh = gh.lock().unwrap();
    let run = gh
        .check_runs
        .iter_mut()
        .find(|run| run["id"] == json!(id))
        .unwrap();
    assert!(
        body.get("head_sha").is_none(),
        "GitHub refuses head_sha on PATCH check-run"
    );
    for (k, v) in body.as_object().unwrap() {
        run[k] = v.clone();
    }
    axum::Json(run.clone())
}

async fn spawn_mock_github() -> (GhState, String, tokio::task::JoinHandle<()>) {
    let state: GhState = Arc::default();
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
        .with_state(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (state, base, task)
}

fn write_secret_file(path: &Path, contents: &str, mode: u32) {
    std::fs::write(path, contents).expect("write secret file");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod secret");
}

fn write_control_config(config_path: &Path, data_dir: &Path) {
    std::fs::write(
        config_path,
        format!(
            "[node]\n\
             id = \"webhook-serve-e2e\"\n\
             data_dir = {:?}\n\n\
             [workers]\n\
             dispatch_deadline_ms = 5000\n\
             heartbeat_interval_ms = 1000\n\
             heartbeat_grace_ms = 10000\n\
             max_workers = 4\n\n\
             [api]\n\
             bind = \"127.0.0.1:0\"\n\
             [api.auth]\n\
             type = \"disabled\"\n",
            data_dir.display().to_string(),
        ),
    )
    .expect("write kata.toml");
}

async fn wait_stderr_markers(
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStderr>>,
    prefixes: &[&str],
) -> Vec<String> {
    let mut found: Vec<Option<String>> = vec![None; prefixes.len()];
    let mut seen = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(45), async {
        while found.iter().any(Option::is_none) {
            let line = lines
                .next_line()
                .await
                .expect("read stderr line")
                .unwrap_or_else(|| {
                    panic!(
                        "kata-control exited before emitting {prefixes:?};\nstderr:\n{}",
                        seen.join("\n")
                    )
                });
            for (idx, prefix) in prefixes.iter().enumerate() {
                if found[idx].is_none()
                    && let Some(val) = line.strip_prefix(prefix)
                {
                    found[idx] = Some(val.trim().to_owned());
                }
            }
            seen.push(line);
        }
    })
    .await;
    assert!(
        res.is_ok(),
        "timed out waiting for stderr markers {prefixes:?};\nstderr so far:\n{}",
        seen.join("\n")
    );
    found.into_iter().map(Option::unwrap).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kata_control_serve_webhooks_admit_deduplicate_report_and_shutdown_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let control_bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    let data_dir = dir.path().join("control-data");
    let webhook_state_dir = dir.path().join("webhook-state");
    let config_path = dir.path().join("kata.toml");
    write_control_config(&config_path, &data_dir);

    let secret_file = dir.path().join("webhook.secret");
    let token_file = dir.path().join("github.token");
    write_secret_file(&secret_file, &format!("{WEBHOOK_SECRET}\n"), 0o600);
    write_secret_file(&token_file, &format!("{GITHUB_TOKEN}\n"), 0o600);

    // 1. Keygen control plane and admit a host-free RemoteNodeClient identity.
    let identity_dir = kata_types::identity_dir::default_sibling_identity_dir(&data_dir);
    let keygen_out = StdCommand::new(&control_bin)
        .args(["keygen", "--out-dir", identity_dir.to_str().unwrap()])
        .output()
        .expect("run kata-control keygen");
    assert!(
        keygen_out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );
    let ctrl_pub_hex = String::from_utf8(keygen_out.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let ctrl_pub_bytes: [u8; 32] = hex::decode(&ctrl_pub_hex).unwrap().try_into().unwrap();
    let pinned_control_key = VerifyingKey::from_bytes(ctrl_pub_bytes).unwrap();

    let node_key = SigningKey::from_seed([0x5A; 32]);
    let node_pub_hex = hex::encode(node_key.verifying_key().to_bytes());
    let join_token_file = dir.path().join("join-token.json");
    let tok_out = StdCommand::new(&control_bin)
        .args([
            "node",
            "token-create",
            "--config",
            config_path.to_str().unwrap(),
            "--name",
            "webhook-e2e-node",
            "--slots",
            "2",
            "--out",
            join_token_file.to_str().unwrap(),
        ])
        .output()
        .expect("node token-create");
    assert!(
        tok_out.status.success(),
        "token-create failed: {}",
        String::from_utf8_lossy(&tok_out.stderr)
    );
    let admit_out = StdCommand::new(&control_bin)
        .args([
            "node",
            "admit",
            "--config",
            config_path.to_str().unwrap(),
            "--token-file",
            join_token_file.to_str().unwrap(),
            "--pubkey",
            &node_pub_hex,
        ])
        .output()
        .expect("node admit");
    assert!(
        admit_out.status.success(),
        "node admit failed: {}",
        String::from_utf8_lossy(&admit_out.stderr)
    );

    // 2. Start local mock GitHub REST API server.
    let (gh_state, gh_base, gh_task) = spawn_mock_github().await;

    // 3. Spawn REAL `kata-control serve` with webhook + reporter + sweeper flags.
    let mut child = Command::new(&control_bin)
        .args([
            "serve",
            "--config",
            config_path.to_str().unwrap(),
            "--node-session-listen",
            "127.0.0.1:0",
            "--webhook-secret-file",
            secret_file.to_str().unwrap(),
            "--webhook-state-dir",
            webhook_state_dir.to_str().unwrap(),
            "--github-token-file",
            token_file.to_str().unwrap(),
            "--github-api-base",
            &gh_base,
            "--webhook-sweep-interval-secs",
            "1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control serve");

    let mut stderr_lines = BufReader::new(child.stderr.take().expect("stderr pipe")).lines();
    let mut guard = ChildGuard::new(child);

    let markers = wait_stderr_markers(
        &mut stderr_lines,
        &[
            "KATA_NODE_SESSION_LISTENING=",
            "KATA_WEBHOOKS_ENABLED=",
            "KATA_CONTROL_LISTENING=",
        ],
    )
    .await;
    let ws_addr = &markers[0];
    let reported_wh_dir = &markers[1];
    let api_addr = &markers[2];
    assert_eq!(Path::new(reported_wh_dir), webhook_state_dir.as_path());
    let base_url = format!("http://{api_addr}");

    // 4. Connect a host-free RemoteNodeClient over WebSocket so executions admit.
    let node_client = RemoteNodeClient::connect(NodeSessionClientConfig {
        control_ws_url: format!("ws://{ws_addr}"),
        node_signing_key: node_key,
        pinned_control_key,
        generation: 1,
        incarnation: 1,
        release: kata_release_digest::RELEASE_ID.to_owned(),
        executor_term_hex: "bb".repeat(32),
        isolation_class: NodeIsolationClass::Oci,
        availability: kata_node_session::NodeAvailability::AlwaysOn,
        suspend_window_ms: 0,
        containment_certified: true,
        subtree_clean: true,
        slots: 2,
        prior_intake: Vec::new(),
        mode: HelloMode::Hello,
    })
    .await
    .expect("connect RemoteNodeClient");
    let _ = wait_stderr_markers(&mut stderr_lines, &["KATA_NODE_CONNECTED="]).await;

    // Drain remaining stderr so the daemon never blocks on a full stderr pipe.
    let stderr_drain =
        tokio::spawn(async move { while let Ok(Some(_)) = stderr_lines.next_line().await {} });

    let kata_client = kata_client::KataClient::new(&base_url).expect("build KataClient");
    let _ = kata_client.health().await.expect("GET /api/v1/health");
    let http = reqwest::Client::new();

    // 5. Register a pull_request trigger via POST /api/v1/triggers.
    let mut files = BTreeMap::new();
    files.insert("pr-review.star".to_owned(), PR_PACK.to_owned());
    let bundle = SourceBundle::new("pr-review.star".to_owned(), files, BTreeMap::new(), None)
        .expect("valid SourceBundle");
    let trigger_body = json!({
        "id": "pr-review",
        "github": {
            "event": "pull_request",
            "actions": ["opened", "synchronize"],
            "repos": ["acme/widgets"],
        },
        "source_bundle": bundle,
        "params": { "mode": "quick" },
        "event_params": { "repo": "repo", "pr": "pr_number" },
        "report": { "comment": true, "check_run": true },
    });
    let reg_resp = http
        .post(format!("{base_url}/api/v1/triggers"))
        .json(&trigger_body)
        .send()
        .await
        .expect("POST /api/v1/triggers");
    assert_eq!(reg_resp.status(), StatusCode::CREATED);

    let list_resp = http
        .get(format!("{base_url}/api/v1/triggers"))
        .send()
        .await
        .expect("GET /api/v1/triggers");
    assert_eq!(list_resp.status(), StatusCode::OK);
    let listed: Value = list_resp.json().await.expect("decode triggers list");
    assert_eq!(listed.as_array().expect("triggers array").len(), 1);
    assert_eq!(listed[0]["id"], "pr-review");

    // 6. Verify invalid signature is refused 401 before touching ledger or admission.
    let payload_bytes = json!({
        "action": "opened",
        "number": 42,
        "pull_request": {
            "number": 42,
            "head": { "sha": HEAD_SHA, "ref": "feature/webhooks" },
            "base": { "ref": "main" },
            "labels": [],
            "author_association": "MEMBER",
        },
        "repository": { "full_name": "acme/widgets" },
        "sender": { "login": "octocat" },
    })
    .to_string()
    .into_bytes();
    let bad_sig_resp = http
        .post(format!("{base_url}/api/v1/webhooks/github"))
        .header("Content-Type", "application/json")
        .header("X-GitHub-Event", "pull_request")
        .header("X-GitHub-Delivery", "72d3162e-cc78-11e3-81ab-4c9367dc0958")
        .header(
            "X-Hub-Signature-256",
            signature_header_value(b"wrong-secret", &payload_bytes),
        )
        .body(payload_bytes.clone())
        .send()
        .await
        .expect("POST bad sig");
    assert_eq!(bad_sig_resp.status(), StatusCode::UNAUTHORIZED);

    // 7. Send real HMAC-SHA256 signed pull_request webhook -> 202 Accepted.
    let delivery_id = "72d3162e-cc78-11e3-81ab-4c9367dc0958";
    let valid_sig = signature_header_value(WEBHOOK_SECRET.as_bytes(), &payload_bytes);
    let deliver_resp = http
        .post(format!("{base_url}/api/v1/webhooks/github"))
        .header("Content-Type", "application/json")
        .header("X-GitHub-Event", "pull_request")
        .header("X-GitHub-Delivery", delivery_id)
        .header("X-Hub-Signature-256", &valid_sig)
        .body(payload_bytes.clone())
        .send()
        .await
        .expect("POST signed pull_request webhook");
    let deliver_status = deliver_resp.status();
    let deliver_json: Value = deliver_resp.json().await.expect("decode delivery JSON");
    assert_eq!(
        deliver_status,
        StatusCode::ACCEPTED,
        "expected 202 Accepted, got {deliver_status}: {deliver_json}"
    );
    assert_eq!(deliver_json["deduplicated"], json!(false));
    assert_eq!(deliver_json["matched"], json!(1));
    let execution_id = deliver_json["execution_id"]
        .as_str()
        .expect("execution_id string")
        .to_owned();
    assert!(!execution_id.is_empty());

    // 8. Verify real execution admitted in read-only operational.db & webhooks.db
    //    (external observer handles, never asking kata-control's HTTP API alone).
    let op_conn = Connection::open_with_flags(
        data_dir.join("operational.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("open operational.db read-only");
    let inv_count: i64 = op_conn
        .query_row("SELECT count(*) FROM invocations", [], |r| r.get(0))
        .expect("count invocations");
    assert_eq!(inv_count, 1, "exactly one invocation admitted");
    let ulid = ulid::Ulid::from_string(&execution_id).expect("valid execution ULID");
    let inv_json_bytes: Vec<u8> = op_conn
        .query_row(
            "SELECT invocation_json FROM invocations WHERE execution_id = ?1",
            [ulid.to_bytes().as_slice()],
            |r| r.get(0),
        )
        .expect("read invocation_json for execution_id");
    let inv_json_str = String::from_utf8(inv_json_bytes).expect("utf8 invocation_json");
    assert!(inv_json_str.contains("acme/widgets"), "{inv_json_str}");
    assert!(inv_json_str.contains("42"), "{inv_json_str}");
    assert!(inv_json_str.contains("quick"), "{inv_json_str}");
    assert!(
        !data_dir.join("webhooks.db").exists(),
        "webhooks.db must never be placed in data_dir root"
    );

    let wh_conn = Connection::open_with_flags(
        webhook_state_dir.join("webhooks.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("open webhooks.db read-only");
    let (ledger_status, ledger_exec): (String, Option<String>) = wh_conn
        .query_row(
            "SELECT status, execution_id FROM webhook_deliveries
             WHERE delivery_id = ?1 AND trigger_id = 'pr-review'",
            [delivery_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("read delivery row");
    assert_eq!(ledger_status, "admitted");
    assert_eq!(ledger_exec.as_deref(), Some(execution_id.as_str()));

    // 9. Replay exact same X-GitHub-Delivery -> 200 {"deduplicated": true}, still 1 invocation.
    let replay_resp = http
        .post(format!("{base_url}/api/v1/webhooks/github"))
        .header("Content-Type", "application/json")
        .header("X-GitHub-Event", "pull_request")
        .header("X-GitHub-Delivery", delivery_id)
        .header("X-Hub-Signature-256", &valid_sig)
        .body(payload_bytes)
        .send()
        .await
        .expect("replay webhook");
    let replay_status = replay_resp.status();
    let replay_json: Value = replay_resp.json().await.expect("decode replay JSON");
    assert_eq!(replay_status, StatusCode::OK, "{replay_json}");
    assert_eq!(replay_json["deduplicated"], json!(true));
    assert_eq!(replay_json["execution_id"], json!(execution_id));

    let inv_count_after_replay: i64 = op_conn
        .query_row("SELECT count(*) FROM invocations", [], |r| r.get(0))
        .expect("recount invocations");
    assert_eq!(
        inv_count_after_replay, 1,
        "replayed delivery must not admit a second execution"
    );

    // 10. Verify mock GitHub received exact ADR 0002 marked PR comment & Check Run,
    //     and remains idempotent across sweeper ticks.
    tokio::time::sleep(Duration::from_millis(1400)).await;
    {
        let gh = gh_state.lock().unwrap();
        assert!(!gh.auth_headers.is_empty(), "mock GitHub received requests");
        assert!(
            gh.auth_headers
                .iter()
                .all(|h| h == &format!("Bearer {GITHUB_TOKEN}")),
            "every GitHub request must carry the token from --github-token-file: {:?}",
            gh.auth_headers
        );
        assert_eq!(
            gh.comments.len(),
            1,
            "expected exactly 1 marked PR comment (zero duplicates across sweeps): {:?}",
            gh.comments
        );
        let (_, pr_number, comment_body) = &gh.comments[0];
        assert_eq!(*pr_number, 42);
        let expected_marker = comment_marker(&execution_id, "pr-review", "run");
        assert!(
            comment_body.starts_with(&expected_marker),
            "comment body must start with ADR 0002 marker `{expected_marker}`, got:\n{comment_body}"
        );

        assert_eq!(
            gh.check_runs.len(),
            1,
            "expected exactly 1 Check Run (zero duplicates across sweeps): {:?}",
            gh.check_runs
        );
        let run = &gh.check_runs[0];
        assert_eq!(run["name"], json!("kata"));
        assert_eq!(run["head_sha"], json!(HEAD_SHA));
        assert_eq!(
            run["external_id"],
            json!(check_run_external_id(&execution_id))
        );
    }

    // 11. Disconnect node client and verify clean SIGTERM shutdown of kata-control + sweeper.
    let _ = node_client.shutdown().await;
    let mut running = guard.take().expect("running child");
    let pid = nix::unistd::Pid::from_raw(i32::try_from(running.id().unwrap()).unwrap());
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).expect("send SIGTERM");
    let exit_status = tokio::time::timeout(Duration::from_secs(15), running.wait())
        .await
        .expect("kata-control must exit promptly on SIGTERM")
        .expect("wait on kata-control");
    assert!(
        exit_status.success(),
        "kata-control serve must exit cleanly (0) on SIGTERM, got {exit_status}"
    );

    eprintln!(
        "WEBHOOK-SERVE-E2E: execution_id={execution_id} delivery={delivery_id} \
         replay_deduplicated=true comments=1 check_runs=1 sigterm_exit={exit_status}"
    );

    stderr_drain.abort();
    gh_task.abort();
    drop(op_conn);
    drop(wh_conn);
}

#[test]
fn kata_control_serve_refuses_invalid_or_partial_webhook_flags_fail_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let control_bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    let data_dir = dir.path().join("control-data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let config_path = dir.path().join("kata.toml");
    write_control_config(&config_path, &data_dir);

    let good_secret = dir.path().join("good.secret");
    write_secret_file(&good_secret, "valid-secret\n", 0o600);
    let loose_secret = dir.path().join("loose.secret");
    write_secret_file(&loose_secret, "valid-secret\n", 0o644);
    let empty_secret = dir.path().join("empty.secret");
    write_secret_file(&empty_secret, "   \n", 0o600);
    let good_token = dir.path().join("good.token");
    write_secret_file(&good_token, "ghs_tok\n", 0o600);

    let cases: &[(&str, Vec<&str>, &str)] = &[
        (
            "github-token-file without webhook-secret-file",
            vec!["--github-token-file", good_token.to_str().unwrap()],
            "--webhook-secret-file",
        ),
        (
            "loose 0644 webhook-secret-file",
            vec!["--webhook-secret-file", loose_secret.to_str().unwrap()],
            "0600",
        ),
        (
            "empty webhook-secret-file",
            vec!["--webhook-secret-file", empty_secret.to_str().unwrap()],
            "must not be empty",
        ),
        (
            "webhook-state-dir equal to data_dir",
            vec![
                "--webhook-secret-file",
                good_secret.to_str().unwrap(),
                "--webhook-state-dir",
                data_dir.to_str().unwrap(),
            ],
            "never equal [node].data_dir",
        ),
        (
            "zero webhook-sweep-interval-secs",
            vec![
                "--webhook-secret-file",
                good_secret.to_str().unwrap(),
                "--webhook-sweep-interval-secs",
                "0",
            ],
            "must be non-zero",
        ),
    ];

    for (label, extra_args, expected_needle) in cases {
        let mut cmd = StdCommand::new(&control_bin);
        cmd.args(["serve", "--config", config_path.to_str().unwrap()])
            .args(extra_args)
            .env_remove("KATA_WEBHOOK_SECRET_FILE")
            .env_remove("KATA_WEBHOOK_STATE_DIR")
            .env_remove("KATA_GITHUB_TOKEN_FILE")
            .env_remove("KATA_GITHUB_API_BASE")
            .env_remove("KATA_WEBHOOK_SWEEP_INTERVAL_SECS");
        let out = cmd.output().expect("run kata-control serve");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "{label}: expected fail-closed non-zero exit, got success\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains(expected_needle),
            "{label}: expected `{expected_needle}` in stderr, got:\n{stderr}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kata_control_serve_default_webhook_subdir_survives_restart_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let control_bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    let data_dir = dir.path().join("control-data");
    let config_path = dir.path().join("kata.toml");
    write_control_config(&config_path, &data_dir);

    let secret_file = dir.path().join("webhook.secret");
    write_secret_file(&secret_file, "restart-proof-secret\n", 0o600);

    // Boot twice on the same data_dir with default `--webhook-state-dir`
    // (`<data_dir>/webhooks`), proving `refuse_undeclared_databases` stays clean
    // across restarts and `webhooks.db` lives strictly inside the subdirectory.
    for boot in 1..=2 {
        let mut child = Command::new(&control_bin)
            .args([
                "serve",
                "--config",
                config_path.to_str().unwrap(),
                "--webhook-secret-file",
                secret_file.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kata-control serve");
        let mut lines = BufReader::new(child.stderr.take().expect("stderr")).lines();
        let mut guard = ChildGuard::new(child);
        let markers = wait_stderr_markers(
            &mut lines,
            &["KATA_WEBHOOKS_ENABLED=", "KATA_CONTROL_LISTENING="],
        )
        .await;
        let expected_subdir = std::fs::canonicalize(&data_dir).unwrap().join("webhooks");
        assert_eq!(
            Path::new(&markers[0]),
            expected_subdir.as_path(),
            "boot {boot}: default webhook state dir must be <data_dir>/webhooks"
        );
        assert!(
            expected_subdir.join("webhooks.db").is_file(),
            "boot {boot}: webhooks.db created in <data_dir>/webhooks"
        );
        assert!(
            !data_dir.join("webhooks.db").exists(),
            "boot {boot}: webhooks.db must never be in data_dir root"
        );
        let drain = tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        let mut running = guard.take().unwrap();
        let pid = nix::unistd::Pid::from_raw(i32::try_from(running.id().unwrap()).unwrap());
        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).expect("send SIGTERM");
        let status = tokio::time::timeout(Duration::from_secs(10), running.wait())
            .await
            .expect("exit promptly on SIGTERM")
            .expect("wait");
        assert!(status.success(), "boot {boot}: clean exit 0 on SIGTERM");
        drain.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kata_control_serve_refuses_nonexistent_traversal_and_symlink_webhook_state_dirs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let control_bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    let data_dir = dir.path().join("control-data");
    let identity_dir = kata_types::identity_dir::default_sibling_identity_dir(&data_dir);
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let config_path = dir.path().join("kata.toml");
    write_control_config(&config_path, &data_dir);

    let secret_file = dir.path().join("webhook.secret");
    write_secret_file(&secret_file, "valid-secret\n", 0o600);

    let real_target = dir.path().join("real-target");
    std::fs::create_dir_all(&real_target).unwrap();
    std::fs::set_permissions(&real_target, std::fs::Permissions::from_mode(0o700)).unwrap();
    let symlink_dir = dir.path().join("symlink-dir");
    std::os::unix::fs::symlink(&real_target, &symlink_dir).unwrap();

    let cases: &[(&str, PathBuf, &str)] = &[
        (
            "nonexistent intermediate segment collapsing to data_dir",
            data_dir.join("nonexistent").join(".."),
            "never equal [node].data_dir",
        ),
        (
            "nonexistent intermediate segment collapsing to identity_dir",
            identity_dir.join("nonexistent").join(".."),
            "identity directory",
        ),
        (
            "symlinked ancestor directory",
            symlink_dir.join("webhooks"),
            "symlink",
        ),
        (
            "direct symlink target directory",
            symlink_dir.clone(),
            "symlink",
        ),
        (
            "nonexistent segment traversing back to symlinked ancestor",
            dir.path()
                .join("ghost")
                .join("..")
                .join("symlink-dir")
                .join("webhooks"),
            "symlink",
        ),
    ];

    for (label, state_dir, expected_needle) in cases {
        let mut child = Command::new(&control_bin)
            .args([
                "serve",
                "--config",
                config_path.to_str().unwrap(),
                "--webhook-secret-file",
                secret_file.to_str().unwrap(),
                "--webhook-state-dir",
                state_dir.to_str().unwrap(),
            ])
            .env_remove("KATA_WEBHOOK_SECRET_FILE")
            .env_remove("KATA_WEBHOOK_STATE_DIR")
            .env_remove("KATA_GITHUB_TOKEN_FILE")
            .env_remove("KATA_GITHUB_API_BASE")
            .env_remove("KATA_WEBHOOK_SWEEP_INTERVAL_SECS")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn kata-control serve");
        let stderr_pipe = child.stderr.take().expect("stderr pipe");
        let mut guard = ChildGuard::new(child);

        let stderr_task = tokio::spawn(async move {
            let mut lines = BufReader::new(stderr_pipe).lines();
            let mut buf = Vec::new();
            while let Ok(Some(line)) = lines.next_line().await {
                buf.push(line);
            }
            buf.join("\n")
        });

        let wait_res = tokio::time::timeout(Duration::from_secs(20), async {
            guard.0.as_mut().unwrap().wait().await
        })
        .await;

        let Ok(Ok(status)) = wait_res else {
            // Daemon stayed alive instead of failing closed!
            drop(guard);
            let stderr = stderr_task.await.unwrap_or_default();
            panic!(
                "{label}: expected fail-closed immediate exit, but kata-control kept running!\nstderr:\n{stderr}"
            );
        };
        let _ = guard.take();
        let stderr = stderr_task.await.unwrap_or_default();
        assert!(
            !status.success(),
            "{label}: expected non-zero exit, got {status}\nstderr:\n{stderr}"
        );
        assert!(
            stderr.contains(expected_needle),
            "{label}: expected `{expected_needle}` in stderr, got:\n{stderr}"
        );
    }

    assert!(
        !data_dir.join("webhooks.db").exists(),
        "webhooks.db must never be created inside data_dir root"
    );
    assert!(
        !real_target.join("webhooks").exists(),
        "must never create subdirectories through a symlinked ancestor"
    );
}
