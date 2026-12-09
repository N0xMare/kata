//! Real spawned-daemon hybrid multi-gateway + 4-tier RBAC + per-principal spend
//! cap + durable audit log end-to-end proof (100% host-free).
//!
//! Spawns ONE real `kata-control serve` child process wired with:
//! * `--gateway-url-api-key <mock-gw-api>` (generation 5, expects Cloudflare
//!   Access headers + `cf-control-token`)
//! * `--gateway-url-oauth <mock-gw-oauth>` (generation 1, asserts ZERO
//!   Cloudflare Access headers + expects `oauth-control-token` loaded from an
//!   owner-only `0600` file via `--gateway-control-token-oauth-file`)
//! * `--effects-repo org/hybrid-repo` + Ed25519 `SignedToken` API auth
//!
//! Proves against the live spawned daemon and `kata-control node revoke`:
//! 1. Boot admission-mirror reconciliation reaches BOTH gateways independently
//!    with their exact per-endpoint auth tokens and CF Access header posture.
//! 2. Full 4-tier v2 RBAC (`Viewer`, `Submitter` with workflow/repo allowlists
//!    and `--spend-cap-usd`, `Operator`, `Admin`), tampered-token `401` refusal,
//!    disallowed workflow/repo `403` refusals, and durable `submitted_by` +
//!    `principal_spend_cap_micros` persistence on `execution_lifecycle`.
//! 3. Durable `api_audit_log` persistence and `Admin`-only `GET /api/v1/audit`
//!    filtering (`KataClient::list_audit`) verified against an independent
//!    read-only `rusqlite::Connection` with zero bearer-token leakage.
//! 4. `kata-control node revoke` mirrors node revocation to BOTH routed
//!    gateways (`POST /control/v1/revocations`) with exact per-endpoint auth.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use kata_client::{AuditQuery, KataClient};
use kata_crypto::api_token::{ApiTokenConstraints, mint_api_token_with_constraints};
use kata_crypto::{SigningKey, VerifyingKey, encode_api_token, mint_api_token};
use kata_gateway_contract::{
    AdmissionMirrorSnapshot, AdmissionMirrorSyncRequest, AdmissionMirrorSyncResponse,
    HEADER_CF_ACCESS_CLIENT_ID, HEADER_CF_ACCESS_CLIENT_SECRET, NodeRevocationSyncRequest,
    NodeRevocationSyncResponse,
};
use kata_node_session::{HelloMode, NodeIsolationClass, NodeSessionClientConfig, RemoteNodeClient};
use kata_types::bundle::SourceBundle;
use kata_types::identity::ApiScope;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use smol_str::SmolStr;
use tokio::io::{AsyncBufReadExt as _, BufReader};
use tokio::process::{Child, Command};

const CF_CONTROL_TOKEN: &str = "cf-gateway-control-secret";
const OAUTH_CONTROL_TOKEN: &str = "oauth-gateway-control-secret";
const CF_ACCESS_CLIENT_ID: &str = "cf-access-id-e2e";
const CF_ACCESS_CLIENT_SECRET: &str = "cf-access-secret-e2e";

const ALLOWED_WORKFLOW: &str = r#"
work = stage(id = "work", run = "echo ok")
workflow("hybrid-allowed", root = [work])
"#;

const FORBIDDEN_WORKFLOW: &str = r#"
work = stage(id = "work", run = "echo forbidden")
workflow("prod-deploy", root = [work])
"#;

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    async fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.start_kill();
        }
    }
}

fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(0)
}

struct MockGatewayState {
    generation: u64,
    expected_token: String,
    expect_cf_access: bool,
    admission_seq: u64,
    mirror_reads: usize,
    mirror_syncs: usize,
    revocations: Vec<NodeRevocationSyncRequest>,
    header_violations: Vec<String>,
}

type GwState = Arc<Mutex<MockGatewayState>>;

fn check_gateway_headers(state: &mut MockGatewayState, headers: &HeaderMap, endpoint: &str) {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let expected_auth = format!("Bearer {}", state.expected_token);
    if auth.as_deref() != Some(expected_auth.as_str()) {
        state.header_violations.push(format!(
            "{endpoint}: expected Authorization `{expected_auth}`, got `{auth:?}`"
        ));
    }

    let cf_id = headers
        .get(HEADER_CF_ACCESS_CLIENT_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let cf_secret = headers
        .get(HEADER_CF_ACCESS_CLIENT_SECRET)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if state.expect_cf_access {
        if cf_id.as_deref() != Some(CF_ACCESS_CLIENT_ID)
            || cf_secret.as_deref() != Some(CF_ACCESS_CLIENT_SECRET)
        {
            state.header_violations.push(format!(
                "{endpoint}: missing/wrong CF Access headers: id={cf_id:?}, secret={cf_secret:?}"
            ));
        }
    } else if cf_id.is_some() || cf_secret.is_some() {
        state.header_violations.push(format!(
            "{endpoint}: unexpected CF Access headers on OAuth gateway: id={cf_id:?}"
        ));
    }
}

async fn gw_healthz(State(gw): State<GwState>, headers: HeaderMap) -> axum::Json<Value> {
    let mut guard = gw.lock().unwrap();
    let cf_id = headers
        .get(HEADER_CF_ACCESS_CLIENT_ID)
        .and_then(|v| v.to_str().ok());
    let cf_secret = headers
        .get(HEADER_CF_ACCESS_CLIENT_SECRET)
        .and_then(|v| v.to_str().ok());
    if guard.expect_cf_access {
        if cf_id != Some(CF_ACCESS_CLIENT_ID) || cf_secret != Some(CF_ACCESS_CLIENT_SECRET) {
            guard.header_violations.push(format!(
                "GET /healthz: missing/wrong CF Access headers: id={cf_id:?}"
            ));
        }
    } else if cf_id.is_some() || cf_secret.is_some() {
        guard.header_violations.push(format!(
            "GET /healthz: unexpected CF Access headers on OAuth gateway: id={cf_id:?}"
        ));
    }
    axum::Json(json!({ "ok": true, "gateway_generation": guard.generation }))
}

async fn gw_get_admission_mirror(
    State(gw): State<GwState>,
    headers: HeaderMap,
) -> axum::Json<AdmissionMirrorSnapshot> {
    let mut guard = gw.lock().unwrap();
    check_gateway_headers(&mut guard, &headers, "GET /control/v1/admission-mirror");
    guard.mirror_reads += 1;
    axum::Json(AdmissionMirrorSnapshot {
        admission_seq: guard.admission_seq,
        admitted_nodes: Vec::new(),
        revoked_nodes: Vec::new(),
    })
}

async fn gw_sync_admission_mirror(
    State(gw): State<GwState>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<AdmissionMirrorSyncRequest>,
) -> axum::Json<AdmissionMirrorSyncResponse> {
    let mut guard = gw.lock().unwrap();
    check_gateway_headers(&mut guard, &headers, "POST /control/v1/admission-mirror");
    guard.mirror_syncs += 1;
    guard.admission_seq = guard.admission_seq.max(req.admission_seq);
    axum::Json(AdmissionMirrorSyncResponse::Accepted {
        admission_seq: guard.admission_seq,
        gateway_generation: guard.generation,
        synced_at_unix_ms: now_unix_ms(),
    })
}

async fn gw_sync_revocation(
    State(gw): State<GwState>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<NodeRevocationSyncRequest>,
) -> axum::Json<NodeRevocationSyncResponse> {
    let mut guard = gw.lock().unwrap();
    check_gateway_headers(&mut guard, &headers, "POST /control/v1/revocations");
    guard.admission_seq = guard.admission_seq.max(req.admission_seq);
    let node_id = req.node_id.clone();
    let node_public_key_hex = req.node_public_key_hex.clone();
    let generation = guard.generation;
    guard.revocations.push(req);
    axum::Json(NodeRevocationSyncResponse {
        node_id,
        node_public_key_hex,
        gateway_generation: generation,
        mirrored_at_unix_ms: now_unix_ms(),
    })
}

async fn spawn_mock_gateway(
    generation: u64,
    expected_token: &str,
    expect_cf_access: bool,
) -> (GwState, String, tokio::task::JoinHandle<()>) {
    let state = Arc::new(Mutex::new(MockGatewayState {
        generation,
        expected_token: expected_token.to_owned(),
        expect_cf_access,
        admission_seq: 0,
        mirror_reads: 0,
        mirror_syncs: 0,
        revocations: Vec::new(),
        header_violations: Vec::new(),
    }));
    let app = Router::new()
        .route("/healthz", get(gw_healthz))
        .route(
            "/control/v1/admission-mirror",
            get(gw_get_admission_mirror).post(gw_sync_admission_mirror),
        )
        .route("/control/v1/revocations", post(gw_sync_revocation))
        .with_state(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (state, url, task)
}

fn bundle_for(entry: &str, source: &str) -> SourceBundle {
    let mut files = BTreeMap::new();
    files.insert(entry.to_owned(), source.to_owned());
    SourceBundle::new(entry.to_owned(), files, BTreeMap::new(), None).expect("valid SourceBundle")
}

async fn wait_stderr_markers(
    lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStderr>>,
    prefixes: &[&str],
) -> Vec<String> {
    let mut found: Vec<Option<String>> = vec![None; prefixes.len()];
    let mut seen = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(30), async {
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

fn write_secret_file(path: &Path, contents: &str) {
    std::fs::write(path, contents).expect("write secret file");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod 0600");
}

#[kata_test_utils::kata_timeout(secs = 45)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_multi_gateway_boot_revocation_four_tier_rbac_and_durable_audit_e2e() {
    let dir = tempfile::tempdir().expect("tempdir");
    let control_bin = PathBuf::from(env!("CARGO_BIN_EXE_kata-control"));
    let data_dir = dir.path().join("control-data");
    let config_path = dir.path().join("kata.toml");

    // 1. Start TWO mock Model Gateways at DIFFERENT generations with distinct auth:
    //    * mock-gw-api:   gen 5, CF Access headers + CF_CONTROL_TOKEN
    //    * mock-gw-oauth: gen 1, ZERO CF Access headers + OAUTH_CONTROL_TOKEN
    let (gw_api_state, gw_api_url, gw_api_task) =
        spawn_mock_gateway(5, CF_CONTROL_TOKEN, true).await;
    let (gw_oauth_state, gw_oauth_url, gw_oauth_task) =
        spawn_mock_gateway(1, OAUTH_CONTROL_TOKEN, false).await;

    // 2. Write host-free shell-only kata.toml with Ed25519 SignedToken API auth.
    let api_signing_key = SigningKey::from_seed([0x77; 32]);
    let verifying_key_path = dir.path().join("api-verifying.pub");
    std::fs::write(
        &verifying_key_path,
        hex::encode(api_signing_key.verifying_key().to_bytes()),
    )
    .expect("write api verifying key");

    let oauth_token_file = dir.path().join("oauth-gw.token");
    write_secret_file(&oauth_token_file, &format!("{OAUTH_CONTROL_TOKEN}\n"));

    std::fs::write(
        &config_path,
        format!(
            "[node]\n\
             id = \"hybrid-rbac-e2e\"\n\
             data_dir = {:?}\n\n\
             [workers]\n\
             dispatch_deadline_ms = 5000\n\
             heartbeat_interval_ms = 1000\n\
             heartbeat_grace_ms = 10000\n\
             max_workers = 4\n\n\
             [api]\n\
             bind = \"127.0.0.1:0\"\n\
             [api.auth]\n\
             type = \"signed_token\"\n\
             verifying_key_file = {:?}\n\n\
             [agents.shell]\n",
            data_dir.display().to_string(),
            verifying_key_path.display().to_string(),
        ),
    )
    .expect("write kata.toml");

    // 3. Keygen control plane + admit one host-free RemoteNodeClient so admission succeeds.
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

    let node_key = SigningKey::from_seed([0x6B; 32]);
    let node_pub_hex = hex::encode(node_key.verifying_key().to_bytes());
    let join_token_file = dir.path().join("join-token.json");
    let tok_out = StdCommand::new(&control_bin)
        .args([
            "node",
            "token-create",
            "--config",
            config_path.to_str().unwrap(),
            "--name",
            "hybrid-e2e-node",
            "--slots",
            "4",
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

    // 4. Spawn ONE real `kata-control serve` configured with BOTH gateways.
    let mut child = Command::new(&control_bin)
        .args([
            "serve",
            "--config",
            config_path.to_str().unwrap(),
            "--node-session-listen",
            "127.0.0.1:0",
            "--effects-repo",
            "org/hybrid-repo",
            "--gateway-url-api-key",
            &gw_api_url,
            "--gateway-url-oauth",
            &gw_oauth_url,
            "--gateway-control-token",
            CF_CONTROL_TOKEN,
            "--gateway-control-token-oauth-file",
            oauth_token_file.to_str().unwrap(),
            "--gateway-cf-access-client-id",
            CF_ACCESS_CLIENT_ID,
            "--gateway-cf-access-client-secret",
            CF_ACCESS_CLIENT_SECRET,
            "--gateway-oauth-no-cf-access",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn kata-control serve");

    let mut stderr_lines = BufReader::new(child.stderr.take().expect("stderr pipe")).lines();
    let mut guard = ChildGuard::new(child);

    let markers = wait_stderr_markers(
        &mut stderr_lines,
        &["KATA_NODE_SESSION_LISTENING=", "KATA_CONTROL_LISTENING="],
    )
    .await;
    let ws_addr = &markers[0];
    let api_addr = &markers[1];
    let base_url = format!("http://{api_addr}");

    // Boot must have reconciled admission mirrors against BOTH gateways with zero header violations!
    {
        let api_gw = gw_api_state.lock().unwrap();
        assert!(
            api_gw.header_violations.is_empty(),
            "mock-gw-api header violations: {:?}",
            api_gw.header_violations
        );
        assert!(api_gw.mirror_reads >= 1 && api_gw.mirror_syncs >= 1);

        let oauth_gw = gw_oauth_state.lock().unwrap();
        assert!(
            oauth_gw.header_violations.is_empty(),
            "mock-gw-oauth header violations: {:?}",
            oauth_gw.header_violations
        );
        assert!(oauth_gw.mirror_reads >= 1 && oauth_gw.mirror_syncs >= 1);
    }

    // 5. Connect host-free RemoteNodeClient over WebSocket so executions admit.
    let _node_client = RemoteNodeClient::connect(NodeSessionClientConfig {
        control_ws_url: format!("ws://{ws_addr}"),
        node_signing_key: node_key,
        pinned_control_key,
        generation: 1,
        incarnation: 1,
        release: kata_release_digest::RELEASE_ID.to_owned(),
        executor_term_hex: "cc".repeat(32),
        isolation_class: NodeIsolationClass::Oci,
        availability: kata_node_session::NodeAvailability::AlwaysOn,
        suspend_window_ms: 0,
        containment_certified: true,
        subtree_clean: true,
        slots: 4,
        prior_intake: Vec::new(),
        mode: HelloMode::Hello,
    })
    .await
    .expect("connect RemoteNodeClient");
    let _ = wait_stderr_markers(&mut stderr_lines, &["KATA_NODE_CONNECTED="]).await;
    let stderr_drain =
        tokio::spawn(async move { while let Ok(Some(_)) = stderr_lines.next_line().await {} });

    // 6. Mint signed v2 tokens across all 4 RBAC tiers + a tampered token.
    let issued_at = chrono::Utc::now() - chrono::Duration::minutes(5);
    let viewer_tok = encode_api_token(
        &mint_api_token(
            &api_signing_key,
            ApiScope::Viewer,
            "bob-viewer",
            issued_at,
            None,
        )
        .expect("mint viewer"),
    );
    let alice_tok = encode_api_token(
        &mint_api_token_with_constraints(
            &api_signing_key,
            ApiScope::Submitter,
            "alice",
            issued_at,
            None,
            ApiTokenConstraints {
                allowed_repos: Some(vec![SmolStr::new("org/hybrid-repo")]),
                allowed_workflows: Some(vec![SmolStr::new("hybrid-allowed")]),
                spend_cap_micros: Some(10_000),
            },
        )
        .expect("mint alice"),
    );
    let mut tampered = mint_api_token_with_constraints(
        &api_signing_key,
        ApiScope::Submitter,
        "alice",
        issued_at,
        None,
        ApiTokenConstraints {
            allowed_repos: Some(vec![SmolStr::new("org/hybrid-repo")]),
            allowed_workflows: Some(vec![SmolStr::new("hybrid-allowed")]),
            spend_cap_micros: Some(10_000),
        },
    )
    .expect("mint tampered base");
    tampered.spend_cap_micros = None; // mutate after signing
    let tampered_tok = encode_api_token(&tampered);
    let wrong_repo_tok = encode_api_token(
        &mint_api_token_with_constraints(
            &api_signing_key,
            ApiScope::Submitter,
            "mallory",
            issued_at,
            None,
            ApiTokenConstraints {
                allowed_repos: Some(vec![SmolStr::new("org/other-repo")]),
                allowed_workflows: Some(vec![SmolStr::new("hybrid-allowed")]),
                spend_cap_micros: None,
            },
        )
        .expect("mint mallory"),
    );
    let operator_tok = encode_api_token(
        &mint_api_token(
            &api_signing_key,
            ApiScope::Operator,
            "ops-dave",
            issued_at,
            None,
        )
        .expect("mint operator"),
    );
    let admin_tok = encode_api_token(
        &mint_api_token(
            &api_signing_key,
            ApiScope::Admin,
            "root-admin",
            issued_at,
            None,
        )
        .expect("mint admin"),
    );

    let admin_client = KataClient::with_bearer_token(&base_url, &admin_tok).unwrap();
    let http = reqwest::Client::new();
    let allowed_bundle = bundle_for("hybrid-allowed.star", ALLOWED_WORKFLOW);
    let forbidden_bundle = bundle_for("prod-deploy.star", FORBIDDEN_WORKFLOW);

    // 7. RBAC tier, tamper, and allowlist enforcement against live spawned kata-control.
    assert_eq!(
        http.get(format!("{base_url}/api/v1/executions"))
            .header("authorization", format!("Bearer {viewer_tok}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.post(format!("{base_url}/api/v1/executions"))
            .header("authorization", format!("Bearer {viewer_tok}"))
            .json(&json!({ "source_bundle": allowed_bundle }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.get(format!("{base_url}/api/v1/audit"))
            .header("authorization", format!("Bearer {viewer_tok}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.get(format!("{base_url}/api/v1/audit"))
            .header("authorization", format!("Bearer {operator_tok}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.post(format!("{base_url}/api/v1/executions"))
            .header("authorization", format!("Bearer {tampered_tok}"))
            .json(&json!({ "source_bundle": allowed_bundle }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        http.post(format!("{base_url}/api/v1/executions"))
            .header("authorization", format!("Bearer {alice_tok}"))
            .json(&json!({ "source_bundle": forbidden_bundle }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        http.post(format!("{base_url}/api/v1/executions"))
            .header("authorization", format!("Bearer {wrong_repo_tok}"))
            .json(&json!({ "source_bundle": allowed_bundle }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 8. Allowed workflow + repo -> 202 Accepted and persists principal + spend cap durably.
    let sub_resp = http
        .post(format!("{base_url}/api/v1/executions"))
        .header("authorization", format!("Bearer {alice_tok}"))
        .json(&json!({ "source_bundle": allowed_bundle }))
        .send()
        .await
        .unwrap();
    assert_eq!(sub_resp.status(), StatusCode::ACCEPTED);
    let exec_id = sub_resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 9. Admin `GET /api/v1/audit` via typed `KataClient::list_audit`.
    let all_audit = admin_client
        .list_audit(&AuditQuery {
            limit: Some(100),
            ..AuditQuery::default()
        })
        .await
        .expect("Admin GET /api/v1/audit succeeds");
    assert_eq!(all_audit.len(), 7);
    let alice_audit = admin_client
        .list_audit(&AuditQuery {
            principal: Some("alice".to_owned()),
            limit: Some(50),
            ..AuditQuery::default()
        })
        .await
        .expect("filtered audit query");
    assert_eq!(alice_audit.len(), 2); // 1 disallowed workflow 403 + 1 accepted 202
    assert!(
        alice_audit
            .iter()
            .any(|row| row.status_code == 403 && row.decision == "deny")
    );
    assert!(
        alice_audit
            .iter()
            .any(|row| row.status_code == 202 && row.decision == "allow")
    );

    // 10. Independent read-only SQLite verification of `execution_lifecycle` and `api_audit_log`.
    let ro = Connection::open_with_flags(
        data_dir.join("operational.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("open operational.db read-only");
    let exec_ulid = ulid::Ulid::from_string(&exec_id).unwrap();
    let (sub_by, cap): (Option<String>, Option<i64>) = ro
        .query_row(
            "SELECT submitted_by, principal_spend_cap_micros FROM execution_lifecycle WHERE execution_id = ?1",
            [exec_ulid.to_bytes().as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(sub_by.as_deref(), Some("alice"));
    assert_eq!(cap, Some(10_000));

    let raw_audit_count: i64 = ro
        .query_row("SELECT COUNT(*) FROM api_audit_log", [], |r| r.get(0))
        .unwrap();
    assert_eq!(usize::try_from(raw_audit_count).unwrap(), all_audit.len());
    let mut detail_stmt = ro
        .prepare("SELECT principal, detail FROM api_audit_log")
        .unwrap();
    for row in detail_stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .unwrap()
    {
        let (p, d) = row.unwrap();
        for secret in [
            &viewer_tok,
            &alice_tok,
            &tampered_tok,
            &wrong_repo_tok,
            &operator_tok,
            &admin_tok,
        ] {
            assert!(!p.contains(secret.as_str()));
            assert!(!d.contains(secret.as_str()));
        }
    }

    // 11. Stop `kata-control serve` cleanly, then verify `kata-control node revoke`
    //     mirrors the revocation to BOTH routed gateways with per-endpoint auth!
    stderr_drain.abort();
    guard.kill_and_wait().await;

    let revoke_out = StdCommand::new(&control_bin)
        .args([
            "node",
            "revoke",
            "--config",
            config_path.to_str().unwrap(),
            "--name",
            "hybrid-e2e-node",
            "--gateway-url-api-key",
            &gw_api_url,
            "--gateway-url-oauth",
            &gw_oauth_url,
            "--gateway-control-token",
            CF_CONTROL_TOKEN,
            "--gateway-control-token-oauth-file",
            oauth_token_file.to_str().unwrap(),
            "--gateway-cf-access-client-id",
            CF_ACCESS_CLIENT_ID,
            "--gateway-cf-access-client-secret",
            CF_ACCESS_CLIENT_SECRET,
            "--gateway-oauth-no-cf-access",
        ])
        .output()
        .expect("run kata-control node revoke");
    assert!(
        revoke_out.status.success(),
        "node revoke failed: {}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );

    {
        let api_gw = gw_api_state.lock().unwrap();
        assert!(
            api_gw.header_violations.is_empty(),
            "mock-gw-api header violations after revoke: {:?}",
            api_gw.header_violations
        );
        assert_eq!(api_gw.revocations.len(), 1);
        assert_eq!(api_gw.revocations[0].node_public_key_hex, node_pub_hex);

        let oauth_gw = gw_oauth_state.lock().unwrap();
        assert!(
            oauth_gw.header_violations.is_empty(),
            "mock-gw-oauth header violations after revoke: {:?}",
            oauth_gw.header_violations
        );
        assert_eq!(oauth_gw.revocations.len(), 1);
        assert_eq!(oauth_gw.revocations[0].node_public_key_hex, node_pub_hex);
    }

    gw_api_task.abort();
    gw_oauth_task.abort();
}
