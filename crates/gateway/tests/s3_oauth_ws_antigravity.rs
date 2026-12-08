//! ADR 0003 §5 S3 conformance tests for the Rust Model Gateway (`crates/gateway`):
//! 1. Single-flight serialized OAuth refresh across 16 concurrent Claude + 16 concurrent
//!    ChatGPT turns (strict single-use refresh token mock issuer asserting ZERO double-spend,
//!    `0600` atomic revision bump on disk, Claude `oauth-2025-04-20` beta header + `?beta=true`,
//!    ChatGPT `ChatGPT-Account-ID`, and HTTP 401 reactive refresh under a NEW Mark 2).
//! 2. Safe non-destructive `import_login_dir`, offline `inspect_login_dir` (zero token leaks),
//!    owner-only `0600` refusal, ChatGPT device-code login flow, and `/control/v1/oauth/credentials`.
//! 3. Authenticated WebSocket Responses upgrade proxy (`GET /v1/responses`) via both
//!    `kata-ws-v1.` bearer envelopes and `x-kata-node-*` headers, per-`response.create` durable
//!    marks, undeclared model refusal, unknown client message termination, and live `SliceRevoke`
//!    mid-stream cut!
//! 4. `GoogleAntigravity` (`POST /v1/antigravity`) proxying in both `ApiKey` (Gemini SSE
//!    `usageMetadata` metering) and `GoogleOAuth` (`v1internal`, project injection) modes, plus
//!    action/model allowlist refusal and client auth header stripping.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::Router;
use axum::body::Bytes;
use axum::extract::Query;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures::{SinkExt as _, StreamExt as _};
use kata_crypto::SigningKey;
use kata_gateway::{
    EMPTY_BODY_SHA256_HEX, GATEWAY_WS_BEARER_PREFIX, GatewayControlClient, GatewayJournal,
    GatewayLoginFile, GatewayLoginFileState, GatewayNodeClient, GatewayOAuthStore,
    GatewayServerConfig, GatewayServerState, HEADER_MODEL, HEADER_UPSTREAM_ACTION, LoginMode,
    MarkTerminal, ModelPricingRate, ModelProtocol, OAuthCredentialUpsertRequest, OAuthIssuerConfig,
    OAuthProvider, SliceGrantRequest, SseStreamObserver, UpstreamProvider, WsAuthEnvelope,
    ensure_owner_only_dir, gateway_router, import_login_dir, inspect_login_dir,
    login_chatgpt_device_code, node_request_signing_bytes, unix_now_ms, verify_owner_only_file,
};
use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;

async fn spawn_router(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

fn make_unsigned_jwt(claims: &serde_json::Value) -> String {
    let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    format!("{hdr}.{body}.sig")
}

fn read_marks_readonly_sqlite(
    db_path: &std::path::Path,
    slice_id: &str,
) -> Vec<(String, i64, i64)> {
    let conn =
        rusqlite::Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("open gateway.db read-only");
    let mut stmt = conn
        .prepare(
            "SELECT terminal_kind, input_tokens, output_tokens
             FROM marks WHERE slice_id = ?1
             ORDER BY mark_seq ASC",
        )
        .expect("prepare");
    stmt.query_map([slice_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("query")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect")
}

#[tokio::test]
async fn single_flight_concurrent_oauth_refresh_claude_and_chatgpt_and_401_new_mark() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("gateway.db");
    let login_dir = dir.path().join("logins");
    ensure_owner_only_dir(&login_dir).expect("create 0700 login_dir");

    // Track single-use rotating refresh tokens: re-spending any consumed token -> 400!
    struct IssuerState {
        claude_refreshes: AtomicUsize,
        chatgpt_refreshes: AtomicUsize,
        double_spends: AtomicUsize,
        spent_refresh_tokens: Mutex<HashSet<String>>,
    }
    let issuer_state = Arc::new(IssuerState {
        claude_refreshes: AtomicUsize::new(0),
        chatgpt_refreshes: AtomicUsize::new(0),
        double_spends: AtomicUsize::new(0),
        spent_refresh_tokens: Mutex::new(HashSet::new()),
    });

    let claude_issuer = Arc::clone(&issuer_state);
    let chatgpt_issuer = Arc::clone(&issuer_state);
    let issuer_url = spawn_router(
        Router::new()
            .route(
                "/claude/token",
                post(move |body: Bytes| {
                    let st = Arc::clone(&claude_issuer);
                    async move {
                        let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let rt = req["refresh_token"].as_str().unwrap().to_owned();
                        {
                            let mut spent = st.spent_refresh_tokens.lock();
                            if !spent.insert(rt.clone()) {
                                st.double_spends.fetch_add(1, Ordering::SeqCst);
                                return (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error": "invalid_grant",
                                        "error_description": "refresh token already spent"
                                    })),
                                );
                            }
                        }
                        // Artificial delay so all 16 concurrent turns contend on the refresh lock!
                        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                        let n = st.claude_refreshes.fetch_add(1, Ordering::SeqCst) + 1;
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "access_token": format!("claude-access-r{n}"),
                                "refresh_token": format!("claude-refresh-r{n}"),
                                "expires_in": 3600,
                                "scope": "user:profile user:inference",
                                "account": { "uuid": "claude-acct-1" },
                                "organization": { "uuid": "claude-org-1" }
                            })),
                        )
                    }
                }),
            )
            .route(
                "/oauth/token",
                post(move |body: Bytes| {
                    let st = Arc::clone(&chatgpt_issuer);
                    async move {
                        let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let rt = req["refresh_token"].as_str().unwrap().to_owned();
                        {
                            let mut spent = st.spent_refresh_tokens.lock();
                            if !spent.insert(rt.clone()) {
                                st.double_spends.fetch_add(1, Ordering::SeqCst);
                                return (
                                    StatusCode::BAD_REQUEST,
                                    axum::Json(serde_json::json!({
                                        "error": "invalid_grant",
                                        "error_description": "refresh token already spent"
                                    })),
                                );
                            }
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                        let n = st.chatgpt_refreshes.fetch_add(1, Ordering::SeqCst) + 1;
                        let jwt = make_unsigned_jwt(&serde_json::json!({
                            "exp": (unix_now_ms() / 1000) + 3600,
                            "https://api.openai.com/auth": {
                                "chatgpt_account_id": "chatgpt-acct-77"
                            }
                        }));
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "access_token": jwt,
                                "refresh_token": format!("chatgpt-refresh-r{n}"),
                                "expires_in": 3600
                            })),
                        )
                    }
                }),
            ),
    )
    .await;

    // Seed expired kata-worker-format OAuth envelopes inside `login_dir` (0600).
    let oauth_cfg = OAuthIssuerConfig {
        claude_token_url: format!("{issuer_url}/claude/token"),
        chatgpt_issuer_url: issuer_url.clone(),
        ..OAuthIssuerConfig::default()
    };
    let store = Arc::new(GatewayOAuthStore::new(&login_dir, oauth_cfg).expect("oauth store"));
    let past_ms = unix_now_ms().saturating_sub(60_000);
    store
        .upsert_credential(&OAuthCredentialUpsertRequest {
            provider: "claude_oauth".to_owned(),
            access_token: "claude-access-expired".to_owned(),
            refresh_token: "claude-refresh-initial".to_owned(),
            expires_at_unix_ms: Some(past_ms),
            account_id: Some("claude-acct-1".to_owned()),
            organization_id: Some("claude-org-1".to_owned()),
            scopes: vec!["user:profile".to_owned(), "user:inference".to_owned()],
            fedramp: false,
            project: None,
        })
        .await
        .expect("seed claude");
    store
        .upsert_credential(&OAuthCredentialUpsertRequest {
            provider: "chat_gpt_oauth".to_owned(),
            access_token: "chatgpt-access-expired".to_owned(),
            refresh_token: "chatgpt-refresh-initial".to_owned(),
            expires_at_unix_ms: Some(past_ms),
            account_id: Some("chatgpt-acct-77".to_owned()),
            organization_id: None,
            scopes: Vec::new(),
            fedramp: false,
            project: None,
        })
        .await
        .expect("seed chatgpt");

    // Mock upstream Anthropic & ChatGPT endpoints verifying injected headers & ?beta=true.
    let force_next_claude_401 = Arc::new(AtomicBool::new(false));
    let seen_claude_auth = Arc::new(Mutex::new(Vec::<(String, String, Option<String>)>::new()));
    let seen_chatgpt_auth = Arc::new(Mutex::new(Vec::<(String, String)>::new()));

    let claude_401_flag = Arc::clone(&force_next_claude_401);
    let claude_seen = Arc::clone(&seen_claude_auth);
    let chatgpt_seen = Arc::clone(&seen_chatgpt_auth);
    let upstream_url = spawn_router(
        Router::new()
            .route(
                "/v1/messages",
                post(
                    move |Query(q): Query<HashMap<String, String>>, headers: HeaderMap| {
                        let flag = Arc::clone(&claude_401_flag);
                        let seen = Arc::clone(&claude_seen);
                        async move {
                            let auth = headers
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let beta = headers
                                .get("anthropic-beta")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            assert!(
                                !headers.contains_key("x-api-key"),
                                "gateway must strip x-api-key on ClaudeOAuth"
                            );
                            seen.lock().push((auth, beta, q.get("beta").cloned()));
                            if flag.swap(false, Ordering::SeqCst) {
                                return (
                                    StatusCode::UNAUTHORIZED,
                                    axum::Json(
                                        serde_json::json!({"error": {"message": "expired"}}),
                                    ),
                                );
                            }
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": "msg_oauth",
                                    "type": "message",
                                    "usage": {"input_tokens": 11, "output_tokens": 5}
                                })),
                            )
                        }
                    },
                ),
            )
            .route(
                "/codex/responses",
                post(move |headers: HeaderMap| {
                    let seen = Arc::clone(&chatgpt_seen);
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let acct = headers
                            .get("chatgpt-account-id")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        seen.lock().push((auth, acct));
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": "resp_chatgpt",
                                "status": "completed",
                                "usage": {"input_tokens": 9, "output_tokens": 4}
                            })),
                        )
                    }
                }),
            ),
    )
    .await;

    let journal = Arc::new(GatewayJournal::open(&db_path, unix_now_ms()).expect("journal"));
    let state = Arc::new(
        GatewayServerState::new(
            Arc::clone(&journal),
            GatewayServerConfig {
                control_bearer_token: "ctrl-s3-oauth".to_owned(),
                upstreams: HashMap::new(), // ZERO API keys configured — pure OAuth gateway!
                max_auth_skew_ms: kata_gateway::MAX_AUTH_SKEW_MS,
            },
        )
        .expect("state")
        .with_oauth_store(Arc::clone(&store))
        .with_anthropic_base_url(&upstream_url)
        .with_chatgpt_base_url(format!("{upstream_url}/codex")),
    );
    let gw_url = spawn_router(gateway_router(state)).await;

    let ctrl = GatewayControlClient::new(&gw_url, "ctrl-s3-oauth").expect("ctrl");
    let node_sk = SigningKey::from_seed([41u8; 32]);
    let node_pub = hex::encode(node_sk.verifying_key().to_bytes());
    let node = Arc::new(GatewayNodeClient::new(&gw_url, node_sk).expect("node"));
    let deadline = unix_now_ms() + 120_000;

    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-claude-16".to_owned(),
        attempt_id: "att-claude-16".to_owned(),
        lease_epoch: 1,
        node_id: "node-oauth".to_owned(),
        node_public_key_hex: node_pub.clone(),
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::AnthropicMessages,
        login_mode: LoginMode::ClaudeOAuth,
        allowed_models: vec!["claude-sonnet-4-6".to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(10_000),
        grant_cost_micros: None,
    })
    .await
    .expect("grant claude slice");

    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-chatgpt-16".to_owned(),
        attempt_id: "att-chatgpt-16".to_owned(),
        lease_epoch: 1,
        node_id: "node-oauth".to_owned(),
        node_public_key_hex: node_pub,
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::OpenAiResponses,
        login_mode: LoginMode::ChatGptOAuth,
        allowed_models: vec!["gpt-5.4".to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(10_000),
        grant_cost_micros: None,
    })
    .await
    .expect("grant chatgpt slice");

    // Fire 16 concurrent Claude turns + 16 concurrent ChatGPT turns simultaneously!
    let mut handles = Vec::new();
    for _ in 0..16 {
        let n = Arc::clone(&node);
        handles.push(tokio::spawn(async move {
            n.post_model_request(
                ModelProtocol::AnthropicMessages,
                "sl-claude-16",
                "att-claude-16",
                1,
                Some(LoginMode::ClaudeOAuth),
                &[
                    ("authorization", "Bearer decoy-node-claude"),
                    ("x-api-key", "decoy-api-key"),
                    ("anthropic-beta", "prompt-caching-2024-07-31"),
                ],
                br#"{"model":"claude-sonnet-4-6","max_tokens":32,"messages":[]}"#.to_vec(),
            )
            .await
        }));
        let n2 = Arc::clone(&node);
        handles.push(tokio::spawn(async move {
            n2.post_model_request(
                ModelProtocol::OpenAiResponses,
                "sl-chatgpt-16",
                "att-chatgpt-16",
                1,
                Some(LoginMode::ChatGptOAuth),
                &[
                    ("authorization", "Bearer decoy-node-chatgpt"),
                    ("chatgpt-account-id", "decoy-acct"),
                ],
                br#"{"model":"gpt-5.4","input":"hello"}"#.to_vec(),
            )
            .await
        }));
    }
    for h in handles {
        let resp = h.await.expect("join").expect("proxy request succeeded");
        assert_eq!(resp.status_code, 200);
    }

    // Prove single-flight serialization: EXACTLY 1 refresh per provider, ZERO double-spends!
    assert_eq!(issuer_state.claude_refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(issuer_state.chatgpt_refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(issuer_state.double_spends.load(Ordering::SeqCst), 0);

    // Verify disk files kept mode 0600 and bumped revision from 1 -> 2!
    for file in [
        GatewayLoginFile::AnthropicClaude,
        GatewayLoginFile::OpenAiChatGpt,
    ] {
        let p = file.path(&login_dir);
        verify_owner_only_file(&p).expect("0600 maintained after rotation");
        let raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&p).unwrap()).expect("json");
        assert_eq!(raw["revision"], 2, "{} revision bumped", file.file_name());
    }

    // Verify upstream saw real rotated tokens + Claude beta header + ?beta=true + ChatGPT-Account-ID!
    {
        let claude = seen_claude_auth.lock();
        assert_eq!(claude.len(), 16);
        for (auth, beta, qbeta) in claude.iter() {
            assert_eq!(auth, "Bearer claude-access-r1");
            assert_eq!(beta, "prompt-caching-2024-07-31,oauth-2025-04-20");
            assert_eq!(qbeta.as_deref(), Some("true"));
        }
        let chatgpt = seen_chatgpt_auth.lock();
        assert_eq!(chatgpt.len(), 16);
        for (auth, acct) in chatgpt.iter() {
            assert!(auth.starts_with("Bearer ") && !auth.contains("decoy"));
            assert_eq!(acct, "chatgpt-acct-77");
        }
    }

    // Verify durable marks out of gateway.db via a second read-only handle!
    let claude_marks = read_marks_readonly_sqlite(&db_path, "sl-claude-16");
    assert_eq!(claude_marks.len(), 16);
    assert!(
        claude_marks
            .iter()
            .all(|(k, i, o)| k == "completed" && *i == 11 && *o == 5)
    );
    let chatgpt_marks = read_marks_readonly_sqlite(&db_path, "sl-chatgpt-16");
    assert_eq!(chatgpt_marks.len(), 16);
    assert!(
        chatgpt_marks
            .iter()
            .all(|(k, i, o)| k == "completed" && *i == 9 && *o == 4)
    );

    // Now simulate upstream 401 on Claude -> Mark 17 closes Rejected(401), gateway refreshes
    // once under lock (revision -> 3), opens Mark 18, retries upstream -> Mark 18 Completed!
    force_next_claude_401.store(true, Ordering::SeqCst);
    let retry_resp = node
        .post_model_request(
            ModelProtocol::AnthropicMessages,
            "sl-claude-16",
            "att-claude-16",
            1,
            Some(LoginMode::ClaudeOAuth),
            &[],
            br#"{"model":"claude-sonnet-4-6","max_tokens":32,"messages":[]}"#.to_vec(),
        )
        .await
        .expect("401 reactive refresh succeeds under new mark");
    assert_eq!(retry_resp.status_code, 200);
    assert_eq!(issuer_state.claude_refreshes.load(Ordering::SeqCst), 2);
    assert_eq!(issuer_state.double_spends.load(Ordering::SeqCst), 0);
    let claude_marks_after = read_marks_readonly_sqlite(&db_path, "sl-claude-16");
    assert_eq!(claude_marks_after.len(), 18);
    assert_eq!(claude_marks_after[16].0, "rejected");
    assert_eq!(claude_marks_after[17].0, "completed");
    assert_eq!(
        seen_claude_auth.lock().last().unwrap().0,
        "Bearer claude-access-r2"
    );

    // Control status endpoint returns metadata ONLY (zero access/refresh tokens leaked!).
    let statuses = ctrl.list_oauth_credentials().await.expect("list statuses");
    assert_eq!(statuses.len(), 2);
    let rendered = serde_json::to_string(&statuses).unwrap();
    assert!(!rendered.contains("claude-access-r2"));
    assert!(!rendered.contains("claude-refresh-r2"));
    assert!(!rendered.contains("chatgpt-refresh-r1"));
}

#[tokio::test]
async fn gateway_login_import_status_owner_only_refusal_and_chatgpt_device_code() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src_dir = dir.path().join("src-logins");
    let dest_dir = dir.path().join("gw-logins");
    ensure_owner_only_dir(&src_dir).expect("src dir");

    let claude_payload = serde_json::json!({
        "access_token": "claude-import-secret",
        "refresh_token": "claude-import-refresh",
        "expires_at_unix_ms": unix_now_ms() + 3_600_000,
        "account_id": "acct-imp",
        "organization_id": "org-imp"
    })
    .to_string();
    let src_claude = src_dir.join("anthropic-claude.json");
    std::fs::write(&src_claude, &claude_payload).expect("write src");
    std::fs::set_permissions(&src_claude, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Non-destructive import into dest_dir -> source untouched, dest is 0600!
    let imported = import_login_dir(&dest_dir, &src_dir).expect("import");
    assert_eq!(imported, vec![GatewayLoginFile::AnthropicClaude]);
    assert_eq!(
        std::fs::read_to_string(&src_claude).unwrap(),
        claude_payload,
        "source file must remain completely untouched"
    );
    verify_owner_only_file(&GatewayLoginFile::AnthropicClaude.path(&dest_dir)).expect("0600 dest");

    // Offline status inspection never leaks secret tokens.
    let entries = inspect_login_dir(&dest_dir);
    let claude_entry = entries
        .iter()
        .find(|e| e.file == GatewayLoginFile::AnthropicClaude)
        .unwrap();
    assert!(matches!(
        claude_entry.state,
        GatewayLoginFileState::OAuth {
            revision: 1,
            has_refresh_token: true,
            ..
        }
    ));
    let debug_dump = format!("{entries:?}");
    assert!(!debug_dump.contains("claude-import-secret"));
    assert!(!debug_dump.contains("claude-import-refresh"));

    // Group/world readable login file (0644) MUST be refused fail-closed!
    let dest_claude = GatewayLoginFile::AnthropicClaude.path(&dest_dir);
    std::fs::set_permissions(&dest_claude, std::fs::Permissions::from_mode(0o644)).unwrap();
    let store = GatewayOAuthStore::new(&dest_dir, OAuthIssuerConfig::default()).unwrap();
    let err = store
        .resolve_token(OAuthProvider::Claude)
        .await
        .expect_err("0644 file must be refused");
    assert!(err.to_string().contains("0600"), "{err}");

    // Pure-Rust ChatGPT device-code login flow against mock issuer.
    let poll_count = Arc::new(AtomicUsize::new(0));
    let pc = Arc::clone(&poll_count);
    let mock_issuer_url = spawn_router(
        Router::new()
            .route(
                "/api/accounts/deviceauth/usercode",
                post(|| async {
                    axum::Json(serde_json::json!({
                        "device_auth_id": "dev-auth-1",
                        "user_code": "KATA-9999",
                        "interval": 1
                    }))
                }),
            )
            .route(
                "/api/accounts/deviceauth/token",
                post(move || {
                    let pc = Arc::clone(&pc);
                    async move {
                        if pc.fetch_add(1, Ordering::SeqCst) == 0 {
                            return (StatusCode::FORBIDDEN, axum::Json(serde_json::json!({})));
                        }
                        (
                            StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "authorization_code": "auth-code-ok",
                                "code_verifier": "pkce-verifier-ok"
                            })),
                        )
                    }
                }),
            )
            .route(
                "/oauth/token",
                post(|| async {
                    let jwt = make_unsigned_jwt(&serde_json::json!({
                        "exp": (unix_now_ms() / 1000) + 3600,
                        "https://api.openai.com/auth": { "chatgpt_account_id": "acct-device-88" }
                    }));
                    axum::Json(serde_json::json!({
                        "access_token": jwt,
                        "refresh_token": "rt-device-88",
                        "expires_in": 3600
                    }))
                }),
            ),
    )
    .await;

    let dev_login_dir = dir.path().join("device-logins");
    let issuer_cfg = OAuthIssuerConfig {
        chatgpt_issuer_url: mock_issuer_url,
        ..OAuthIssuerConfig::default()
    };
    let mut saw_code = String::new();
    let acct = login_chatgpt_device_code(
        &dev_login_dir,
        &issuer_cfg,
        |prompt| {
            saw_code = prompt.user_code.clone();
        },
        std::future::pending(),
    )
    .await
    .expect("device code login");
    assert_eq!(saw_code, "KATA-9999");
    assert_eq!(acct, "acct-device-88");
    verify_owner_only_file(&GatewayLoginFile::OpenAiChatGpt.path(&dev_login_dir)).expect("0600");
}

#[tokio::test]
async fn authenticated_websocket_responses_proxy_marks_unknown_msg_and_live_slice_revoke() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("gateway.db");

    // Mock upstream WebSocket Responses server.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
    let upstream_addr = upstream_listener.local_addr().expect("addr");
    let upstream_seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
    let upstream_forwarded_models = Arc::new(Mutex::new(Vec::<String>::new()));
    let hang_mid_stream = Arc::new(AtomicBool::new(false));
    let mid_stream_started = Arc::new(tokio::sync::Notify::new());

    let seen_auth_srv = Arc::clone(&upstream_seen_auth);
    let seen_models_srv = Arc::clone(&upstream_forwarded_models);
    let hang_srv = Arc::clone(&hang_mid_stream);
    let started_srv = Arc::clone(&mid_stream_started);
    tokio::spawn(async move {
        while let Ok((stream, _)) = upstream_listener.accept().await {
            let seen_auth = Arc::clone(&seen_auth_srv);
            let seen_models = Arc::clone(&seen_models_srv);
            let hang = Arc::clone(&hang_srv);
            let started = Arc::clone(&started_srv);
            tokio::spawn(async move {
                let auth_cap = Arc::new(Mutex::new(String::new()));
                let auth_cap_cb = Arc::clone(&auth_cap);
                #[allow(clippy::result_large_err)]
                let ws = tokio_tungstenite::accept_hdr_async(
                    stream,
                    move |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                          resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        *auth_cap_cb.lock() = auth;
                        Ok(resp)
                    },
                )
                .await
                .expect("accept upstream ws");
                seen_auth.lock().push(auth_cap.lock().clone());
                let (mut sink, mut rx) = ws.split();
                while let Some(Ok(Message::Text(text))) = rx.next().await {
                    let val: serde_json::Value = serde_json::from_str(text.as_str()).unwrap();
                    let model = val["model"].as_str().unwrap_or("").to_owned();
                    seen_models.lock().push(model);
                    let _ = sink
                        .send(Message::Text(
                            serde_json::json!({
                                "type": "response.output_text.delta",
                                "delta": "hi"
                            })
                            .to_string()
                            .into(),
                        ))
                        .await;
                    if hang.load(Ordering::SeqCst) {
                        started.notify_one();
                        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                        break;
                    }
                    let _ = sink
                        .send(Message::Text(
                            serde_json::json!({
                                "type": "response.completed",
                                "response": {
                                    "id": "resp_ws_1",
                                    "status": "completed",
                                    "usage": {
                                        "input_tokens": 24,
                                        "output_tokens": 12
                                    }
                                }
                            })
                            .to_string()
                            .into(),
                        ))
                        .await;
                }
            });
        }
    });

    let journal = Arc::new(GatewayJournal::open(&db_path, unix_now_ms()).expect("journal"));
    let mut upstreams = HashMap::new();
    upstreams.insert(
        ModelProtocol::OpenAiResponses,
        UpstreamProvider::bearer(format!("http://{upstream_addr}"), "sk-real-ws-upstream"),
    );
    let state = Arc::new(
        GatewayServerState::new(
            Arc::clone(&journal),
            GatewayServerConfig {
                control_bearer_token: "ctrl-ws".to_owned(),
                upstreams,
                max_auth_skew_ms: kata_gateway::MAX_AUTH_SKEW_MS,
            },
        )
        .expect("state"),
    );
    let gw_url = spawn_router(gateway_router(state)).await;
    let gw_ws_url = format!("{}/v1/responses", gw_url.replacen("http://", "ws://", 1));

    let ctrl = GatewayControlClient::new(&gw_url, "ctrl-ws").expect("ctrl");
    let node_sk = SigningKey::from_seed([52u8; 32]);
    let node_pub = hex::encode(node_sk.verifying_key().to_bytes());
    let deadline = unix_now_ms() + 120_000;

    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-ws-1".to_owned(),
        attempt_id: "att-ws-1".to_owned(),
        lease_epoch: 1,
        node_id: "node-ws".to_owned(),
        node_public_key_hex: node_pub.clone(),
        node_incarnation: 2,
        node_generation: 1,
        protocol: ModelProtocol::OpenAiResponses,
        login_mode: LoginMode::ApiKey,
        allowed_models: vec!["gpt-5.4".to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(1_000),
        grant_cost_micros: None,
    })
    .await
    .expect("grant ws slice");

    // 1. Unauthenticated / raw API-key WS upgrade MUST be refused with 401!
    let mut bad_req = gw_ws_url.clone().into_client_request().unwrap();
    bad_req.headers_mut().insert(
        header::AUTHORIZATION,
        "Bearer sk-decoy-raw-key".parse().unwrap(),
    );
    let gw_host = gw_url.trim_start_matches("http://");
    let tcp_bad = tokio::net::TcpStream::connect(gw_host).await.unwrap();
    let bad_err = tokio_tungstenite::client_async(bad_req, tcp_bad)
        .await
        .expect_err("raw API key must be refused");
    assert!(bad_err.to_string().contains("401"), "{bad_err}");

    // Helper to build a signed `Authorization: Bearer kata-ws-v1.<...>` WS client request.
    let sign_ws_req = |slice_id: &str, attempt_id: &str| {
        let ts = unix_now_ms();
        let preimage = node_request_signing_bytes(
            "GET",
            "/v1/responses",
            slice_id,
            attempt_id,
            2,
            ts,
            EMPTY_BODY_SHA256_HEX,
        );
        let sig = node_sk.sign(&preimage);
        let env = WsAuthEnvelope {
            node_public_key_hex: node_pub.clone(),
            signature_hex: hex::encode(sig.to_bytes()),
            timestamp_ms: ts,
            slice_id: slice_id.to_owned(),
            attempt_id: attempt_id.to_owned(),
            node_incarnation: 2,
            login_mode: Some(LoginMode::ApiKey),
        };
        let bearer = format!(
            "{GATEWAY_WS_BEARER_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&env).unwrap())
        );
        let mut req = gw_ws_url.clone().into_client_request().unwrap();
        req.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {bearer}").parse().unwrap(),
        );
        req
    };

    // 2. Authenticated WS upgrade via `kata-ws-v1.` bearer -> clean turn + mark settlement,
    //    then undeclared model refusal (never forwarded upstream!).
    let tcp1 = tokio::net::TcpStream::connect(gw_host).await.unwrap();
    let (mut ws1, _) = tokio_tungstenite::client_async(sign_ws_req("sl-ws-1", "att-ws-1"), tcp1)
        .await
        .expect("ws upgrade succeeded");
    ws1.send(Message::Text(
        serde_json::json!({ "type": "response.create", "model": "gpt-5.4", "input": "hello" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let m1 = ws1.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(m1.contains("response.output_text.delta"), "{m1}");
    let m2 = ws1.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(m2.contains("response.completed"), "{m2}");

    // Verify upstream received ONLY the gateway's real API key!
    assert_eq!(upstream_seen_auth.lock()[0], "Bearer sk-real-ws-upstream");

    // Verify durable Completed mark in gateway.db via second read-only handle!
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let ws1_marks = read_marks_readonly_sqlite(&db_path, "sl-ws-1");
    assert_eq!(ws1_marks, vec![("completed".to_owned(), 24, 12)]);

    // Undeclared model on same WS -> refused with error event, NOT forwarded upstream!
    ws1.send(Message::Text(
        serde_json::json!({ "type": "response.create", "model": "gpt-forbidden", "input": "nope" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let m3 = ws1.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(m3.contains("model_undeclared"), "{m3}");
    assert!(
        !upstream_forwarded_models
            .lock()
            .contains(&"gpt-forbidden".to_owned()),
        "undeclared model must never reach upstream"
    );

    // 3. Unknown client WS message terminates the stream cleanly (ADR 0003 §5).
    let tcp2 = tokio::net::TcpStream::connect(gw_host).await.unwrap();
    let (mut ws2, _) = tokio_tungstenite::client_async(sign_ws_req("sl-ws-1", "att-ws-1"), tcp2)
        .await
        .expect("ws2");
    ws2.send(Message::Text(
        serde_json::json!({ "type": "bogus.unknown.frame" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let err_frame = ws2.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(
        err_frame.contains("endpoint_outside_protocol"),
        "{err_frame}"
    );
    let close_frame = ws2.next().await.unwrap().unwrap();
    assert!(matches!(close_frame, Message::Close(_)), "{close_frame:?}");

    // 4. Live `SliceRevoke` mid-stream cuts WS immediately & marks Unknown!
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-ws-revoke".to_owned(),
        attempt_id: "att-ws-revoke".to_owned(),
        lease_epoch: 1,
        node_id: "node-ws".to_owned(),
        node_public_key_hex: node_pub.clone(),
        node_incarnation: 2,
        node_generation: 1,
        protocol: ModelProtocol::OpenAiResponses,
        login_mode: LoginMode::ApiKey,
        allowed_models: vec!["gpt-5.4".to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(1_000),
        grant_cost_micros: None,
    })
    .await
    .expect("grant ws revoke slice");

    hang_mid_stream.store(true, Ordering::SeqCst);
    let tcp3 = tokio::net::TcpStream::connect(gw_host).await.unwrap();
    let (mut ws3, _) =
        tokio_tungstenite::client_async(sign_ws_req("sl-ws-revoke", "att-ws-revoke"), tcp3)
            .await
            .expect("ws3");
    ws3.send(Message::Text(
        serde_json::json!({ "type": "response.create", "model": "gpt-5.4", "input": "stream" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let delta = ws3.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(delta.contains("response.output_text.delta"), "{delta}");
    mid_stream_started.notified().await;

    let closed = ctrl
        .revoke_slice("sl-ws-revoke", "slice_revoked_cut")
        .await
        .expect("revoke ws slice");
    assert!(closed.has_unknown_usage);
    assert_eq!(closed.unspent_tokens_returned, 0);

    let cut_msg = tokio::time::timeout(std::time::Duration::from_secs(3), ws3.next())
        .await
        .expect("WS must cut immediately on SliceRevoke")
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    assert!(cut_msg.contains("kata_gateway_stream_cut"), "{cut_msg}");
    assert!(cut_msg.contains("\"should_retry\":false"), "{cut_msg}");
    let rev_marks = read_marks_readonly_sqlite(&db_path, "sl-ws-revoke");
    assert_eq!(rev_marks, vec![("unknown".to_owned(), 0, 0)]);
}

#[tokio::test]
async fn google_antigravity_gateway_proxy_api_key_and_oauth_metering_and_allowlists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("gateway.db");
    let login_dir = dir.path().join("logins");
    ensure_owner_only_dir(&login_dir).unwrap();

    let seen_gemini_key = Arc::new(Mutex::new(String::new()));
    let seen_ag_auth = Arc::new(Mutex::new((String::new(), serde_json::Value::Null)));

    let gem_key = Arc::clone(&seen_gemini_key);
    let ag_auth = Arc::clone(&seen_ag_auth);
    let upstream_url = spawn_router(
        Router::new()
            .route(
                "/v1beta/models/{model_action}",
                post(move |headers: HeaderMap| {
                    let gem_key = Arc::clone(&gem_key);
                    async move {
                        *gem_key.lock() = headers
                            .get("x-goog-api-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let sse = concat!(
                            "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hello\"}]}}]}\n\n",
                            "data: {\"candidates\":[{\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":40,\"candidatesTokenCount\":14,\"thoughtsTokenCount\":6,\"cachedContentTokenCount\":10}}\n\n",
                        );
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/event-stream")
                            .body(axum::body::Body::from(sse))
                            .unwrap()
                            .into_response()
                    }
                }),
            )
            .route(
                "/v1internal:generateContent",
                post(move |headers: HeaderMap, body: Bytes| {
                    let ag_auth = Arc::clone(&ag_auth);
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        *ag_auth.lock() = (auth, parsed);
                        axum::Json(serde_json::json!({
                            "response": {
                                "candidates": [{"content": {"parts": [{"text": "done"}]}, "finishReason": "STOP"}],
                                "usageMetadata": {"promptTokenCount": 25, "candidatesTokenCount": 8}
                            }
                        }))
                    }
                }),
            ),
    )
    .await;

    let store = Arc::new(GatewayOAuthStore::new(&login_dir, OAuthIssuerConfig::default()).unwrap());
    store
        .upsert_credential(&OAuthCredentialUpsertRequest {
            provider: "google_oauth".to_owned(),
            access_token: "google-oauth-real-token".to_owned(),
            refresh_token: "google-oauth-refresh".to_owned(),
            expires_at_unix_ms: Some(unix_now_ms() + 3_600_000),
            account_id: None,
            organization_id: None,
            scopes: Vec::new(),
            fedramp: false,
            project: Some("proj-ag-123".to_owned()),
        })
        .await
        .unwrap();

    let journal = Arc::new(GatewayJournal::open(&db_path, unix_now_ms()).unwrap());
    let mut upstreams = HashMap::new();
    upstreams.insert(
        ModelProtocol::GoogleAntigravity,
        UpstreamProvider::google_api_key(&upstream_url, "real-gemini-key-99"),
    );
    let state = Arc::new(
        GatewayServerState::new(
            Arc::clone(&journal),
            GatewayServerConfig {
                control_bearer_token: "ctrl-ag".to_owned(),
                upstreams,
                max_auth_skew_ms: kata_gateway::MAX_AUTH_SKEW_MS,
            },
        )
        .unwrap()
        .with_oauth_store(store)
        .with_antigravity_base_url(&upstream_url),
    );
    let gw_url = spawn_router(gateway_router(state)).await;

    let ctrl = GatewayControlClient::new(&gw_url, "ctrl-ag").unwrap();
    let node_sk = SigningKey::from_seed([63u8; 32]);
    let node_pub = hex::encode(node_sk.verifying_key().to_bytes());
    let node = GatewayNodeClient::new(&gw_url, node_sk).unwrap();
    let deadline = unix_now_ms() + 120_000;

    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-ag-key".to_owned(),
        attempt_id: "att-ag-key".to_owned(),
        lease_epoch: 1,
        node_id: "node-ag".to_owned(),
        node_public_key_hex: node_pub.clone(),
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::GoogleAntigravity,
        login_mode: LoginMode::ApiKey,
        allowed_models: vec!["gemini-2.5-pro".to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(1_000),
        grant_cost_micros: None,
    })
    .await
    .unwrap();

    // Invalid action -> 403 EndpointOutsideProtocol (zero marks opened).
    let bad_action = node
        .post_model_request(
            ModelProtocol::GoogleAntigravity,
            "sl-ag-key",
            "att-ag-key",
            1,
            Some(LoginMode::ApiKey),
            &[
                (HEADER_MODEL, "gemini-2.5-pro"),
                (HEADER_UPSTREAM_ACTION, "deleteModel"),
            ],
            br#"{"contents":[]}"#.to_vec(),
        )
        .await
        .expect_err("invalid action refused");
    assert!(
        bad_action.to_string().contains("deleteModel"),
        "{bad_action}"
    );

    // Path traversal model -> 400 InvalidRequest (zero marks opened).
    let bad_model = node
        .post_model_request(
            ModelProtocol::GoogleAntigravity,
            "sl-ag-key",
            "att-ag-key",
            1,
            Some(LoginMode::ApiKey),
            &[
                (HEADER_MODEL, "../admin"),
                (HEADER_UPSTREAM_ACTION, "streamGenerateContent"),
            ],
            br#"{"contents":[]}"#.to_vec(),
        )
        .await
        .expect_err("traversal model refused");
    assert!(
        bad_model
            .to_string()
            .contains("invalid GoogleAntigravity model"),
        "{bad_model}"
    );

    // Valid ApiKey SSE turn -> strips decoy x-goog-api-key, injects real key, meters usageMetadata!
    let resp = node
        .post_model_request(
            ModelProtocol::GoogleAntigravity,
            "sl-ag-key",
            "att-ag-key",
            1,
            Some(LoginMode::ApiKey),
            &[
                ("x-goog-api-key", "decoy-client-key"),
                (HEADER_MODEL, "gemini-2.5-pro"),
                (HEADER_UPSTREAM_ACTION, "streamGenerateContent"),
            ],
            br#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}"#.to_vec(),
        )
        .await
        .expect("antigravity api key sse");
    assert_eq!(resp.status_code, 200);
    assert_eq!(*seen_gemini_key.lock(), "real-gemini-key-99");
    let key_marks = ctrl.list_marks(Some("sl-ag-key")).await.unwrap();
    assert_eq!(key_marks.len(), 1);
    match &key_marks[0].terminal {
        MarkTerminal::Completed { usage, delivered } => {
            assert!(*delivered);
            assert_eq!(usage.input_tokens, 40);
            assert_eq!(usage.output_tokens, 20); // 14 candidates + 6 thoughts
            assert_eq!(usage.cache_read_tokens, 10);
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    // Valid GoogleOAuth turn -> injects Bearer token & wraps body with `project`.
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-ag-oauth".to_owned(),
        attempt_id: "att-ag-oauth".to_owned(),
        lease_epoch: 1,
        node_id: "node-ag".to_owned(),
        node_public_key_hex: node_pub,
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::GoogleAntigravity,
        login_mode: LoginMode::GoogleOAuth,
        allowed_models: vec!["gemini-2.5-pro".to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(1_000),
        grant_cost_micros: None,
    })
    .await
    .unwrap();
    let oauth_resp = node
        .post_model_request(
            ModelProtocol::GoogleAntigravity,
            "sl-ag-oauth",
            "att-ag-oauth",
            1,
            Some(LoginMode::GoogleOAuth),
            &[
                (HEADER_MODEL, "gemini-2.5-pro"),
                (HEADER_UPSTREAM_ACTION, "generateContent"),
            ],
            br#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}"#.to_vec(),
        )
        .await
        .expect("antigravity google oauth");
    assert_eq!(oauth_resp.status_code, 200);
    let (auth_hdr, req_json) = seen_ag_auth.lock().clone();
    assert_eq!(auth_hdr, "Bearer google-oauth-real-token");
    assert_eq!(req_json["project"], "proj-ag-123");
    assert_eq!(req_json["model"], "gemini-2.5-pro");
    assert_eq!(
        read_marks_readonly_sqlite(&db_path, "sl-ag-oauth"),
        vec![("completed".to_owned(), 25, 8)]
    );

    // Model allowlist & pricing bypass regression: `x-kata-model: gemini-2.5-pro`
    // paired with a conflicting body `"model": "gemini-2.5-ultra-unpermitted"`
    // inside a pre-wrapped `{"request": {...}}` envelope MUST be refused 400
    // BEFORE opening any mark or contacting upstream!
    *seen_ag_auth.lock() = (String::new(), serde_json::Value::Null);
    let conflict_err = node
        .post_model_request(
            ModelProtocol::GoogleAntigravity,
            "sl-ag-oauth",
            "att-ag-oauth",
            1,
            Some(LoginMode::GoogleOAuth),
            &[
                (HEADER_MODEL, "gemini-2.5-pro"),
                (HEADER_UPSTREAM_ACTION, "generateContent"),
            ],
            br#"{"model":"gemini-2.5-ultra-unpermitted","request":{"contents":[]}}"#.to_vec(),
        )
        .await
        .expect_err("conflicting body model vs x-kata-model must be refused");
    assert!(
        conflict_err.to_string().contains("conflicts"),
        "{conflict_err}"
    );
    assert_eq!(
        seen_ag_auth.lock().0,
        "",
        "conflicting model must never reach upstream"
    );
    assert_eq!(
        read_marks_readonly_sqlite(&db_path, "sl-ag-oauth").len(),
        1,
        "conflicting model must open ZERO marks"
    );

    // Pre-wrapped `{"request": {...}}` omitting `model` MUST have the admitted
    // `x-kata-model` stamped onto `parsed["model"]` before reaching upstream!
    let prewrapped_resp = node
        .post_model_request(
            ModelProtocol::GoogleAntigravity,
            "sl-ag-oauth",
            "att-ag-oauth",
            1,
            Some(LoginMode::GoogleOAuth),
            &[
                (HEADER_MODEL, "gemini-2.5-pro"),
                (HEADER_UPSTREAM_ACTION, "generateContent"),
            ],
            br#"{"request":{"contents":[{"role":"user","parts":[{"text":"wrapped"}]}]}}"#.to_vec(),
        )
        .await
        .expect("prewrapped antigravity google oauth");
    assert_eq!(prewrapped_resp.status_code, 200);
    let (_, wrapped_json) = seen_ag_auth.lock().clone();
    assert_eq!(wrapped_json["model"], "gemini-2.5-pro");
    assert_eq!(wrapped_json["project"], "proj-ag-123");
}

/// Verify that if a downstream HTTP client disconnects while the gateway is
/// awaiting an async OAuth token refresh (zero upstream bytes dispatched),
/// `PreForwardMarkGuard` closes the opened mark as `NotForwarded` rather than
/// leaking an orphaned `Open` mark that would poison bounded scopes.
#[tokio::test]
async fn client_disconnect_during_slow_oauth_refresh_closes_mark_not_forwarded() {
    use std::time::Duration;

    use axum::Json;

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("gw.db");
    let login_dir = tmp.path().join("logins");
    ensure_owner_only_dir(&login_dir).unwrap();
    let refresh_entered = Arc::new(tokio::sync::Notify::new());
    let refresh_entered_srv = Arc::clone(&refresh_entered);
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_hits_srv = Arc::clone(&upstream_hits);

    let mock_router = Router::new()
        .route(
            "/v1/oauth/token",
            post(move || {
                let notify = Arc::clone(&refresh_entered_srv);
                async move {
                    notify.notify_waiters();
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Json(serde_json::json!({
                        "access_token": "never-needed",
                        "refresh_token": "never-needed-r",
                        "expires_in": 3600
                    }))
                }
            }),
        )
        .route(
            "/v1/messages",
            post(move || {
                let hits = Arc::clone(&upstream_hits_srv);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({
                        "id": "msg_unexpected",
                        "usage": {"input_tokens": 1, "output_tokens": 1}
                    }))
                }
            }),
        );
    let mock_base = spawn_router(mock_router).await;

    let issuer = OAuthIssuerConfig {
        claude_token_url: format!("{mock_base}/v1/oauth/token"),
        ..OAuthIssuerConfig::default()
    };
    let oauth_store = Arc::new(GatewayOAuthStore::new(&login_dir, issuer).unwrap());
    let journal = Arc::new(GatewayJournal::open(&db_path, unix_now_ms()).unwrap());
    let state = Arc::new(
        GatewayServerState::new(
            journal,
            GatewayServerConfig {
                control_bearer_token: "ctrl-disconnect".to_owned(),
                max_auth_skew_ms: kata_gateway::MAX_AUTH_SKEW_MS,
                upstreams: HashMap::new(),
            },
        )
        .unwrap()
        .with_oauth_store(oauth_store)
        .with_anthropic_base_url(&mock_base),
    );
    let gw_base = spawn_router(gateway_router(state)).await;

    let ctrl = GatewayControlClient::new(&gw_base, "ctrl-disconnect").unwrap();
    ctrl.upsert_oauth_credential(&OAuthCredentialUpsertRequest {
        provider: OAuthProvider::Claude.as_str().to_owned(),
        access_token: "claude-expired-tok".to_owned(),
        refresh_token: "claude-refresh-slow".to_owned(),
        expires_at_unix_ms: Some(1_000), // already expired -> forces refresh
        account_id: Some("acct-1".to_owned()),
        organization_id: Some("org-1".to_owned()),
        scopes: vec!["user:inference".to_owned()],
        fedramp: false,
        project: None,
    })
    .await
    .unwrap();

    let node_sk = SigningKey::from_seed([44u8; 32]);
    let node_pub = hex::encode(node_sk.verifying_key().to_bytes());
    let now_ms = unix_now_ms();
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-drop-refresh".to_owned(),
        attempt_id: "att-drop-refresh".to_owned(),
        lease_epoch: 1,
        node_id: "node-drop".to_owned(),
        node_public_key_hex: node_pub,
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::AnthropicMessages,
        login_mode: LoginMode::ClaudeOAuth,
        allowed_models: vec!["claude-sonnet-4-6".to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: now_ms + 30_000,
        scopes: Vec::new(),
        grant_tokens: Some(1_000),
        grant_cost_micros: None,
    })
    .await
    .unwrap();

    let node = GatewayNodeClient::new(&gw_base, node_sk).unwrap();
    let req_task = tokio::spawn(async move {
        let _ = node
            .post_model_request(
                ModelProtocol::AnthropicMessages,
                "sl-drop-refresh",
                "att-drop-refresh",
                1,
                Some(LoginMode::ClaudeOAuth),
                &[],
                br#"{"model":"claude-sonnet-4-6","max_tokens":16,"messages":[]}"#.to_vec(),
            )
            .await;
    });

    // Wait until the gateway has opened Mark 1 and entered the slow OAuth refresh.
    tokio::time::timeout(Duration::from_secs(5), refresh_entered.notified())
        .await
        .expect("gateway entered slow OAuth refresh");
    // Abort the client task, closing the TCP socket immediately.
    req_task.abort();
    let _ = req_task.await;

    // Poll briefly for Axum to observe the closed socket and drop the handler future.
    let mut terminal = None;
    for _ in 0..40 {
        let marks = ctrl.list_marks(Some("sl-drop-refresh")).await.unwrap();
        if let Some(m) = marks.first()
            && !matches!(m.terminal, MarkTerminal::Open)
        {
            terminal = Some(m.terminal.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        matches!(terminal, Some(MarkTerminal::NotForwarded { .. })),
        "disconnected client during OAuth refresh must settle mark as NotForwarded, got {terminal:?}"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn chatgpt_oauth_sse_without_content_type_header_streams_and_settles_completed() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("gateway.db");
    let login_dir = dir.path().join("logins");
    ensure_owner_only_dir(&login_dir).unwrap();

    // Real chatgpt.com/backend-api/codex/responses returns HTTP 200 SSE with NO Content-Type.
    let upstream_router = Router::new().route(
        "/backend-api/codex/responses",
        post(|| async {
            let sse = concat!(
                "event: response.created\n",
                "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_ct_none\"}}\n\n",
                "event: response.completed\n",
                "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_ct_none\",\"status\":\"completed\",\"usage\":{\"input_tokens\":21,\"output_tokens\":9}}}\n\n",
            );
            Response::builder()
                .status(StatusCode::OK)
                .body(axum::body::Body::from(sse))
                .unwrap()
        }),
    );
    let upstream_base = spawn_router(upstream_router).await;

    let oauth_store =
        Arc::new(GatewayOAuthStore::new(&login_dir, OAuthIssuerConfig::default()).unwrap());
    let journal = Arc::new(GatewayJournal::open(&db_path, unix_now_ms()).unwrap());
    let state = Arc::new(
        GatewayServerState::new(
            journal,
            GatewayServerConfig {
                control_bearer_token: "ctrl-ct-none".to_owned(),
                max_auth_skew_ms: kata_gateway::MAX_AUTH_SKEW_MS,
                upstreams: HashMap::new(),
            },
        )
        .unwrap()
        .with_oauth_store(oauth_store)
        .with_chatgpt_base_url(format!("{upstream_base}/backend-api/codex")),
    );
    let gw_base = spawn_router(gateway_router(state)).await;

    let ctrl = GatewayControlClient::new(&gw_base, "ctrl-ct-none").unwrap();
    ctrl.upsert_oauth_credential(&OAuthCredentialUpsertRequest {
        provider: OAuthProvider::ChatGpt.as_str().to_owned(),
        access_token: "chatgpt-live-tok".to_owned(),
        refresh_token: "chatgpt-rt".to_owned(),
        expires_at_unix_ms: Some(unix_now_ms() + 3_600_000),
        account_id: Some("acct-codex-1".to_owned()),
        organization_id: None,
        scopes: Vec::new(),
        fedramp: false,
        project: None,
    })
    .await
    .unwrap();

    let node_sk = SigningKey::from_seed([55u8; 32]);
    let node_pub = hex::encode(node_sk.verifying_key().to_bytes());
    let deadline = unix_now_ms() + 60_000;
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-ct-none".to_owned(),
        attempt_id: "att-ct-none".to_owned(),
        lease_epoch: 1,
        node_id: "node-ct-none".to_owned(),
        node_public_key_hex: node_pub,
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::OpenAiResponses,
        login_mode: LoginMode::ChatGptOAuth,
        allowed_models: vec!["gpt-6-luna".to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(1_000),
        grant_cost_micros: None,
    })
    .await
    .unwrap();

    let node = GatewayNodeClient::new(&gw_base, node_sk).unwrap();
    let resp = node
        .post_model_request(
            ModelProtocol::OpenAiResponses,
            "sl-ct-none",
            "att-ct-none",
            1,
            Some(LoginMode::ChatGptOAuth),
            &[],
            br#"{"model":"gpt-6-luna","stream":true,"input":"hi"}"#.to_vec(),
        )
        .await
        .expect("missing Content-Type SSE must stream cleanly");
    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.should_retry, Some(false));
    let body_text = String::from_utf8(resp.body).unwrap();
    assert!(body_text.contains("response.completed"), "{body_text}");

    let marks = ctrl.list_marks(Some("sl-ct-none")).await.unwrap();
    assert_eq!(marks.len(), 1);
    match &marks[0].terminal {
        MarkTerminal::Completed { usage, delivered } => {
            assert!(*delivered);
            assert_eq!(usage.input_tokens, 21);
            assert_eq!(usage.output_tokens, 9);
        }
        other => panic!("expected Completed mark, got {other:?}"),
    }
    assert_eq!(
        read_marks_readonly_sqlite(&db_path, "sl-ct-none"),
        vec![("completed".to_owned(), 21, 9)]
    );
}

#[tokio::test]
async fn chatgpt_codex_extracts_cache_write_tokens_and_ws_pre_output_metadata_stays_undelivered() {
    // 1. Live ChatGPT Codex `response.completed` reports `cache_write_tokens`
    //    inside `input_tokens_details` (subset of `input_tokens`, parity with
    //    `kata_agent_nanocode::adapter::wire`).
    let rate = ModelPricingRate {
        input_micro_usd_per_mtok: 2_000_000,
        output_micro_usd_per_mtok: 10_000_000,
        cache_read_micro_usd_per_mtok: 200_000,
        cache_write_micro_usd_per_mtok: 5_000_000,
    };
    let mut obs = SseStreamObserver::new(ModelProtocol::OpenAiResponses, Some(rate));
    obs.feed_json_event(
        r#"{"type":"codex.rate_limits","plan_type":"pro","rate_limits":{},"credits":{}}"#,
    );
    obs.feed_json_event(r#"{"type":"codex.response.metadata","headers":{}}"#);
    obs.feed_json_event(
        r#"{"type":"response.created","sequence_number":0,"response":{"id":"r1"}}"#,
    );
    obs.feed_json_event(
        r#"{"type":"response.in_progress","sequence_number":1,"response":{"id":"r1"}}"#,
    );
    obs.feed_json_event(
        r#"{"type":"response.metadata","sequence_number":2,"response_id":"r1","metadata":{}}"#,
    );
    obs.feed_json_event(r#"{"type":"responsesapi.websocket_timing","timing_metrics":{}}"#);
    assert!(
        !obs.delivered(),
        "pre-output Codex control/metadata frames must NOT set delivered=true"
    );

    obs.feed_json_event(
        r#"{"type":"response.output_text.delta","sequence_number":3,"delta":"OK"}"#,
    );
    assert!(obs.delivered());
    obs.feed_json_event(
        r#"{"type":"response.completed","sequence_number":4,"response":{"id":"r1","status":"completed","usage":{"input_tokens":1000,"input_tokens_details":{"cached_tokens":300,"cache_write_tokens":200,"cache_write_tokens_details":{"ttl_30m_tokens":200,"ttl_12h_tokens":0}},"output_tokens":50,"output_tokens_details":{"reasoning_tokens":0},"total_tokens":1050}}}"#,
    );
    assert!(obs.is_cleanly_completed());
    let usage = obs.usage();
    assert_eq!(usage.input_tokens, 1_000);
    assert_eq!(usage.output_tokens, 50);
    assert_eq!(usage.cache_read_tokens, 300);
    assert_eq!(usage.cache_creation_tokens, 200);
    // 500 uncached * $2/MTok = 1000 micros
    // 300 cache_read * $0.2/MTok = 60 micros
    // 200 cache_write * $5/MTok = 1000 micros
    // 50 output * $10/MTok = 500 micros
    // total = 2560 micros
    assert_eq!(usage.cost_micros, Some(2_560));

    // 2. End-to-end WS: upstream emits `codex.rate_limits` + `codex.response.metadata`
    //    followed by a 400 `error` frame before any output -> MUST settle as
    //    `Rejected(400)`, NOT `Unknown { delivered: true }`!
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("gateway.db");
    let login_dir = dir.path().join("logins");
    ensure_owner_only_dir(&login_dir).unwrap();

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = upstream_listener.accept().await {
            let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            let (mut sink, mut rx) = ws.split();
            if let Some(Ok(Message::Text(_))) = rx.next().await {
                for frame in [
                    serde_json::json!({"type": "codex.rate_limits", "plan_type": "pro"}),
                    serde_json::json!({"type": "codex.response.metadata", "headers": {}}),
                    serde_json::json!({
                        "type": "error",
                        "status": 400,
                        "error": {
                            "type": "invalid_request_error",
                            "code": "model_not_found",
                            "message": "model rejected before output"
                        }
                    }),
                ] {
                    let _ = sink.send(Message::Text(frame.to_string().into())).await;
                }
            }
        }
    });

    let oauth_store =
        Arc::new(GatewayOAuthStore::new(&login_dir, OAuthIssuerConfig::default()).unwrap());
    let journal = Arc::new(GatewayJournal::open(&db_path, unix_now_ms()).unwrap());
    let state = Arc::new(
        GatewayServerState::new(
            journal,
            GatewayServerConfig {
                control_bearer_token: "ctrl-ws-meta".to_owned(),
                max_auth_skew_ms: kata_gateway::MAX_AUTH_SKEW_MS,
                upstreams: HashMap::new(),
            },
        )
        .unwrap()
        .with_oauth_store(oauth_store)
        .with_chatgpt_base_url(format!("http://{upstream_addr}/backend-api/codex")),
    );
    let gw_url = spawn_router(gateway_router(state)).await;
    let gw_ws_url = format!("{}/v1/responses", gw_url.replacen("http://", "ws://", 1));

    let ctrl = GatewayControlClient::new(&gw_url, "ctrl-ws-meta").unwrap();
    ctrl.upsert_oauth_credential(&OAuthCredentialUpsertRequest {
        provider: OAuthProvider::ChatGpt.as_str().to_owned(),
        access_token: "chatgpt-ws-meta-tok".to_owned(),
        refresh_token: "chatgpt-ws-meta-rt".to_owned(),
        expires_at_unix_ms: Some(unix_now_ms() + 3_600_000),
        account_id: Some("acct-codex-ws".to_owned()),
        organization_id: None,
        scopes: Vec::new(),
        fedramp: false,
        project: None,
    })
    .await
    .unwrap();

    let node_sk = SigningKey::from_seed([56u8; 32]);
    let node_pub = hex::encode(node_sk.verifying_key().to_bytes());
    let deadline = unix_now_ms() + 60_000;
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-ws-meta-reject".to_owned(),
        attempt_id: "att-ws-meta-reject".to_owned(),
        lease_epoch: 1,
        node_id: "node-ws-meta".to_owned(),
        node_public_key_hex: node_pub.clone(),
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::OpenAiResponses,
        login_mode: LoginMode::ChatGptOAuth,
        allowed_models: vec!["gpt-6-luna".to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(1_000),
        grant_cost_micros: None,
    })
    .await
    .unwrap();

    let ts = unix_now_ms();
    let preimage = node_request_signing_bytes(
        "GET",
        "/v1/responses",
        "sl-ws-meta-reject",
        "att-ws-meta-reject",
        1,
        ts,
        EMPTY_BODY_SHA256_HEX,
    );
    let sig_hex = hex::encode(node_sk.sign(&preimage).to_bytes());
    let env = WsAuthEnvelope {
        node_public_key_hex: node_pub,
        signature_hex: sig_hex,
        timestamp_ms: ts,
        slice_id: "sl-ws-meta-reject".to_owned(),
        attempt_id: "att-ws-meta-reject".to_owned(),
        node_incarnation: 1,
        login_mode: Some(LoginMode::ChatGptOAuth),
    };
    let bearer = format!(
        "Bearer {GATEWAY_WS_BEARER_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&env).unwrap())
    );
    let mut ws_req = gw_ws_url.into_client_request().unwrap();
    ws_req
        .headers_mut()
        .insert(header::AUTHORIZATION, bearer.parse().unwrap());
    let gw_host = gw_url.trim_start_matches("http://");
    let tcp = tokio::net::TcpStream::connect(gw_host).await.unwrap();
    let (mut ws_stream, _) = tokio_tungstenite::client_async(ws_req, tcp).await.unwrap();
    ws_stream
        .send(Message::Text(
            serde_json::json!({
                "type": "response.create",
                "model": "gpt-6-luna",
                "input": "hi"
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

    let mut saw_error = false;
    while let Some(Ok(Message::Text(txt))) = ws_stream.next().await {
        if txt.contains("model rejected before output") {
            saw_error = true;
            break;
        }
    }
    assert!(saw_error, "expected forwarded upstream error event");
    let _ = ws_stream.close(None).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let marks = ctrl.list_marks(Some("sl-ws-meta-reject")).await.unwrap();
    assert_eq!(marks.len(), 1);
    assert!(
        matches!(
            &marks[0].terminal,
            MarkTerminal::Rejected {
                status_code: 400,
                ..
            }
        ),
        "expected Rejected(400) after pre-output Codex metadata, got {:?}",
        marks[0].terminal
    );
}
