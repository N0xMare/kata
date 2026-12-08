//! End-to-end S3 Model Gateway qualification for `kata-agent-nanocode`:
//! drives REAL `NanocodeAdapter` turns (OpenAI WebSocket Responses, ChatGPT
//! subscription OAuth, Claude subscription OAuth, and `NanocodeAntigravity`)
//! through a REAL in-process `kata_gateway` server + SQLite `gateway.db` +
//! `GatewayOAuthStore` + mock upstreams, with ZERO local model credentials on
//! the execution node!

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

#[path = "fixtures/openai_turn.rs"]
#[allow(dead_code)]
mod openai_turn;
#[path = "fixtures/toolhost_double.rs"]
#[allow(dead_code)]
mod toolhost_double;

kata_code_mode_host::interpreter_entry!();

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use futures::{SinkExt as _, StreamExt as _};
use kata_agent::adapter::TurnOutcome;
use kata_agent_nanocode::{GatewayAuthConfig, HarnessAuth, NanocodeAdapter};
use kata_crypto::SigningKey;
use kata_gateway::{
    GatewayControlClient, GatewayJournal, GatewayOAuthStore, GatewayServerConfig,
    GatewayServerState, LoginMode, ModelProtocol, OAuthCredentialUpsertRequest, OAuthIssuerConfig,
    SliceGrantRequest, UpstreamProvider, ensure_owner_only_dir, gateway_router, unix_now_ms,
};
use kata_types::agent::{HarnessCredential, Prompt};
use openai_turn::{MODEL, open, turn};
use parking_lot::Mutex;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;
use toolhost_double::DoubleConfig;

async fn spawn_router(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

fn read_marks_readonly(db_path: &std::path::Path, slice_id: &str) -> Vec<(String, i64, i64)> {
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
async fn nanocode_claude_oauth_chatgpt_oauth_ws_responses_and_antigravity_proxy_through_real_gateway()
 {
    kata_agent_nanocode::install_code_mode_limits();

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("gateway.db");
    let login_dir = dir.path().join("gw-logins");
    ensure_owner_only_dir(&login_dir).unwrap();

    // Mock HTTP upstreams for Anthropic (Claude OAuth), ChatGPT (Responses OAuth),
    // and Google Gemini (Antigravity ApiKey).
    let seen_claude = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let seen_chatgpt = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let seen_gemini = Arc::new(Mutex::new(Vec::<String>::new()));

    let c_seen = Arc::clone(&seen_claude);
    let g_seen = Arc::clone(&seen_chatgpt);
    let ag_seen = Arc::clone(&seen_gemini);
    let http_upstream = spawn_router(
        Router::new()
            .route(
                "/v1/messages",
                post(move |headers: HeaderMap| {
                    let seen = Arc::clone(&c_seen);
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
                        seen.lock().push((auth, beta));
                        let sse = concat!(
                            "event: message_start\n",
                            "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_gw_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":21,\"output_tokens\":1}}}\n\n",
                            "event: content_block_start\n",
                            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
                            "event: content_block_delta\n",
                            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"claude-oauth-ok\"}}\n\n",
                            "event: content_block_stop\n",
                            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
                            "event: message_delta\n",
                            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":7}}\n\n",
                            "event: message_stop\n",
                            "data: {\"type\":\"message_stop\"}\n\n",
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
                "/codex/responses",
                post(move |headers: HeaderMap| {
                    let seen = Arc::clone(&g_seen);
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
                        let sse = concat!(
                            "event: response.created\n",
                            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_cg_1\",\"status\":\"in_progress\"}}\n\n",
                            "event: response.output_item.added\n",
                            "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"message\",\"id\":\"msg_1\",\"status\":\"in_progress\",\"role\":\"assistant\",\"content\":[]}}\n\n",
                            "event: response.output_text.delta\n",
                            "data: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"delta\":\"chatgpt-oauth-ok\"}\n\n",
                            "event: response.output_item.done\n",
                            "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"message\",\"id\":\"msg_1\",\"status\":\"completed\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"chatgpt-oauth-ok\"}]}}\n\n",
                            "event: response.completed\n",
                            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_cg_1\",\"status\":\"completed\",\"output\":[{\"type\":\"message\",\"id\":\"msg_1\",\"status\":\"completed\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"chatgpt-oauth-ok\"}]}],\"usage\":{\"input_tokens\":19,\"output_tokens\":6,\"total_tokens\":25}}}\n\n",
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
                "/v1beta/models/{model_action}",
                post(move |headers: HeaderMap| {
                    let seen = Arc::clone(&ag_seen);
                    async move {
                        let key = headers
                            .get("x-goog-api-key")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        seen.lock().push(key);
                        let sse = concat!(
                            "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"antigravity-gw-ok\"}]}}]}\n\n",
                            "data: {\"candidates\":[{\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":33,\"candidatesTokenCount\":11}}\n\n",
                        );
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/event-stream")
                            .body(axum::body::Body::from(sse))
                            .unwrap()
                            .into_response()
                    }
                }),
            ),
    )
    .await;

    // Mock upstream WebSocket Responses server (for `NanocodeOpenai` over WS).
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
    let ws_upstream_addr = ws_listener.local_addr().expect("ws addr");
    let seen_ws_auth = Arc::new(Mutex::new(Vec::<String>::new()));
    let hang_ws = Arc::new(AtomicBool::new(false));
    let ws_turn_started = Arc::new(tokio::sync::Notify::new());

    let ws_auth_srv = Arc::clone(&seen_ws_auth);
    let hang_ws_srv = Arc::clone(&hang_ws);
    let ws_started_srv = Arc::clone(&ws_turn_started);
    tokio::spawn(async move {
        while let Ok((stream, _)) = ws_listener.accept().await {
            let ws_auth = Arc::clone(&ws_auth_srv);
            let hang = Arc::clone(&hang_ws_srv);
            let started = Arc::clone(&ws_started_srv);
            tokio::spawn(async move {
                let cap = Arc::new(Mutex::new(String::new()));
                let cap_cb = Arc::clone(&cap);
                #[allow(clippy::result_large_err)]
                let ws = tokio_tungstenite::accept_hdr_async(
                    stream,
                    move |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                          resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                        *cap_cb.lock() = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        Ok(resp)
                    },
                )
                .await
                .expect("accept ws");
                ws_auth.lock().push(cap.lock().clone());
                let (mut sink, mut rx) = ws.split();
                while let Some(Ok(Message::Text(_))) = rx.next().await {
                    let _ = sink
                        .send(Message::Text(
                            serde_json::json!({
                                "type": "response.created",
                                "response": {"id": "resp_ws_nc", "status": "in_progress"}
                            })
                            .to_string()
                            .into(),
                        ))
                        .await;
                    let _ = sink
                        .send(Message::Text(
                            serde_json::json!({
                                "type": "response.output_item.added",
                                "output_index": 0,
                                "item": {"type": "message", "id": "msg_ws", "status": "in_progress", "role": "assistant", "content": []}
                            })
                            .to_string()
                            .into(),
                        ))
                        .await;
                    let _ = sink
                        .send(Message::Text(
                            serde_json::json!({
                                "type": "response.output_text.delta",
                                "item_id": "msg_ws",
                                "output_index": 0,
                                "content_index": 0,
                                "delta": "ws-gateway-ok"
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
                                "type": "response.output_item.done",
                                "output_index": 0,
                                "item": {"type": "message", "id": "msg_ws", "status": "completed", "role": "assistant", "content": [{"type": "output_text", "text": "ws-gateway-ok"}]}
                            })
                            .to_string()
                            .into(),
                        ))
                        .await;
                    let _ = sink
                        .send(Message::Text(
                            serde_json::json!({
                                "type": "response.completed",
                                "response": {
                                    "id": "resp_ws_nc",
                                    "status": "completed",
                                    "output": [{"type": "message", "id": "msg_ws", "status": "completed", "role": "assistant", "content": [{"type": "output_text", "text": "ws-gateway-ok"}]}],
                                    "usage": {"input_tokens": 27, "output_tokens": 9, "total_tokens": 36}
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

    // Seed gateway OAuth store with fresh Claude & ChatGPT OAuth tokens.
    let oauth_store =
        Arc::new(GatewayOAuthStore::new(&login_dir, OAuthIssuerConfig::default()).unwrap());
    let future_ms = unix_now_ms() + 3_600_000;
    oauth_store
        .upsert_credential(&OAuthCredentialUpsertRequest {
            provider: "claude_oauth".to_owned(),
            access_token: "gw-real-claude-oauth-token".to_owned(),
            refresh_token: "gw-real-claude-refresh".to_owned(),
            expires_at_unix_ms: Some(future_ms),
            account_id: Some("claude-acct".to_owned()),
            organization_id: Some("claude-org".to_owned()),
            scopes: vec!["user:profile".to_owned(), "user:inference".to_owned()],
            fedramp: false,
            project: None,
        })
        .await
        .unwrap();
    oauth_store
        .upsert_credential(&OAuthCredentialUpsertRequest {
            provider: "chat_gpt_oauth".to_owned(),
            access_token: "gw-real-chatgpt-oauth-token".to_owned(),
            refresh_token: "gw-real-chatgpt-refresh".to_owned(),
            expires_at_unix_ms: Some(future_ms),
            account_id: Some("chatgpt-acct-e2e".to_owned()),
            organization_id: None,
            scopes: Vec::new(),
            fedramp: false,
            project: None,
        })
        .await
        .unwrap();

    // Launch real `kata-gateway` server.
    let journal = Arc::new(GatewayJournal::open(&db_path, unix_now_ms()).unwrap());
    let mut upstreams = HashMap::new();
    upstreams.insert(
        ModelProtocol::OpenAiResponses,
        UpstreamProvider::bearer(
            format!("http://{ws_upstream_addr}"),
            "gw-real-openai-ws-key",
        ),
    );
    upstreams.insert(
        ModelProtocol::GoogleAntigravity,
        UpstreamProvider::google_api_key(&http_upstream, "gw-real-gemini-key"),
    );
    let state = Arc::new(
        GatewayServerState::new(
            Arc::clone(&journal),
            GatewayServerConfig {
                control_bearer_token: "ctrl-e2e".to_owned(),
                upstreams,
                max_auth_skew_ms: kata_gateway::MAX_AUTH_SKEW_MS,
            },
        )
        .unwrap()
        .with_oauth_store(oauth_store)
        .with_anthropic_base_url(&http_upstream)
        .with_chatgpt_base_url(format!("{http_upstream}/codex")),
    );
    let gw_url = spawn_router(gateway_router(state)).await;

    let ctrl = GatewayControlClient::new(&gw_url, "ctrl-e2e").unwrap();
    let node_sk = SigningKey::from_seed([88u8; 32]);
    let node_pub = hex::encode(node_sk.verifying_key().to_bytes());
    let deadline = unix_now_ms() + 120_000;

    // 1. Claude subscription OAuth turn via `NanocodeAdapter::anthropic()` + real gateway!
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-e2e-claude".to_owned(),
        attempt_id: "att-e2e-claude".to_owned(),
        lease_epoch: 1,
        node_id: "node-e2e".to_owned(),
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
    .unwrap();
    let claude_prompt = Prompt {
        text: "say hi".to_owned(),
        model_hint: Some("claude-sonnet-4-6".into()),
        effort_hint: None,
        output_schema: None,
        provider: None,
        credential: Some(HarnessCredential::new(HarnessAuth::gateway(
            GatewayAuthConfig {
                base_url: gw_url.clone(),
                slice_id: "sl-e2e-claude".to_owned(),
                attempt_id: "att-e2e-claude".to_owned(),
                node_incarnation: 1,
                login_mode: LoginMode::ClaudeOAuth,
                node_signing_key: node_sk.clone(),
                refill_requester: None,
                cf_access: None,
                use_websocket: false,
            },
        ))),
    };
    let (mut session, _) = open(&NanocodeAdapter::anthropic(), DoubleConfig::default());
    let out = turn(session.as_mut(), &claude_prompt).await;
    match out {
        TurnOutcome::Completed { response, .. } => assert_eq!(response, "claude-oauth-ok"),
        other => panic!("expected Completed for Claude OAuth gateway turn, got {other:?}"),
    }
    let (c_auth, c_beta) = seen_claude.lock()[0].clone();
    assert_eq!(c_auth, "Bearer gw-real-claude-oauth-token");
    assert!(c_beta.contains("oauth-2025-04-20"), "{c_beta}");
    assert_eq!(
        read_marks_readonly(&db_path, "sl-e2e-claude"),
        vec![("completed".to_owned(), 21, 7)]
    );

    // 2. ChatGPT subscription OAuth turn via `NanocodeAdapter::openai()` + real gateway!
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-e2e-chatgpt".to_owned(),
        attempt_id: "att-e2e-chatgpt".to_owned(),
        lease_epoch: 1,
        node_id: "node-e2e".to_owned(),
        node_public_key_hex: node_pub.clone(),
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::OpenAiResponses,
        login_mode: LoginMode::ChatGptOAuth,
        allowed_models: vec![MODEL.to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(10_000),
        grant_cost_micros: None,
    })
    .await
    .unwrap();
    let chatgpt_prompt = Prompt {
        text: "say hi".to_owned(),
        model_hint: Some(MODEL.into()),
        effort_hint: None,
        output_schema: None,
        provider: None,
        credential: Some(HarnessCredential::new(HarnessAuth::gateway(
            GatewayAuthConfig {
                base_url: gw_url.clone(),
                slice_id: "sl-e2e-chatgpt".to_owned(),
                attempt_id: "att-e2e-chatgpt".to_owned(),
                node_incarnation: 1,
                login_mode: LoginMode::ChatGptOAuth,
                node_signing_key: node_sk.clone(),
                refill_requester: None,
                cf_access: None,
                use_websocket: false,
            },
        ))),
    };
    let (mut session, _) = open(&NanocodeAdapter::openai(), DoubleConfig::default());
    let out = turn(session.as_mut(), &chatgpt_prompt).await;
    match out {
        TurnOutcome::Completed { response, .. } => assert_eq!(response, "chatgpt-oauth-ok"),
        other => panic!("expected Completed for ChatGPT OAuth gateway turn, got {other:?}"),
    }
    assert_eq!(
        seen_chatgpt.lock()[0],
        (
            "Bearer gw-real-chatgpt-oauth-token".to_owned(),
            "chatgpt-acct-e2e".to_owned()
        )
    );
    assert_eq!(
        read_marks_readonly(&db_path, "sl-e2e-chatgpt"),
        vec![("completed".to_owned(), 19, 6)]
    );

    // 3. `NanocodeAntigravity` turn via `NanocodeAdapter::antigravity()` + real gateway!
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-e2e-ag".to_owned(),
        attempt_id: "att-e2e-ag".to_owned(),
        lease_epoch: 1,
        node_id: "node-e2e".to_owned(),
        node_public_key_hex: node_pub.clone(),
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::GoogleAntigravity,
        login_mode: LoginMode::ApiKey,
        allowed_models: vec!["gemini-2.5-pro".to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(10_000),
        grant_cost_micros: None,
    })
    .await
    .unwrap();
    let ag_prompt = Prompt {
        text: "say hi".to_owned(),
        model_hint: Some("gemini-2.5-pro".into()),
        effort_hint: None,
        output_schema: None,
        provider: None,
        credential: Some(HarnessCredential::new(HarnessAuth::gateway(
            GatewayAuthConfig {
                base_url: gw_url.clone(),
                slice_id: "sl-e2e-ag".to_owned(),
                attempt_id: "att-e2e-ag".to_owned(),
                node_incarnation: 1,
                login_mode: LoginMode::ApiKey,
                node_signing_key: node_sk.clone(),
                refill_requester: None,
                cf_access: None,
                use_websocket: false,
            },
        ))),
    };
    let (mut session, _) = open(&NanocodeAdapter::antigravity(), DoubleConfig::default());
    let out = turn(session.as_mut(), &ag_prompt).await;
    match out {
        TurnOutcome::Completed { response, .. } => assert_eq!(response, "antigravity-gw-ok"),
        other => panic!("expected Completed for Antigravity gateway turn, got {other:?}"),
    }
    assert_eq!(seen_gemini.lock()[0], "gw-real-gemini-key");
    assert_eq!(
        read_marks_readonly(&db_path, "sl-e2e-ag"),
        vec![("completed".to_owned(), 33, 11)]
    );

    // 4. WebSocket Responses turn via `NanocodeAdapter::openai()` (`use_websocket: true`)!
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-e2e-ws".to_owned(),
        attempt_id: "att-e2e-ws".to_owned(),
        lease_epoch: 1,
        node_id: "node-e2e".to_owned(),
        node_public_key_hex: node_pub.clone(),
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::OpenAiResponses,
        login_mode: LoginMode::ApiKey,
        allowed_models: vec![MODEL.to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(10_000),
        grant_cost_micros: None,
    })
    .await
    .unwrap();
    let ws_prompt = Prompt {
        text: "say hi over ws".to_owned(),
        model_hint: Some(MODEL.into()),
        effort_hint: None,
        output_schema: None,
        provider: None,
        credential: Some(HarnessCredential::new(HarnessAuth::gateway(
            GatewayAuthConfig {
                base_url: gw_url.clone(),
                slice_id: "sl-e2e-ws".to_owned(),
                attempt_id: "att-e2e-ws".to_owned(),
                node_incarnation: 1,
                login_mode: LoginMode::ApiKey,
                node_signing_key: node_sk.clone(),
                refill_requester: None,
                cf_access: None,
                use_websocket: true,
            },
        ))),
    };
    let (mut session, _) = open(&NanocodeAdapter::openai(), DoubleConfig::default());
    let out = turn(session.as_mut(), &ws_prompt).await;
    match out {
        TurnOutcome::Completed { response, .. } => assert_eq!(response, "ws-gateway-ok"),
        other => panic!("expected Completed for WS Responses gateway turn, got {other:?}"),
    }
    assert_eq!(seen_ws_auth.lock()[0], "Bearer gw-real-openai-ws-key");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(
        read_marks_readonly(&db_path, "sl-e2e-ws"),
        vec![("completed".to_owned(), 27, 9)]
    );

    // 5. WebSocket Responses live `SliceRevoke` mid-stream cuts `NanocodeAdapter` turn cleanly!
    ctrl.grant_slice(&SliceGrantRequest {
        slice_id: "sl-e2e-ws-rev".to_owned(),
        attempt_id: "att-e2e-ws-rev".to_owned(),
        lease_epoch: 1,
        node_id: "node-e2e".to_owned(),
        node_public_key_hex: node_pub,
        node_incarnation: 1,
        node_generation: 1,
        protocol: ModelProtocol::OpenAiResponses,
        login_mode: LoginMode::ApiKey,
        allowed_models: vec![MODEL.to_owned()],
        model_rates: BTreeMap::new(),
        deadline_unix_ms: deadline,
        scopes: Vec::new(),
        grant_tokens: Some(10_000),
        grant_cost_micros: None,
    })
    .await
    .unwrap();
    hang_ws.store(true, Ordering::SeqCst);
    let ws_rev_prompt = Prompt {
        text: "stream until revoked".to_owned(),
        model_hint: Some(MODEL.into()),
        effort_hint: None,
        output_schema: None,
        provider: None,
        credential: Some(HarnessCredential::new(HarnessAuth::gateway(
            GatewayAuthConfig {
                base_url: gw_url,
                slice_id: "sl-e2e-ws-rev".to_owned(),
                attempt_id: "att-e2e-ws-rev".to_owned(),
                node_incarnation: 1,
                login_mode: LoginMode::ApiKey,
                node_signing_key: node_sk,
                refill_requester: None,
                cf_access: None,
                use_websocket: true,
            },
        ))),
    };
    let (mut session, _) = open(&NanocodeAdapter::openai(), DoubleConfig::default());
    let ctrl_rev = ctrl;
    let notify_wait = Arc::clone(&ws_turn_started);
    let revoker = tokio::spawn(async move {
        notify_wait.notified().await;
        ctrl_rev
            .revoke_slice("sl-e2e-ws-rev", "slice_revoked_cut")
            .await
            .expect("revoke ws slice")
    });
    let rev_out = turn(session.as_mut(), &ws_rev_prompt).await;
    let closed = revoker.await.expect("revoker joined");
    assert!(closed.has_unknown_usage);
    assert!(
        !matches!(rev_out, TurnOutcome::Completed { .. }),
        "revoked WS turn must NOT complete: {rev_out:?}"
    );
    assert_eq!(
        read_marks_readonly(&db_path, "sl-e2e-ws-rev"),
        vec![("unknown".to_owned(), 0, 0)]
    );
}
