//! Authenticated WebSocket Responses upgrade proxy (`GET /v1/responses`, ADR 0003 §5 S3).
//!
//! # Invariants
//!
//! * **Zero node credentials:** the execution node authenticates the WebSocket
//!   upgrade with its Ed25519 node key (either via `x-kata-node-*` headers or via
//!   a signed `Authorization: Bearer kata-ws-v1.<base64url(WsAuthEnvelope)>`
//!   carrier compatible with `nanocode-backend-codex`). Client auth headers are
//!   NEVER forwarded upstream; the gateway injects its own OpenAI API key or
//!   gateway-managed ChatGPT OAuth bearer token + `ChatGPT-Account-ID`.
//! * **Mark-before-forward per turn:** each client `{"type":"response.create"}`
//!   message executes `GatewayJournal::admit_and_open_mark` (re-checking node
//!   revocation, slice state, model allowlist, deadline, cross-slice scope
//!   bounds, and slice grant) BEFORE a single byte reaches upstream.
//! * **Fail-closed protocol enforcement:** any unknown client message type,
//!   binary frame, or overlapping `response.create` terminates the stream and
//!   settles any open mark as `Unknown`.
//! * **Immediate revocation & deadline cut:** `SliceRevoke` or slice deadline
//!   expiry immediately closes any open mark as `Unknown`, sends a structured
//!   `should_retry: false` error frame + WebSocket Close to the node, and drops
//!   the upstream socket.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures::{SinkExt as _, StreamExt as _};
use hyper_util::rt::TokioIo;
use kata_crypto::{Signature, VerifyingKey};
use kata_gateway_contract::{
    ALLOWED_CLIENT_FORWARD_HEADERS, EMPTY_BODY_SHA256_HEX, GATEWAY_WS_BEARER_PREFIX,
    GatewayContractError, GatewayRefusalCode, HEADER_ATTEMPT_ID, HEADER_LOGIN_MODE,
    HEADER_NODE_INCARNATION, HEADER_NODE_PUBKEY, HEADER_NODE_SIG, HEADER_NODE_TIMESTAMP,
    HEADER_SLICE_ID, LoginMode, MAX_AUTH_SKEW_MS, MarkRecord, MarkTerminal, ModelProtocol,
    WsAuthEnvelope, node_request_signing_bytes,
};
use rustls::pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role};

use crate::journal::{OpenMarkRequest, WsAuthorizedSlice};
use crate::oauth::OAuthProvider;
use crate::server::{
    ActiveSliceGuard, GatewayServerState, contract_error_to_response, json_error_response,
    wait_until_revoked,
};
use crate::sse::SseStreamObserver;
use crate::{ensure_rustls_provider, unix_now_ms};

/// Upstream TCP or TLS stream carrying the gateway's outbound WebSocket connection.
enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

struct VerifiedWsAuth {
    node_pubkey_hex: String,
    slice_id: String,
    attempt_id: String,
    node_incarnation: u64,
    login_mode: Option<LoginMode>,
}

struct ActiveWsTurn {
    mark: MarkRecord,
    is_cost_bounded: bool,
    observer: SseStreamObserver,
}

/// Handle `GET /v1/responses` WebSocket upgrade requests from credential-free nodes.
#[allow(clippy::too_many_lines)]
pub(crate) async fn handle_proxy_responses_ws(
    State(state): State<Arc<GatewayServerState>>,
    mut req: Request,
) -> Response {
    let now_ms = unix_now_ms();
    let headers = req.headers().clone();

    // 1. Validate WebSocket upgrade handshake headers.
    let is_ws_upgrade = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let Some(ws_key) = headers
        .get(header::SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
    else {
        return json_error_response(
            StatusCode::BAD_REQUEST,
            GatewayRefusalCode::InvalidRequest,
            "WebSocket upgrade requires `Upgrade: websocket` and `Sec-WebSocket-Key`".to_owned(),
            false,
        );
    };
    if !is_ws_upgrade {
        return json_error_response(
            StatusCode::UPGRADE_REQUIRED,
            GatewayRefusalCode::InvalidRequest,
            "GET /v1/responses requires WebSocket upgrade".to_owned(),
            false,
        );
    }

    // 2. Authenticate calling node via Ed25519 headers OR signed `kata-ws-v1.*` bearer envelope.
    let auth = match verify_ws_upgrade_auth(&headers, now_ms, state.max_auth_skew_ms()) {
        Ok(a) => a,
        Err(err) => return contract_error_to_response(&err),
    };

    // Log any unexpected client credential headers (dropped unconditionally before upstream).
    for forbidden in [
        "x-api-key",
        "x-goog-api-key",
        "chatgpt-account-id",
        "cookie",
    ] {
        if headers.contains_key(forbidden) {
            tracing::warn!(
                slice_id = %auth.slice_id,
                attempt_id = %auth.attempt_id,
                header = forbidden,
                "gateway dropped client-supplied authentication header on WS upgrade"
            );
        }
    }

    // 3. Register active slice cancellation handle BEFORE verifying slice state so
    //    a concurrent `SliceRevoke` arriving between check and registration cannot
    //    slip past and leave an idle upgraded WS connection alive.
    let (mut revoke_rx, active_guard) = state.register_active_slice(&auth.slice_id);

    // 4. Verify slice authorization before dialing upstream.
    let slice = match state.journal().verify_slice_for_ws(
        &auth.slice_id,
        &auth.attempt_id,
        &auth.node_pubkey_hex,
        auth.node_incarnation,
        auth.login_mode,
        now_ms,
    ) {
        Ok(s) => s,
        Err(err) => return contract_error_to_response(&err),
    };

    // 5. Connect upstream WebSocket with gateway-injected credentials.
    let upstream_ws = match connect_upstream_ws(&state, &slice, &headers, &mut revoke_rx).await {
        Ok(ws) => ws,
        Err(resp) => return *resp,
    };

    // 6. Obtain hyper `OnUpgrade` handle and return 101 Switching Protocols.
    let Some(on_upgrade) = req.extensions_mut().remove::<hyper::upgrade::OnUpgrade>() else {
        return json_error_response(
            StatusCode::UPGRADE_REQUIRED,
            GatewayRefusalCode::InvalidRequest,
            "HTTP connection does not support WebSocket upgrade".to_owned(),
            false,
        );
    };

    let accept_key = derive_accept_key(ws_key.as_bytes());
    let pump_state = Arc::clone(&state);
    tokio::spawn(async move {
        let _guard = active_guard;
        match on_upgrade.await {
            Ok(upgraded) => {
                let io = TokioIo::new(upgraded);
                let client_ws = WebSocketStream::from_raw_socket(io, Role::Server, None).await;
                run_ws_proxy_loop(pump_state, slice, client_ws, upstream_ws, revoke_rx).await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "gateway client WebSocket upgrade failed");
            }
        }
    });

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    resp_headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    if let Ok(val) = HeaderValue::from_str(&accept_key) {
        resp_headers.insert(header::SEC_WEBSOCKET_ACCEPT, val);
    }
    (StatusCode::SWITCHING_PROTOCOLS, resp_headers).into_response()
}

fn verify_ws_upgrade_auth(
    headers: &HeaderMap,
    now_unix_ms: u64,
    max_skew_ms: u64,
) -> Result<VerifiedWsAuth, GatewayContractError> {
    if headers.contains_key(HEADER_NODE_PUBKEY) {
        let pubkey_hex = header_str(headers, HEADER_NODE_PUBKEY)?.to_ascii_lowercase();
        let sig_hex = header_str(headers, HEADER_NODE_SIG)?;
        let ts_str = header_str(headers, HEADER_NODE_TIMESTAMP)?;
        let slice_id = header_str(headers, HEADER_SLICE_ID)?.to_owned();
        let attempt_id = header_str(headers, HEADER_ATTEMPT_ID)?.to_owned();
        let inc_str = header_str(headers, HEADER_NODE_INCARNATION)?;
        let ts_ms: u64 = ts_str
            .parse()
            .map_err(|_| invalid_sig("invalid timestamp"))?;
        let inc: u64 = inc_str
            .parse()
            .map_err(|_| invalid_sig("invalid incarnation"))?;
        let login_mode = parse_optional_login_mode(
            headers
                .get(HEADER_LOGIN_MODE)
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.is_empty()),
        )?;
        verify_ws_ed25519_sig(
            &pubkey_hex,
            sig_hex,
            &slice_id,
            &attempt_id,
            inc,
            ts_ms,
            now_unix_ms,
            max_skew_ms,
        )?;
        return Ok(VerifiedWsAuth {
            node_pubkey_hex: pubkey_hex,
            slice_id,
            attempt_id,
            node_incarnation: inc,
            login_mode,
        });
    }

    // Carrier 2: signed `Authorization: Bearer kata-ws-v1.<base64url(WsAuthEnvelope)>`
    let auth_val = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            invalid_sig("missing Ed25519 node headers or kata-ws-v1 bearer envelope on WS upgrade")
        })?;
    let bearer = auth_val
        .strip_prefix("Bearer ")
        .or_else(|| auth_val.strip_prefix("bearer "))
        .ok_or_else(|| invalid_sig("WS Authorization header must be a Bearer token"))?
        .trim();
    let encoded = bearer
        .strip_prefix(GATEWAY_WS_BEARER_PREFIX)
        .ok_or_else(|| {
            invalid_sig(
                "WS Authorization bearer is not a signed kata-ws-v1 envelope (provider keys are refused)",
            )
        })?;
    let raw_json = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| invalid_sig("malformed base64url in kata-ws-v1 bearer envelope"))?;
    let env: WsAuthEnvelope = serde_json::from_slice(&raw_json)
        .map_err(|err| invalid_sig(format!("malformed WsAuthEnvelope JSON: {err}")))?;
    let pubkey_hex = env.node_public_key_hex.to_ascii_lowercase();
    let login_mode = env.login_mode;
    verify_ws_ed25519_sig(
        &pubkey_hex,
        &env.signature_hex,
        &env.slice_id,
        &env.attempt_id,
        env.node_incarnation,
        env.timestamp_ms,
        now_unix_ms,
        max_skew_ms,
    )?;
    Ok(VerifiedWsAuth {
        node_pubkey_hex: pubkey_hex,
        slice_id: env.slice_id,
        attempt_id: env.attempt_id,
        node_incarnation: env.node_incarnation,
        login_mode,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_ws_ed25519_sig(
    pubkey_hex: &str,
    sig_hex: &str,
    slice_id: &str,
    attempt_id: &str,
    node_incarnation: u64,
    ts_ms: u64,
    now_unix_ms: u64,
    max_skew_ms: u64,
) -> Result<(), GatewayContractError> {
    let skew = now_unix_ms.abs_diff(ts_ms);
    let max_skew = if max_skew_ms == 0 {
        MAX_AUTH_SKEW_MS
    } else {
        max_skew_ms
    };
    if skew > max_skew {
        return Err(invalid_sig(format!(
            "signed WS upgrade timestamp skew {skew}ms exceeds {max_skew}ms"
        )));
    }
    let pub_bytes = hex::decode(pubkey_hex).map_err(|_| invalid_sig("malformed node pubkey"))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| invalid_sig("node pubkey must be 32 bytes"))?;
    let vk = VerifyingKey::from_bytes(pub_arr)
        .map_err(|err| invalid_sig(format!("invalid Ed25519 node pubkey: {err}")))?;

    let sig_bytes = hex::decode(sig_hex).map_err(|_| invalid_sig("malformed node signature"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| invalid_sig("node signature must be 64 bytes"))?;
    let sig = Signature::from_bytes(sig_arr);

    let preimage = node_request_signing_bytes(
        "GET",
        ModelProtocol::OpenAiResponses.canonical_path(),
        slice_id,
        attempt_id,
        node_incarnation,
        ts_ms,
        EMPTY_BODY_SHA256_HEX,
    );
    vk.verify(&preimage, &sig)
        .map_err(|err| invalid_sig(format!("WS Ed25519 signature verification failed: {err}")))
}

fn parse_optional_login_mode(raw: Option<&str>) -> Result<Option<LoginMode>, GatewayContractError> {
    match raw.filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => LoginMode::parse_str(s)
            .map(Some)
            .ok_or_else(|| GatewayContractError::Refused {
                code: GatewayRefusalCode::LoginModeMismatch,
                message: format!("unknown login_mode {s:?}"),
                should_retry: false,
            }),
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, GatewayContractError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid_sig(format!("missing required header {name:?}")))
}

fn invalid_sig(msg: impl Into<String>) -> GatewayContractError {
    GatewayContractError::Refused {
        code: GatewayRefusalCode::InvalidSignature,
        message: msg.into(),
        should_retry: false,
    }
}

fn http_base_to_ws_url(base_url: &str, suffix: &str) -> Result<String, String> {
    let trimmed = base_url.trim_end_matches('/');
    let ws_base = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if trimmed.starts_with("wss://") || trimmed.starts_with("ws://") {
        trimmed.to_owned()
    } else {
        return Err(format!("unsupported upstream URL scheme in {base_url:?}"));
    };
    Ok(format!("{ws_base}{suffix}"))
}

async fn connect_upstream_ws(
    state: &Arc<GatewayServerState>,
    slice: &WsAuthorizedSlice,
    client_headers: &HeaderMap,
    revoke_rx: &mut watch::Receiver<bool>,
) -> Result<WebSocketStream<UpstreamStream>, Box<Response>> {
    let mut attempt = 0u8;
    let mut rejected_oauth_token: Option<String> = None;

    loop {
        let (ws_url, auth_headers, used_oauth_token) = match slice.login_mode {
            LoginMode::ApiKey => {
                let Some(upstream) = state.upstream_for(ModelProtocol::OpenAiResponses) else {
                    return Err(Box::new(json_error_response(
                        StatusCode::BAD_REQUEST,
                        GatewayRefusalCode::EndpointOutsideProtocol,
                        "gateway has no configured OpenAI Responses API-key upstream".to_owned(),
                        false,
                    )));
                };
                let url =
                    http_base_to_ws_url(&upstream.base_url, "/v1/responses").map_err(|e| {
                        Box::new(json_error_response(
                            StatusCode::BAD_GATEWAY,
                            GatewayRefusalCode::InvalidRequest,
                            e,
                            false,
                        ))
                    })?;
                let injected = format!("{}{}", upstream.auth_header_prefix, upstream.credential);
                (
                    url,
                    vec![(upstream.auth_header_name.clone(), injected)],
                    None,
                )
            }
            LoginMode::ChatGptOAuth => {
                let Some(store) = state.oauth_store() else {
                    return Err(Box::new(json_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        GatewayRefusalCode::InvalidRequest,
                        "gateway has no OAuth login store configured for ChatGptOAuth".to_owned(),
                        false,
                    )));
                };
                let token_res = if let Some(rejected) = rejected_oauth_token.as_deref() {
                    store
                        .refresh_after_unauthorized(OAuthProvider::ChatGpt, rejected)
                        .await
                } else {
                    store.resolve_token(OAuthProvider::ChatGpt).await
                };
                let tok = match token_res {
                    Ok(t) => t,
                    Err(err) => return Err(Box::new(contract_error_to_response(&err))),
                };
                let url =
                    http_base_to_ws_url(state.chatgpt_base_url(), "/responses").map_err(|e| {
                        Box::new(json_error_response(
                            StatusCode::BAD_GATEWAY,
                            GatewayRefusalCode::InvalidRequest,
                            e,
                            false,
                        ))
                    })?;
                let mut hdrs = vec![(
                    "authorization".to_owned(),
                    format!("Bearer {}", tok.access_token),
                )];
                if let Some(acct) = tok.account_id.as_deref().filter(|s| !s.is_empty()) {
                    hdrs.push(("chatgpt-account-id".to_owned(), acct.to_owned()));
                }
                if tok.fedramp {
                    hdrs.push(("x-openai-fedramp".to_owned(), "true".to_owned()));
                }
                (url, hdrs, Some(tok.access_token))
            }
            other => {
                return Err(Box::new(json_error_response(
                    StatusCode::FORBIDDEN,
                    GatewayRefusalCode::LoginModeMismatch,
                    format!("WebSocket /v1/responses does not support login_mode {other:?}"),
                    false,
                )));
            }
        };

        let remaining_ms = slice.deadline_unix_ms.saturating_sub(unix_now_ms());
        let dial_fut = dial_ws_endpoint(&ws_url, client_headers, &auth_headers);
        let res = tokio::select! {
            biased;
            true = wait_until_revoked(revoke_rx) => {
                return Err(Box::new(json_error_response(
                    StatusCode::FORBIDDEN,
                    GatewayRefusalCode::AttemptFenced,
                    "slice revoked while connecting upstream WebSocket".to_owned(),
                    false,
                )));
            }
            () = tokio::time::sleep(Duration::from_millis(remaining_ms)) => {
                return Err(Box::new(json_error_response(
                    StatusCode::FORBIDDEN,
                    GatewayRefusalCode::DeadlinePassed,
                    "slice deadline passed while connecting upstream WebSocket".to_owned(),
                    false,
                )));
            }
            out = dial_fut => out,
        };

        match res {
            Ok(ws) => return Ok(ws),
            Err(WsDialError::HttpStatus(401, _))
                if attempt == 0 && slice.login_mode == LoginMode::ChatGptOAuth =>
            {
                attempt = 1;
                rejected_oauth_token = used_oauth_token;
            }
            Err(WsDialError::HttpStatus(code, msg)) => {
                let status = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY);
                return Err(Box::new(json_error_response(
                    status,
                    GatewayRefusalCode::InvalidRequest,
                    msg,
                    false,
                )));
            }
            Err(WsDialError::Transport(msg)) => {
                return Err(Box::new(json_error_response(
                    StatusCode::BAD_GATEWAY,
                    GatewayRefusalCode::InvalidRequest,
                    msg,
                    false,
                )));
            }
        }
    }
}

enum WsDialError {
    HttpStatus(u16, String),
    Transport(String),
}

async fn dial_ws_endpoint(
    ws_url: &str,
    client_headers: &HeaderMap,
    injected_headers: &[(String, String)],
) -> Result<WebSocketStream<UpstreamStream>, WsDialError> {
    let parsed = reqwest::Url::parse(ws_url).map_err(|err| {
        WsDialError::Transport(format!("parse upstream WS URL {ws_url:?}: {err}"))
    })?;
    let is_tls = match parsed.scheme() {
        "wss" => true,
        "ws" => false,
        other => {
            return Err(WsDialError::Transport(format!(
                "unsupported upstream WS scheme {other:?}"
            )));
        }
    };
    let host = parsed
        .host_str()
        .ok_or_else(|| WsDialError::Transport(format!("upstream WS URL missing host: {ws_url}")))?
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| WsDialError::Transport(format!("upstream WS URL missing port: {ws_url}")))?;
    let addr = format!("{host}:{port}");
    let tcp = TcpStream::connect(&addr)
        .await
        .map_err(|err| WsDialError::Transport(format!("connect upstream WS {addr}: {err}")))?;

    let stream = if is_tls {
        ensure_rustls_provider();
        let tls_cfg = rustls::ClientConfig::builder()
            .with_platform_verifier()
            .map_err(|err| WsDialError::Transport(format!("init TLS verifier: {err}")))?
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(host.clone()).map_err(|err| {
            WsDialError::Transport(format!("invalid TLS SNI host {host:?}: {err}"))
        })?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|err| WsDialError::Transport(format!("TLS handshake {addr}: {err}")))?;
        UpstreamStream::Tls(Box::new(tls))
    } else {
        UpstreamStream::Plain(tcp)
    };

    let mut req = ws_url
        .into_client_request()
        .map_err(|err| WsDialError::Transport(format!("build upstream WS request: {err}")))?;
    let req_headers = req.headers_mut();
    // Forward ONLY non-credential, non-content allowlisted headers.
    for allowed in ALLOWED_CLIENT_FORWARD_HEADERS {
        if matches!(*allowed, "content-type" | "accept") {
            continue;
        }
        if let Some(val) = client_headers.get(*allowed)
            && let Ok(name) = HeaderName::from_bytes(allowed.as_bytes())
            && let Ok(hv) = HeaderValue::from_bytes(val.as_bytes())
        {
            req_headers.insert(name, hv);
        }
    }
    req_headers.insert(
        header::USER_AGENT,
        HeaderValue::from_static("kata-gateway/1"),
    );
    for (k, v) in injected_headers {
        if let Ok(name) = HeaderName::from_bytes(k.as_bytes())
            && let Ok(hv) = HeaderValue::from_str(v)
        {
            req_headers.insert(name, hv);
        }
    }

    match tokio_tungstenite::client_async(req, stream).await {
        Ok((ws, _resp)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            let status = resp.status().as_u16();
            let detail = resp
                .body()
                .as_ref()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default();
            Err(WsDialError::HttpStatus(
                status,
                format!("upstream WS handshake rejected with HTTP {status}: {detail}"),
            ))
        }
        Err(err) => Err(WsDialError::Transport(format!(
            "upstream WS handshake failed: {err}"
        ))),
    }
}

#[allow(clippy::too_many_lines)]
async fn run_ws_proxy_loop(
    state: Arc<GatewayServerState>,
    slice: WsAuthorizedSlice,
    mut client_ws: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    mut upstream_ws: WebSocketStream<UpstreamStream>,
    mut revoke_rx: watch::Receiver<bool>,
) {
    let mut active_turn: Option<ActiveWsTurn> = None;
    let deadline_sleep = tokio::time::sleep(Duration::from_millis(
        slice.deadline_unix_ms.saturating_sub(unix_now_ms()),
    ));
    tokio::pin!(deadline_sleep);

    loop {
        tokio::select! {
            biased;
            true = wait_until_revoked(&mut revoke_rx) => {
                settle_active_unknown(&state, &mut active_turn, "slice_revoked_cut");
                let _ = send_ws_error_and_close(
                    &mut client_ws,
                    "kata_gateway_stream_cut",
                    "attempt_fenced",
                    "slice revoked",
                    false,
                    CloseCode::Policy,
                ).await;
                let _ = upstream_ws.close(None).await;
                break;
            }
            () = &mut deadline_sleep => {
                settle_active_unknown(&state, &mut active_turn, "deadline_passed");
                let _ = send_ws_error_and_close(
                    &mut client_ws,
                    "kata_gateway_stream_cut",
                    "deadline_passed",
                    "slice deadline passed",
                    false,
                    CloseCode::Policy,
                ).await;
                let _ = upstream_ws.close(None).await;
                break;
            }
            client_frame = client_ws.next() => {
                match client_frame {
                    Some(Ok(Message::Text(text))) => {
                        let parsed = match serde_json::from_str::<serde_json::Value>(text.as_str()) {
                            Ok(v) if v.is_object() => v,
                            _ => {
                                settle_active_unknown(&state, &mut active_turn, "ws_invalid_client_json");
                                let _ = send_ws_error_and_close(
                                    &mut client_ws,
                                    "kata_gateway_protocol_error",
                                    "invalid_request",
                                    "WebSocket client frame must be a JSON object",
                                    false,
                                    CloseCode::Policy,
                                ).await;
                                let _ = upstream_ws.close(None).await;
                                break;
                            }
                        };
                        let msg_type = parsed.get("type").and_then(serde_json::Value::as_str);
                        if msg_type != Some("response.create") {
                            // ADR 0003 §5: any unknown WebSocket client message terminates the stream.
                            settle_active_unknown(&state, &mut active_turn, "ws_unknown_client_message");
                            let _ = send_ws_error_and_close(
                                &mut client_ws,
                                "kata_gateway_protocol_error",
                                "endpoint_outside_protocol",
                                &format!("unsupported WebSocket client message type {msg_type:?}; stream terminated"),
                                false,
                                CloseCode::Policy,
                            ).await;
                            let _ = upstream_ws.close(None).await;
                            break;
                        }
                        if active_turn.is_some() {
                            settle_active_unknown(&state, &mut active_turn, "ws_overlapping_response_create");
                            let _ = send_ws_error_and_close(
                                &mut client_ws,
                                "kata_gateway_protocol_error",
                                "invalid_request",
                                "overlapping response.create while previous mark is still open",
                                false,
                                CloseCode::Policy,
                            ).await;
                            let _ = upstream_ws.close(None).await;
                            break;
                        }
                        let Some(model) = parsed
                            .get("model")
                            .and_then(serde_json::Value::as_str)
                            .filter(|s| !s.trim().is_empty())
                        else {
                            let _ = send_ws_error_event(
                                &mut client_ws,
                                "kata_gateway_refusal",
                                "invalid_request",
                                "response.create must declare a non-empty `model` field",
                                false,
                            ).await;
                            continue;
                        };
                        // Enforce every ADR 0003 §5 bound and fsync `Open` mark BEFORE forwarding!
                        let admitted = match state.journal().admit_and_open_mark(&OpenMarkRequest {
                            slice_id: &slice.slice_id,
                            attempt_id: &slice.attempt_id,
                            node_public_key_hex: &slice.node_public_key_hex,
                            node_incarnation: slice.node_incarnation,
                            protocol: ModelProtocol::OpenAiResponses,
                            login_mode: Some(slice.login_mode),
                            model,
                            now_unix_ms: unix_now_ms(),
                        }) {
                            Ok(a) => a,
                            Err(err) => {
                                let (code_str, msg, should_retry) = match &err {
                                    GatewayContractError::Refused {
                                        code,
                                        message,
                                        should_retry,
                                    } => (
                                        serde_json::to_string(code)
                                            .unwrap_or_else(|_| "\"refused\"".to_owned())
                                            .trim_matches('"')
                                            .to_owned(),
                                        message.clone(),
                                        *should_retry,
                                    ),
                                    GatewayContractError::Unavailable(m) => {
                                        ("unavailable".to_owned(), m.clone(), false)
                                    }
                                };
                                if should_retry {
                                    let _ = send_ws_error_event(
                                        &mut client_ws,
                                        "kata_gateway_refusal",
                                        &code_str,
                                        &msg,
                                        true,
                                    ).await;
                                    continue;
                                }
                                let _ = send_ws_error_and_close(
                                    &mut client_ws,
                                    "kata_gateway_refusal",
                                    &code_str,
                                    &msg,
                                    false,
                                    CloseCode::Policy,
                                ).await;
                                let _ = upstream_ws.close(None).await;
                                break;
                            }
                        };
                        active_turn = Some(ActiveWsTurn {
                            mark: admitted.mark,
                            is_cost_bounded: admitted.is_cost_bounded,
                            observer: SseStreamObserver::new(
                                ModelProtocol::OpenAiResponses,
                                admitted.model_rate,
                            ),
                        });
                        if let Err(err) = upstream_ws.send(Message::Text(text)).await {
                            let reason = format!("ws_upstream_send_failed: {err}");
                            settle_active_unknown(&state, &mut active_turn, &reason);
                            let _ = send_ws_error_and_close(
                                &mut client_ws,
                                "kata_gateway_stream_cut",
                                "invalid_request",
                                &reason,
                                false,
                                CloseCode::Error,
                            ).await;
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = client_ws.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None => {
                        settle_active_unknown(&state, &mut active_turn, "downstream_disconnected");
                        let _ = upstream_ws.close(None).await;
                        break;
                    }
                    Some(Ok(Message::Binary(_) | Message::Frame(_)) | Err(_)) => {
                        settle_active_unknown(&state, &mut active_turn, "ws_client_protocol_error");
                        let _ = upstream_ws.close(None).await;
                        break;
                    }
                }
            }
            upstream_frame = upstream_ws.next() => {
                match upstream_frame {
                    Some(Ok(Message::Text(text))) => {
                        let mut finished_turn = false;
                        if let Some(turn) = active_turn.as_mut() {
                            turn.observer.feed_json_event(text.as_str());
                            if turn.observer.is_cleanly_completed() || turn.observer.stream_error().is_some() {
                                finished_turn = true;
                            }
                        }
                        let forwarded = client_ws.send(Message::Text(text.clone())).await;
                        if forwarded.is_err() {
                            settle_active_unknown(&state, &mut active_turn, "downstream_disconnected");
                            let _ = upstream_ws.close(None).await;
                            break;
                        }
                        if finished_turn && let Some(turn) = active_turn.take() {
                            let terminal = if turn.observer.is_cleanly_completed() {
                                let usage = turn.observer.usage();
                                if usage.total_tokens() == 0 {
                                    MarkTerminal::Unknown {
                                        reason: "upstream_usage_missing".to_owned(),
                                        delivered: true,
                                    }
                                } else if turn.is_cost_bounded && usage.cost_micros.is_none() {
                                    MarkTerminal::Unknown {
                                        reason: "upstream_cost_missing".to_owned(),
                                        delivered: true,
                                    }
                                } else {
                                    MarkTerminal::Completed {
                                        usage,
                                        delivered: true,
                                    }
                                }
                            } else {
                                let err_msg = turn
                                    .observer
                                    .stream_error()
                                    .unwrap_or("upstream_ws_error")
                                    .to_owned();
                                if !turn.observer.delivered()
                                    && let Some(status_code) = extract_ws_rejected_status(text.as_str())
                                {
                                    MarkTerminal::Rejected {
                                        status_code,
                                        reason: format!("upstream WS rejected ({status_code}): {err_msg}"),
                                    }
                                } else {
                                    MarkTerminal::Unknown {
                                        reason: format!("upstream_ws_error: {err_msg}"),
                                        delivered: turn.observer.delivered(),
                                    }
                                }
                            };
                            let _ = state.journal().close_mark(
                                turn.mark.gateway_generation,
                                turn.mark.mark_seq,
                                &terminal,
                                unix_now_ms(),
                            );
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = upstream_ws.send(Message::Pong(payload)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(frame))) => {
                        if active_turn.is_some() {
                            settle_active_unknown(&state, &mut active_turn, "upstream_ws_closed_mid_turn");
                            let _ = send_ws_error_event(
                                &mut client_ws,
                                "kata_gateway_stream_cut",
                                "invalid_request",
                                "upstream WebSocket closed before response.completed",
                                false,
                            ).await;
                        }
                        let _ = client_ws.close(frame).await;
                        break;
                    }
                    None => {
                        if active_turn.is_some() {
                            settle_active_unknown(&state, &mut active_turn, "upstream_ws_closed_mid_turn");
                            let _ = send_ws_error_event(
                                &mut client_ws,
                                "kata_gateway_stream_cut",
                                "invalid_request",
                                "upstream WebSocket closed before response.completed",
                                false,
                            ).await;
                        }
                        let _ = client_ws.close(None).await;
                        break;
                    }
                    Some(Ok(Message::Binary(_) | Message::Frame(_))) => {
                        settle_active_unknown(&state, &mut active_turn, "upstream_ws_unexpected_binary");
                        let _ = send_ws_error_and_close(
                            &mut client_ws,
                            "kata_gateway_stream_cut",
                            "invalid_request",
                            "upstream WebSocket emitted unsupported binary frame",
                            false,
                            CloseCode::Error,
                        ).await;
                        break;
                    }
                    Some(Err(err)) => {
                        let reason = format!("upstream_ws_transport_error: {err}");
                        settle_active_unknown(&state, &mut active_turn, &reason);
                        let _ = send_ws_error_and_close(
                            &mut client_ws,
                            "kata_gateway_stream_cut",
                            "invalid_request",
                            &reason,
                            false,
                            CloseCode::Error,
                        ).await;
                        break;
                    }
                }
            }
        }
    }
}

fn settle_active_unknown(
    state: &Arc<GatewayServerState>,
    active_turn: &mut Option<ActiveWsTurn>,
    reason: &str,
) {
    if let Some(turn) = active_turn.take() {
        let terminal = MarkTerminal::Unknown {
            reason: reason.to_owned(),
            delivered: turn.observer.delivered(),
        };
        let _ = state.journal().close_mark(
            turn.mark.gateway_generation,
            turn.mark.mark_seq,
            &terminal,
            unix_now_ms(),
        );
    }
}

fn extract_ws_rejected_status(raw_json: &str) -> Option<u16> {
    let val = serde_json::from_str::<serde_json::Value>(raw_json).ok()?;
    let status = val
        .get("status")
        .and_then(serde_json::Value::as_u64)
        .or_else(|| {
            val.get("error")
                .and_then(|e| e.get("status"))
                .and_then(serde_json::Value::as_u64)
        })?;
    let code = u16::try_from(status).ok()?;
    matches!(code, 400 | 401 | 403 | 404 | 422).then_some(code)
}

async fn send_ws_error_event(
    client_ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    error_type: &str,
    code: &str,
    message: &str,
    should_retry: bool,
) -> Result<(), tokio_tungstenite::tungstenite::Error> {
    let payload = serde_json::json!({
        "type": "error",
        "status": if should_retry { 429 } else { 403 },
        "error": {
            "type": error_type,
            "code": code,
            "message": message,
            "should_retry": should_retry,
        },
        "should_retry": should_retry,
    });
    client_ws
        .send(Message::Text(payload.to_string().into()))
        .await
}

async fn send_ws_error_and_close(
    client_ws: &mut WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>,
    error_type: &str,
    code: &str,
    message: &str,
    should_retry: bool,
    close_code: CloseCode,
) -> Result<(), tokio_tungstenite::tungstenite::Error> {
    let _ = send_ws_error_event(client_ws, error_type, code, message, should_retry).await;
    client_ws
        .close(Some(CloseFrame {
            code: close_code,
            reason: message.chars().take(100).collect::<String>().into(),
        }))
        .await
}

// Re-export `ActiveSliceGuard` visibility check helper (ensures `ws.rs` holds it cleanly).
#[allow(dead_code)]
fn _assert_guard_send(_g: &ActiveSliceGuard) {}
