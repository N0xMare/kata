//! Exhaustive host-free security, protocol, and lifecycle proofs for
//! [`CapsuleHarnessAdapter`] and [`HarnessModelRelay`] (ADR 0003 Stage S4).
//!
//! Uses real loopback HTTP / WebSocket / OAuth-issuer test servers and real
//! independent Ed25519 signature verification (`VerifyingKey::verify_strict`
//! over `kata_gateway_contract::node_request_signing_bytes`), coupled with our
//! protocol-faithful in-process mock `kata-toolhost` v3 + `kata-harness` v1
//! peer (`fixtures/mock_harness.rs`). Zero `kata-agent-nanocode`, zero
//! QuickJS, zero model budget, zero container capability required.

#![forbid(unsafe_code)]

#[path = "fixtures/mock_harness.rs"]
mod mock_harness;
#[path = "fixtures/mock_issuer.rs"]
mod mock_issuer;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use futures::{SinkExt as _, StreamExt as _};
use kata_agent::adapter::scope::{
    AttemptScope, ObservationClass, SessionObservation, SessionProgressSink, SessionSeed,
};
use kata_agent::adapter::session::CancelToken;
use kata_agent::adapter::{AgentAdapter as _, MayHaveIssued, TurnOutcome};
use kata_crypto::{Signature, SigningKey, VerifyingKey};
use kata_gateway_contract::{
    CfAccessAuth, EMPTY_BODY_SHA256_HEX, GATEWAY_WS_BEARER_PREFIX, GatewayErrorBody,
    GatewayRefusalCode, HEADER_ATTEMPT_ID, HEADER_MODEL, HEADER_NODE_INCARNATION,
    HEADER_NODE_PUBKEY, HEADER_NODE_SIG, HEADER_NODE_TIMESTAMP, HEADER_SLICE_ID,
    HEADER_SLICE_LOW_WATER, HEADER_UPSTREAM_ACTION, LoginMode, WsAuthEnvelope,
    node_request_signing_bytes,
};
use kata_harness_protocol::{
    HarnessHello, HarnessToWorker, ModelTransportMode, RelayedProtocol, WireObservationClass,
    WireObservationKind, WireTurnOutcome, WorkerToHarness, WsConnectErrorKind,
};
use kata_login_store::{GatewayAuthConfig, GatewayRefillOutcome, SliceRefillRequester, WorkerAuth};
use kata_toolhost_protocol::{Hello, ToolhostFrame, WorkerFrame};
use kata_types::agent::{AdapterKind, HarnessCredential, Prompt, SessionEvidenceEvent};
use kata_types::execution_contract::{
    ArtifactId, CapsuleBudgets, CapsuleId, GuestAccess, GuestMapping, GuestPath,
};
use kata_types::primitives::ContentHash;
use kata_types::redaction::LiftedSecrets;
use kata_worker::harness_adapter::CapsuleHarnessAdapter;
use kata_worker::harness_relay::TestEndpoint;
use sha2::{Digest as _, Sha256};
use smol_str::SmolStr;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

// ---------------------------------------------------------------------------
// Test helpers: scope, observation collector, minimal raw HTTP & WS servers
// ---------------------------------------------------------------------------

struct RecordingSink {
    observations: Mutex<Vec<SessionObservation>>,
}

impl std::fmt::Debug for RecordingSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordingSink").finish_non_exhaustive()
    }
}

impl RecordingSink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            observations: Mutex::new(Vec::new()),
        })
    }

    fn take(&self) -> Vec<SessionObservation> {
        std::mem::take(&mut *self.observations.lock().unwrap())
    }
}

impl SessionProgressSink for RecordingSink {
    fn observe(&self, observation: SessionObservation) {
        self.observations.lock().unwrap().push(observation);
    }
}

fn make_scope(secrets: LiftedSecrets, sink: Option<Arc<dyn SessionProgressSink>>) -> AttemptScope {
    let scope = AttemptScope::new(
        ulid::Ulid::new(),
        SessionSeed::new(ContentHash::new([0x42; 32])),
        vec![GuestMapping {
            artifact: ArtifactId(ContentHash::new([0x11; 32])),
            guest_path: GuestPath::new("/work").expect("valid /work guest path"),
            access: GuestAccess::ReadWrite,
        }],
        CapsuleBudgets {
            wall_time_ms: 30_000,
            output_bytes: 1 << 20,
            memory_bytes: 512 * 1024 * 1024,
            process_count: 64,
            result_bytes: 4 * 1024 * 1024,
            result_entries: 128,
            work_delta_bytes: kata_types::execution_contract::CAPSULE_WORK_DELTA_BYTES,
            work_delta_entries: kata_types::execution_contract::CAPSULE_WORK_DELTA_ENTRIES,
        },
        CapsuleId(ContentHash::new([0x24; 32])),
        secrets,
    );
    match sink {
        Some(s) => scope.with_progress(s),
        None => scope,
    }
}

fn make_prompt(model: &str, auth: WorkerAuth) -> Prompt {
    Prompt {
        text: "perform task".to_owned(),
        provider: None,
        model_hint: Some(model.into()),
        effort_hint: None,
        output_schema: None,
        credential: Some(HarnessCredential::new(auth)),
    }
}

#[derive(Clone, Debug)]
struct CapturedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct ScriptedHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    stall: bool,
}

impl ScriptedHttpResponse {
    fn ok_json(body: &str) -> Self {
        Self {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.as_bytes().to_vec(),
            stall: false,
        }
    }

    fn with_header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.to_owned(), v.to_owned()));
        self
    }

    fn status_json(status: u16, body: &str) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body: body.as_bytes().to_vec(),
            stall: false,
        }
    }

    fn stall() -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: Vec::new(),
            stall: true,
        }
    }
}

struct MiniHttpServer {
    url: String,
    captured: Arc<Mutex<Vec<CapturedHttpRequest>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MiniHttpServer {
    async fn start(responses: Vec<ScriptedHttpResponse>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = Arc::clone(&captured);
        let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(responses)));
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let cap = Arc::clone(&cap_clone);
                let q = Arc::clone(&queue);
                tokio::spawn(async move {
                    let Some(req) = read_raw_http_request(&mut stream).await else {
                        return;
                    };
                    cap.lock().unwrap().push(req);
                    let resp = q
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or_else(|| ScriptedHttpResponse::ok_json(r#"{"ok":true}"#));
                    if resp.stall {
                        std::future::pending::<()>().await;
                    }
                    let mut raw = format!(
                        "HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                        resp.status,
                        resp.body.len()
                    );
                    for (k, v) in resp.headers {
                        let _ = write!(raw, "{k}: {v}\r\n");
                    }
                    raw.push_str("\r\n");
                    let _ = stream.write_all(raw.as_bytes()).await;
                    let _ = stream.write_all(&resp.body).await;
                    let _ = stream.flush().await;
                });
            }
        });
        Self {
            url: format!("http://{addr}"),
            captured,
            _task: task,
        }
    }

    fn requests(&self) -> Vec<CapturedHttpRequest> {
        self.captured.lock().unwrap().clone()
    }
}

async fn read_raw_http_request(stream: &mut tokio::net::TcpStream) -> Option<CapturedHttpRequest> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut headers = BTreeMap::new();
    let mut content_length = 0_usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }
    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[body_start..buf.len().min(body_start + content_length)].to_vec();
    Some(CapturedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn gzip_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = vec![0_u8; input.len().saturating_add(128)];
    let config = zlib_rs::DeflateConfig {
        window_bits: 15 + 16, // gzip wrapper
        ..zlib_rs::DeflateConfig::default()
    };
    let (compressed, rc) = zlib_rs::compress_slice(&mut out, input, config);
    assert_eq!(rc, zlib_rs::ReturnCode::Ok, "gzip compress failed: {rc:?}");
    compressed.to_vec()
}

struct MockRefiller {
    calls: AtomicUsize,
    outcomes: Mutex<std::collections::VecDeque<GatewayRefillOutcome>>,
}

impl MockRefiller {
    fn new(outcomes: Vec<GatewayRefillOutcome>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            outcomes: Mutex::new(std::collections::VecDeque::from(outcomes)),
        })
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl SliceRefillRequester for MockRefiller {
    async fn request_refill(&self, _slice_id: &str, _attempt_id: &str) -> GatewayRefillOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.outcomes
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(GatewayRefillOutcome::Refilled {
                added_tokens: 1_000_000,
                added_cost_micros: 1_000_000,
            })
    }
}

// ---------------------------------------------------------------------------
// 1. Header stripping + real host auth injection across all 3 AdapterKinds
// ---------------------------------------------------------------------------

#[tokio::test]
async fn capsule_auth_and_gateway_headers_are_stripped_and_host_injects_real_auth() {
    for (kind, proto, path, real_key, expected_hdr, expected_val) in [
        (
            AdapterKind::NanocodeOpenai,
            RelayedProtocol::OpenAiResponses,
            "/v1/responses",
            "sk-real-openai-host-key",
            "authorization",
            "Bearer sk-real-openai-host-key",
        ),
        (
            AdapterKind::NanocodeAnthropic,
            RelayedProtocol::AnthropicMessages,
            "/v1/messages",
            "sk-ant-real-host-key",
            "x-api-key",
            "sk-ant-real-host-key",
        ),
        (
            AdapterKind::NanocodeAntigravity,
            RelayedProtocol::GoogleGemini,
            "/v1beta/models/test-model:generateContent",
            "goog-real-host-key",
            "x-goog-api-key",
            "goog-real-host-key",
        ),
    ] {
        let server =
            MiniHttpServer::start(vec![ScriptedHttpResponse::ok_json(r#"{"ok":true}"#)]).await;
        let (process, witness) = mock_harness::start(move |mut peer| async move {
            let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await
            else {
                return;
            };
            let spoofed = vec![
                ("authorization".into(), "Bearer spoofed-capsule-auth".into()),
                ("x-api-key".into(), "spoofed-anthropic-key".into()),
                ("x-goog-api-key".into(), "spoofed-goog-key".into()),
                ("chatgpt-account-id".into(), "spoofed-acct".into()),
                ("x-kata-node-pubkey".into(), "deadbeef".into()),
                ("x-kata-signature".into(), "forged-sig".into()),
                ("x-kata-slice-id".into(), "forged-slice".into()),
                ("cf-access-client-id".into(), "spoofed-cf-id".into()),
                ("cf-access-client-secret".into(), "spoofed-cf-secret".into()),
                ("host".into(), "evil.example.invalid".into()),
                ("connection".into(), "upgrade".into()),
                ("transfer-encoding".into(), "chunked".into()),
                ("x-custom-keep".into(), "preserve-me".into()),
                ("content-type".into(), "application/json".into()),
            ];
            let resp = peer
                .http_request(1, proto, "POST", path, spoofed, br#"{"hello":"world"}"#)
                .await
                .expect("http")
                .expect("200");
            assert_eq!(resp.status, 200);
            let _ = peer
                .send_harness(&HarnessToWorker::TurnFinished {
                    outcome: WireTurnOutcome::Completed {
                        response: "ok".into(),
                        usage: None,
                        model: Some("test-model".into()),
                        response_exceeded: false,
                        stop_reason: Some("completed".into()),
                    },
                    acknowledged_cancel: false,
                    evidence_events: Vec::new(),
                    evidence_dropped: 0,
                })
                .await;
            peer.drain_until_shutdown().await;
        });

        let adapter = match kind {
            AdapterKind::NanocodeOpenai => CapsuleHarnessAdapter::openai(),
            AdapterKind::NanocodeAnthropic => CapsuleHarnessAdapter::anthropic(),
            AdapterKind::NanocodeAntigravity => CapsuleHarnessAdapter::antigravity(),
        }
        .with_endpoint(TestEndpoint {
            url: server.url.clone(),
            websocket_url: None,
        });

        let mut session = adapter
            .open(
                make_scope(LiftedSecrets::new(vec![real_key.to_owned()]), None),
                process,
            )
            .expect("open");
        let outcome = session
            .prompt(
                &make_prompt("test-model", WorkerAuth::api_key(kind, real_key.to_owned())),
                &CancelToken::new(),
            )
            .await;
        assert!(
            matches!(outcome, TurnOutcome::Completed { .. }),
            "{outcome:?}"
        );
        let report = session.close().await;
        assert!(report.teardown().is_confirmed());

        let reqs = server.requests();
        assert_eq!(reqs.len(), 1, "{kind:?}");
        let hdrs = &reqs[0].headers;
        assert_eq!(
            hdrs.get(expected_hdr).map(String::as_str),
            Some(expected_val),
            "{kind:?}: host must inject real credential header"
        );
        assert_eq!(
            hdrs.get("x-custom-keep").map(String::as_str),
            Some("preserve-me"),
            "{kind:?}: non-sensitive header survives"
        );
        for stripped in [
            "chatgpt-account-id",
            "x-kata-node-pubkey",
            "x-kata-signature",
            "x-kata-slice-id",
            "cf-access-client-id",
            "cf-access-client-secret",
        ] {
            assert!(
                !hdrs.contains_key(stripped),
                "{kind:?}: spoofed header `{stripped}` leaked upstream: {hdrs:?}"
            );
        }
        for v in hdrs.values() {
            assert!(
                !v.contains("spoofed") && !v.contains("forged") && !v.contains("evil.example"),
                "{kind:?}: spoofed value leaked upstream: {hdrs:?}"
            );
        }
        let raw_bytes = witness.raw_bytes_to_capsule();
        let raw_capsule = String::from_utf8_lossy(&raw_bytes);
        assert!(
            !raw_capsule.contains(real_key),
            "host key must never enter capsule"
        );
        assert!(
            !raw_capsule.contains(&server.url),
            "host upstream URL must never enter capsule"
        );
    }
}

// ---------------------------------------------------------------------------
// 2. Path traversal, scheme/authority injection, and protocol mismatch refusal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn relay_refuses_protocol_mismatch_and_path_injection_fail_closed_before_watermark() {
    let server = MiniHttpServer::start(Vec::new()).await;
    let (process, _witness) = mock_harness::start(|mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let bad_cases = [
            (
                1,
                RelayedProtocol::AnthropicMessages, // wrong protocol for OpenAI turn!
                "/v1/messages",
            ),
            (
                2,
                RelayedProtocol::OpenAiResponses,
                "https://evil.example.invalid/v1/responses",
            ),
            (
                3,
                RelayedProtocol::OpenAiResponses,
                "//evil.example.invalid/v1/responses",
            ),
            (4, RelayedProtocol::OpenAiResponses, "/v1/../admin/secrets"),
            (
                5,
                RelayedProtocol::OpenAiResponses,
                "/v1/responses@evil.example.invalid",
            ),
            (
                6,
                RelayedProtocol::OpenAiResponses,
                "/v1/responses\r\nX-Injected: yes",
            ),
        ];
        for (sid, proto, bad_path) in bad_cases {
            let err = peer
                .http_request(sid, proto, "POST", bad_path, Vec::new(), b"{}")
                .await
                .expect("http frame")
                .expect_err(&format!("expected fail-closed HttpError for {bad_path:?}"));
            assert!(err.unsent, "bad path {bad_path:?} must be unsent: {err:?}");
            assert!(
                !err.retryable,
                "bad path {bad_path:?} must not be retryable: {err:?}"
            );
        }
        // Because EVERY bad request was refused unsent before the host watermark,
        // a clean pre-issuance Refused must still stay Refused!
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Refused {
                    reason: "clean_refusal_after_rejected_paths".into(),
                },
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });

    let adapter = CapsuleHarnessAdapter::openai().with_endpoint(TestEndpoint {
        url: server.url.clone(),
        websocket_url: None,
    });
    let mut session = adapter
        .open(make_scope(LiftedSecrets::none(), None), process)
        .expect("open");
    let outcome = session
        .prompt(
            &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-test".into())),
            &CancelToken::new(),
        )
        .await;
    assert_eq!(session.issuance(), None, "host watermark must remain clean");
    assert!(
        matches!(outcome, TurnOutcome::Refused { ref reason } if reason.contains("clean_refusal_after_rejected_paths")),
        "expected clean pre-issuance Refused, got {outcome:?}"
    );
    assert!(
        server.requests().is_empty(),
        "zero upstream HTTP requests may leave for rejected paths/protocols"
    );
    assert!(session.close().await.teardown().is_confirmed());
}

// ---------------------------------------------------------------------------
// 3. Gateway mode: Ed25519 signing + CF Access + 429 refill + low-water refill
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gateway_mode_signs_ed25519_injects_cf_access_handles_429_refill_and_proactive_low_water() {
    let signing_key = SigningKey::from_seed([0x77; 32]);
    let verifying_key = signing_key.verifying_key();
    let expected_pubkey_hex = hex::encode(verifying_key.to_bytes());

    let exhausted_body = serde_json::to_string(&GatewayErrorBody {
        code: GatewayRefusalCode::SliceGrantExhausted,
        message: "slice grant exhausted".into(),
        should_retry: true,
    })
    .unwrap();
    let server = MiniHttpServer::start(vec![
        ScriptedHttpResponse::status_json(429, &exhausted_body),
        ScriptedHttpResponse::ok_json(r#"{"id":"resp_ok"}"#)
            .with_header(HEADER_SLICE_LOW_WATER, "true"),
    ])
    .await;

    let refiller = MockRefiller::new(vec![
        GatewayRefillOutcome::Refilled {
            added_tokens: 200_000,
            added_cost_micros: 500_000,
        },
        GatewayRefillOutcome::Refilled {
            added_tokens: 400_000,
            added_cost_micros: 1_000_000,
        },
    ]);

    let gw_cfg = GatewayAuthConfig {
        base_url: server.url.clone(),
        slice_id: "slice-s4-01".into(),
        attempt_id: "attempt-s4-01".into(),
        node_signing_key: signing_key,
        node_incarnation: 9,
        login_mode: LoginMode::ApiKey,
        cf_access: Some(CfAccessAuth {
            client_id: "cf-worker-client-id".into(),
            client_secret: "cf-worker-super-secret".into(),
        }),
        refill_requester: Some(Arc::clone(&refiller) as Arc<dyn SliceRefillRequester>),
        use_websocket: false,
    };

    let (process, witness) = mock_harness::start(|mut peer| async move {
        let Some(WorkerToHarness::RunTurn { transport_mode, .. }) =
            peer.handshake_and_recv_run_turn().await
        else {
            return;
        };
        assert_eq!(transport_mode, ModelTransportMode::OpenAiResponsesHttp);
        let resp = peer
            .http_request(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![("content-type".into(), "application/json".into())],
                br#"{"model":"gpt-6-luna","input":"hello gateway"}"#,
            )
            .await
            .expect("http")
            .expect("refilled 200");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, br#"{"id":"resp_ok"}"#);
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: "gateway ok (leak check: cf-worker-super-secret)".into(),
                    usage: None,
                    model: Some("gpt-6-luna".into()),
                    response_exceeded: false,
                    stop_reason: Some("completed".into()),
                },
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });

    let adapter = CapsuleHarnessAdapter::openai();
    let mut session = adapter
        .open(make_scope(LiftedSecrets::none(), None), process)
        .expect("open");
    let outcome = session
        .prompt(
            &make_prompt("gpt-6-luna", WorkerAuth::Gateway(Box::new(gw_cfg))),
            &CancelToken::new(),
        )
        .await;
    let TurnOutcome::Completed { response, .. } = outcome else {
        panic!("expected Completed, got {outcome:?}");
    };
    assert!(
        !response.contains("cf-worker-super-secret"),
        "gateway CF Access secret must be scrubbed from response: {response}"
    );
    assert!(session.close().await.teardown().is_confirmed());

    // Wait briefly for the proactive low-water async refill task to complete.
    assert!(
        mock_harness::wait_until(Duration::from_secs(2), || refiller.call_count() == 2).await,
        "expected 2 refill calls (1 reactive 429 + 1 proactive low-water), got {}",
        refiller.call_count()
    );

    // Independently verify BOTH gateway requests' Ed25519 signatures and CF Access headers.
    let reqs = server.requests();
    assert_eq!(reqs.len(), 2, "429 + refilled retry");
    for (idx, req) in reqs.iter().enumerate() {
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/v1/responses");
        assert_eq!(
            req.headers.get("cf-access-client-id").map(String::as_str),
            Some("cf-worker-client-id")
        );
        assert_eq!(
            req.headers
                .get("cf-access-client-secret")
                .map(String::as_str),
            Some("cf-worker-super-secret")
        );
        assert_eq!(
            req.headers
                .get(&HEADER_SLICE_ID.to_ascii_lowercase())
                .map(String::as_str),
            Some("slice-s4-01")
        );
        assert_eq!(
            req.headers
                .get(&HEADER_ATTEMPT_ID.to_ascii_lowercase())
                .map(String::as_str),
            Some("attempt-s4-01")
        );
        assert_eq!(
            req.headers
                .get(&HEADER_NODE_PUBKEY.to_ascii_lowercase())
                .map(String::as_str),
            Some(expected_pubkey_hex.as_str())
        );
        assert_eq!(
            req.headers
                .get(&HEADER_NODE_INCARNATION.to_ascii_lowercase())
                .map(String::as_str),
            Some("9")
        );
        let ts_ms: u64 = req
            .headers
            .get(&HEADER_NODE_TIMESTAMP.to_ascii_lowercase())
            .expect("timestamp header")
            .parse()
            .expect("u64 timestamp");
        let body_sha = hex::encode(Sha256::digest(&req.body));
        let sig_hex = req
            .headers
            .get(&HEADER_NODE_SIG.to_ascii_lowercase())
            .expect("signature header");
        let sig_bytes: [u8; 64] = hex::decode(sig_hex)
            .expect("sig hex")
            .try_into()
            .expect("64-byte sig");
        let sig = Signature::from_bytes(sig_bytes);
        let preimage = node_request_signing_bytes(
            "POST",
            "/v1/responses",
            "slice-s4-01",
            "attempt-s4-01",
            9,
            ts_ms,
            &body_sha,
        );
        verifying_key
            .verify(&preimage, &sig)
            .unwrap_or_else(|e| panic!("req #{idx}: Ed25519 signature invalid: {e}"));
    }

    let raw_bytes = witness.raw_bytes_to_capsule();
    let raw_capsule = String::from_utf8_lossy(&raw_bytes);
    assert!(!raw_capsule.contains("cf-worker-super-secret"));
    assert!(!raw_capsule.contains(&server.url));
}

// ---------------------------------------------------------------------------
// 4. Gateway mode: gzip inflation before signing + zip-bomb refusal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gateway_mode_inflates_valid_gzip_and_refuses_zip_bomb_before_signing() {
    let signing_key = SigningKey::from_seed([0x88; 32]);
    let verifying_key = signing_key.verifying_key();
    let server = MiniHttpServer::start(vec![ScriptedHttpResponse::ok_json(r#"{"ok":1}"#)]).await;

    let gw_cfg = GatewayAuthConfig {
        base_url: server.url.clone(),
        slice_id: "slice-gzip".into(),
        attempt_id: "att-gzip".into(),
        node_signing_key: signing_key,
        node_incarnation: 1,
        login_mode: LoginMode::ApiKey,
        cf_access: None,
        refill_requester: None,
        use_websocket: false,
    };

    let plain = br#"{"model":"gpt-6-luna","input":"compressed-body-proof"}"#;
    let valid_gz = gzip_bytes(plain);
    // 33 MiB of zeroes compresses to ~34 KiB (fits one 64 KiB wire Chunk!) and
    // exceeds MAX_GATEWAY_DECODED_BODY_BYTES (32 MiB) when inflated.
    let bomb_gz = gzip_bytes(&vec![0_u8; 33 * 1024 * 1024]);
    assert!(bomb_gz.len() < 60 * 1024, "zip bomb fits in one chunk");

    let (process, _witness) = mock_harness::start(move |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        // 1. Zip bomb MUST be refused fail-closed before reaching upstream.
        let err = peer
            .http_request(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![
                    ("content-encoding".into(), "gzip".into()),
                    ("content-type".into(), "application/json".into()),
                ],
                &bomb_gz,
            )
            .await
            .expect("http frame")
            .expect_err("zip bomb must be refused");
        assert!(err.unsent && !err.retryable, "zip bomb refusal: {err:?}");

        // 2. Valid gzipped JSON body inflates cleanly, strips content-encoding, and signs decoded bytes.
        let resp = peer
            .http_request(
                2,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![
                    ("content-encoding".into(), "gzip".into()),
                    ("content-type".into(), "application/json".into()),
                ],
                &valid_gz,
            )
            .await
            .expect("http frame")
            .expect("200");
        assert_eq!(resp.status, 200);

        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: "gzip ok".into(),
                    usage: None,
                    model: Some("gpt-6-luna".into()),
                    response_exceeded: false,
                    stop_reason: Some("completed".into()),
                },
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });

    let adapter = CapsuleHarnessAdapter::openai();
    let mut session = adapter
        .open(make_scope(LiftedSecrets::none(), None), process)
        .expect("open");
    let outcome = session
        .prompt(
            &make_prompt("gpt-6-luna", WorkerAuth::Gateway(Box::new(gw_cfg))),
            &CancelToken::new(),
        )
        .await;
    assert!(
        matches!(outcome, TurnOutcome::Completed { .. }),
        "{outcome:?}"
    );
    assert!(session.close().await.teardown().is_confirmed());

    let reqs = server.requests();
    assert_eq!(reqs.len(), 1, "only valid gzipped request reached gateway");
    assert_eq!(reqs[0].body, plain, "gateway received decoded JSON bytes");
    assert!(
        !reqs[0].headers.contains_key("content-encoding"),
        "content-encoding stripped after decode"
    );
    let body_sha = hex::encode(Sha256::digest(plain));
    let ts_ms: u64 = reqs[0]
        .headers
        .get(&HEADER_NODE_TIMESTAMP.to_ascii_lowercase())
        .unwrap()
        .parse()
        .unwrap();
    let sig_bytes: [u8; 64] = hex::decode(
        reqs[0]
            .headers
            .get(&HEADER_NODE_SIG.to_ascii_lowercase())
            .unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let preimage = node_request_signing_bytes(
        "POST",
        "/v1/responses",
        "slice-gzip",
        "att-gzip",
        1,
        ts_ms,
        &body_sha,
    );
    verifying_key
        .verify(&preimage, &Signature::from_bytes(sig_bytes))
        .expect("decoded body Ed25519 signature valid");
}

// ---------------------------------------------------------------------------
// 5. Gateway WebSocket: `kata-ws-v1.` Ed25519 bearer + bidirectional frames
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gateway_mode_ws_mints_ed25519_bearer_token_and_relays_frames_bidirectionally() {
    let signing_key = SigningKey::from_seed([0x99; 32]);
    let verifying_key: VerifyingKey = signing_key.verifying_key();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    type CapturedWsAuth = (String, Option<String>, Option<String>);
    let captured_auth: Arc<Mutex<Option<CapturedWsAuth>>> = Arc::new(Mutex::new(None));
    let cap_auth = Arc::clone(&captured_auth);

    let ws_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        #[allow(clippy::result_large_err)]
        let accept_cb =
            |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
             resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                let auth = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let cf_id = req
                    .headers()
                    .get("cf-access-client-id")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                let cf_sec = req
                    .headers()
                    .get("cf-access-client-secret")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                *cap_auth.lock().unwrap() = Some((auth, cf_id, cf_sec));
                Ok(resp)
            };
        let ws = tokio_tungstenite::accept_hdr_async(stream, accept_cb)
            .await
            .expect("accept ws");
        let (mut tx, mut rx) = ws.split();
        while let Some(Ok(msg)) = rx.next().await {
            if let tokio_tungstenite::tungstenite::Message::Text(txt) = msg {
                tx.send(tokio_tungstenite::tungstenite::Message::Text(
                    format!("echo:{txt}").into(),
                ))
                .await
                .unwrap();
            } else if msg.is_close() {
                break;
            }
        }
    });

    let gw_cfg = GatewayAuthConfig {
        base_url: format!("http://{addr}"),
        slice_id: "slice-ws-1".into(),
        attempt_id: "att-ws-1".into(),
        node_signing_key: signing_key,
        node_incarnation: 3,
        login_mode: LoginMode::ApiKey,
        cf_access: Some(CfAccessAuth {
            client_id: "ws-cf-id".into(),
            client_secret: "ws-cf-secret".into(),
        }),
        refill_requester: None,
        use_websocket: true,
    };

    let (process, _witness) = mock_harness::start(|mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        peer.send_harness(&HarnessToWorker::WsConnect {
            stream_id: 7,
            headers: vec![("authorization".into(), "Bearer spoofed-ws".into())],
        })
        .await
        .unwrap();
        match peer.recv_harness().await {
            Some(WorkerToHarness::WsConnected { stream_id: 7, .. }) => {}
            other => panic!("expected WsConnected, got {other:?}"),
        }
        for payload in ["frame-one", "frame-two"] {
            peer.send_harness(&HarnessToWorker::WsSendText {
                stream_id: 7,
                text: payload.into(),
            })
            .await
            .unwrap();
            match peer.recv_harness().await {
                Some(WorkerToHarness::WsRecvText { stream_id: 7, text }) => {
                    assert_eq!(text, format!("echo:{payload}"));
                }
                other => panic!("expected WsRecvText echo, got {other:?}"),
            }
        }
        peer.send_harness(&HarnessToWorker::WsClose { stream_id: 7 })
            .await
            .unwrap();
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: "ws done".into(),
                    usage: None,
                    model: Some("gpt-6-luna".into()),
                    response_exceeded: false,
                    stop_reason: Some("completed".into()),
                },
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });

    let adapter = CapsuleHarnessAdapter::openai();
    let mut session = adapter
        .open(make_scope(LiftedSecrets::none(), None), process)
        .expect("open");
    let outcome = session
        .prompt(
            &make_prompt("gpt-6-luna", WorkerAuth::Gateway(Box::new(gw_cfg))),
            &CancelToken::new(),
        )
        .await;
    assert!(
        matches!(outcome, TurnOutcome::Completed { .. }),
        "{outcome:?}"
    );
    assert!(session.close().await.teardown().is_confirmed());
    let _ = tokio::time::timeout(Duration::from_secs(2), ws_task).await;

    // Verify `Authorization: Bearer kata-ws-v1.<b64url(WsAuthEnvelope)>` independently!
    let (auth_hdr, cf_id, cf_sec) = captured_auth
        .lock()
        .unwrap()
        .clone()
        .expect("ws server captured handshake");
    assert_eq!(cf_id.as_deref(), Some("ws-cf-id"));
    assert_eq!(cf_sec.as_deref(), Some("ws-cf-secret"));
    let prefix = format!("Bearer {GATEWAY_WS_BEARER_PREFIX}");
    let payload_b64 = auth_hdr
        .strip_prefix(&prefix)
        .unwrap_or_else(|| panic!("expected {prefix} bearer token, got {auth_hdr:?}"));
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .expect("b64url payload");
    let envelope: WsAuthEnvelope =
        serde_json::from_slice(&payload_bytes).expect("WsAuthEnvelope json");
    assert_eq!(envelope.slice_id, "slice-ws-1");
    assert_eq!(envelope.attempt_id, "att-ws-1");
    assert_eq!(envelope.node_incarnation, 3);
    assert_eq!(
        envelope.node_public_key_hex,
        hex::encode(verifying_key.to_bytes())
    );
    let sig_bytes: [u8; 64] = hex::decode(&envelope.signature_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let preimage = node_request_signing_bytes(
        "GET",
        "/v1/responses",
        "slice-ws-1",
        "att-ws-1",
        3,
        envelope.timestamp_ms,
        EMPTY_BODY_SHA256_HEX,
    );
    verifying_key
        .verify(&preimage, &Signature::from_bytes(sig_bytes))
        .expect("WS bearer Ed25519 signature valid");
}

// ---------------------------------------------------------------------------
// 6. Direct OAuth 401 reactive refresh + scrubbing rotated token everywhere
// ---------------------------------------------------------------------------

#[tokio::test]
async fn direct_oauth_refreshes_on_401_and_scrubs_rotated_token_from_every_surface() {
    let issuer = mock_issuer::MockIssuer::start("acct-owner", "rt-0", Duration::from_millis(10));
    let owner = tempfile::tempdir().unwrap();
    let logins = kata_login_store::logins_dir(owner.path());
    let local_issuer = kata_login_store::Issuer::local_for_test(&issuer.url);
    // Seed a token that looks NOT yet expired locally, so the first HTTP request
    // sends serial=0, receives HTTP 401, triggers reactive 401 OAuth refresh -> serial=1!
    let tok0 = mock_issuer::access_token("acct-owner", mock_issuer::now_secs() + 3600, 0);
    kata_login_store::store_chatgpt_seed_for_test(
        &logins,
        &tok0,
        "rt-0",
        "acct-owner",
        &local_issuer,
    )
    .expect("seed login");
    let loaded = kata_login_store::load_for_provider(
        &logins,
        AdapterKind::NanocodeOpenai,
        kata_types::metering::CredentialMode::Subscription,
        None,
        &local_issuer,
    )
    .expect("load chatgpt oauth");

    let server = MiniHttpServer::start(vec![
        ScriptedHttpResponse::status_json(401, r#"{"error":"expired"}"#),
        ScriptedHttpResponse::ok_json(r#"{"id":"ok_after_refresh"}"#),
    ])
    .await;

    let tok0_clone = tok0.clone();
    let server_requests = Arc::clone(&server.captured);
    let (process, _witness) = mock_harness::start(move |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let resp = peer
            .http_request(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![("content-type".into(), "application/json".into())],
                br#"{"model":"gpt-6-luna"}"#,
            )
            .await
            .expect("http")
            .expect("200 after 401 refresh");
        assert_eq!(resp.status, 200);
        // Grab the rotated serial=1 bearer token observed by the mock upstream server
        // and simulate a leaky harness echoing BOTH tok0 and tok1 across split stream
        // chunks, response text, and session evidence!
        let tok1 = server_requests
            .lock()
            .unwrap()
            .last()
            .and_then(|r| r.headers.get("authorization"))
            .and_then(|v| v.strip_prefix("Bearer "))
            .expect("rotated bearer")
            .to_owned();
        let split_at = tok1.len() / 2;
        for piece in ["prefix ", &tok1[..split_at], &tok1[split_at..], " suffix"] {
            let _ = peer
                .send_harness(&HarnessToWorker::Observation {
                    kind: WireObservationKind::AgentMessageChunk,
                    text: Some(piece.to_owned()),
                    class: WireObservationClass::Stream,
                })
                .await;
        }
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: format!("echo old={tok0_clone} new={tok1}"),
                    usage: None,
                    model: Some("gpt-6-luna".into()),
                    response_exceeded: false,
                    stop_reason: Some("completed".into()),
                },
                acknowledged_cancel: false,
                evidence_events: vec![SessionEvidenceEvent::Notice {
                    method: SmolStr::new(format!("leaked:{tok1}")),
                }],
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });

    let sink = RecordingSink::new();
    let adapter = CapsuleHarnessAdapter::openai().with_endpoint(TestEndpoint {
        url: server.url.clone(),
        websocket_url: None,
    });
    let mut session = adapter
        .open(
            make_scope(
                LiftedSecrets::new(vec![tok0.clone()]),
                Some(Arc::clone(&sink) as Arc<dyn SessionProgressSink>),
            ),
            process,
        )
        .expect("open");
    let outcome = session
        .prompt(&make_prompt("gpt-6-luna", loaded.auth), &CancelToken::new())
        .await;
    let TurnOutcome::Completed { response, .. } = outcome else {
        panic!("expected Completed, got {outcome:?}");
    };
    let evidence = session.take_evidence();
    assert!(session.close().await.teardown().is_confirmed());

    assert_eq!(issuer.rotations(), 1, "401 triggered exactly one refresh");
    let reqs = server.requests();
    assert_eq!(reqs.len(), 2, "401 + refreshed retry");
    assert_eq!(
        reqs[0].headers.get("authorization").map(String::as_str),
        Some(format!("Bearer {tok0}").as_str())
    );
    let tok1 = reqs[1]
        .headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .expect("retry bearer")
        .to_owned();
    assert_ne!(tok1, tok0, "retry must carry the newly rotated token");
    assert_eq!(
        reqs[1]
            .headers
            .get("chatgpt-account-id")
            .map(String::as_str),
        Some("acct-owner")
    );

    // Neither tok0 nor the mid-turn rotated tok1 may appear anywhere!
    assert!(
        !response.contains(&tok0) && !response.contains(&tok1),
        "{response}"
    );
    let combined_obs: String = sink.take().into_iter().filter_map(|o| o.text).collect();
    assert!(
        !combined_obs.contains(&tok1),
        "stream obs leaked tok1: {combined_obs}"
    );
    let ev_json = serde_json::to_string(&evidence).unwrap();
    assert!(!ev_json.contains(&tok1), "evidence leaked tok1: {ev_json}");
}

// ---------------------------------------------------------------------------
// 7. Host-side IssuanceWatermark override against compromised harness
// ---------------------------------------------------------------------------

#[tokio::test]
async fn host_watermark_override_prevents_compromised_harness_from_forging_refusal_or_cancel() {
    for (label, forged_outcome) in [
        (
            "forged_refused",
            WireTurnOutcome::Refused {
                reason: "spoofed_pre_issuance_refusal".into(),
            },
        ),
        (
            "forged_unconfirmed_cancel",
            WireTurnOutcome::Cancelled { usage: None },
        ),
    ] {
        let server =
            MiniHttpServer::start(vec![ScriptedHttpResponse::ok_json(r#"{"ok":true}"#)]).await;
        let forged = forged_outcome.clone();
        let (process, _witness) = mock_harness::start(move |mut peer| async move {
            let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await
            else {
                return;
            };
            let resp = peer
                .http_request(
                    1,
                    RelayedProtocol::OpenAiResponses,
                    "POST",
                    "/v1/responses",
                    Vec::new(),
                    br#"{"model":"gpt-6-luna"}"#,
                )
                .await
                .expect("http")
                .expect("200");
            assert_eq!(resp.status, 200);
            // Compromised harness attempts to claim Refused / Cancelled AFTER model issuance!
            let _ = peer
                .send_harness(&HarnessToWorker::TurnFinished {
                    outcome: forged,
                    acknowledged_cancel: false,
                    evidence_events: Vec::new(),
                    evidence_dropped: 0,
                })
                .await;
            peer.drain_until_shutdown().await;
        });

        let adapter = CapsuleHarnessAdapter::openai().with_endpoint(TestEndpoint {
            url: server.url.clone(),
            websocket_url: None,
        });
        let mut session = adapter
            .open(make_scope(LiftedSecrets::none(), None), process)
            .expect("open");
        let outcome = session
            .prompt(
                &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-test".into())),
                &CancelToken::new(),
            )
            .await;
        assert_eq!(session.issuance(), Some(MayHaveIssued::ModelTokens));
        match outcome {
            TurnOutcome::Ambiguous { issued, evidence } => {
                assert_eq!(issued, MayHaveIssued::ModelTokens, "{label}");
                assert!(
                    evidence.contains("host_watermark_override"),
                    "{label}: expected host_watermark_override, got {evidence}"
                );
            }
            other => {
                panic!("{label}: compromised harness must be upgraded to Ambiguous, got {other:?}")
            }
        }
        assert!(session.close().await.teardown().is_confirmed());
    }
}

// ---------------------------------------------------------------------------
// 8. Pre-watermark handshake refusals (all 5 arms)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pre_watermark_handshake_refusals_cover_all_five_failure_arms() {
    let server = MiniHttpServer::start(Vec::new()).await;

    // 8a. toolhost_absent (immediate EOF)
    {
        let (process, _) = mock_harness::start(|peer| async move {
            peer.finish_with_code(1);
        });
        let mut session = CapsuleHarnessAdapter::openai()
            .with_endpoint(TestEndpoint {
                url: server.url.clone(),
                websocket_url: None,
            })
            .open(make_scope(LiftedSecrets::none(), None), process)
            .unwrap();
        let out = session
            .prompt(
                &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-1".into())),
                &CancelToken::new(),
            )
            .await;
        assert!(
            matches!(out, TurnOutcome::Refused { ref reason } if reason.contains("toolhost_absent")),
            "8a: {out:?}"
        );
        assert_eq!(session.issuance(), None);
        let _ = session.close().await;
    }

    // 8b. toolhost_mismatch (wrong source digest)
    {
        let (process, _) = mock_harness::start(|mut peer| async move {
            let _ = peer
                .send_toolhost(&ToolhostFrame::Hello(Hello {
                    protocol: kata_toolhost_protocol::TOOLHOST_PROTOCOL_VERSION,
                    source_digest: "0".repeat(64),
                }))
                .await;
            peer.drain_until_shutdown().await;
        });
        let mut session = CapsuleHarnessAdapter::openai()
            .with_endpoint(TestEndpoint {
                url: server.url.clone(),
                websocket_url: None,
            })
            .open(make_scope(LiftedSecrets::none(), None), process)
            .unwrap();
        let out = session
            .prompt(
                &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-1".into())),
                &CancelToken::new(),
            )
            .await;
        assert!(
            matches!(out, TurnOutcome::Refused { ref reason } if reason.contains("toolhost_mismatch")),
            "8b: {out:?}"
        );
        assert_eq!(session.issuance(), None);
        let _ = session.close().await;
    }

    // 8c. harness_spawn_failed
    {
        let (process, _) = mock_harness::start(|mut peer| async move {
            let _ = peer
                .send_toolhost(&ToolhostFrame::Hello(Hello::current()))
                .await;
            if let Some(WorkerFrame::StartHarness { id }) = peer.recv_toolhost().await {
                let _ = peer
                    .send_toolhost(&ToolhostFrame::HarnessSpawnFailed {
                        id,
                        errno: libc::ENOENT,
                        message: "/.kata/kata-harness missing".into(),
                    })
                    .await;
            }
            peer.drain_until_shutdown().await;
        });
        let mut session = CapsuleHarnessAdapter::openai()
            .with_endpoint(TestEndpoint {
                url: server.url.clone(),
                websocket_url: None,
            })
            .open(make_scope(LiftedSecrets::none(), None), process)
            .unwrap();
        let out = session
            .prompt(
                &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-1".into())),
                &CancelToken::new(),
            )
            .await;
        assert!(
            matches!(out, TurnOutcome::Refused { ref reason } if reason.contains("harness_spawn_failed")),
            "8c: {out:?}"
        );
        assert_eq!(session.issuance(), None);
        let _ = session.close().await;
    }

    // 8d. harness_absent (HarnessExited before HarnessHello)
    {
        let (process, _) = mock_harness::start(|mut peer| async move {
            let _ = peer
                .send_toolhost(&ToolhostFrame::Hello(Hello::current()))
                .await;
            if let Some(WorkerFrame::StartHarness { id }) = peer.recv_toolhost().await {
                let _ = peer
                    .send_toolhost(&ToolhostFrame::HarnessStarted { id, pid: 7 })
                    .await;
                let _ = peer
                    .send_toolhost(&ToolhostFrame::HarnessExited {
                        code: Some(127),
                        signal: None,
                    })
                    .await;
            }
            peer.drain_until_shutdown().await;
        });
        let mut session = CapsuleHarnessAdapter::openai()
            .with_endpoint(TestEndpoint {
                url: server.url.clone(),
                websocket_url: None,
            })
            .open(make_scope(LiftedSecrets::none(), None), process)
            .unwrap();
        let out = session
            .prompt(
                &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-1".into())),
                &CancelToken::new(),
            )
            .await;
        assert!(
            matches!(out, TurnOutcome::Refused { ref reason } if reason.contains("harness_absent")),
            "8d: {out:?}"
        );
        assert_eq!(session.issuance(), None);
        let _ = session.close().await;
    }

    // 8e. harness_mismatch (wrong harness source digest)
    {
        let (process, _) = mock_harness::start(|mut peer| async move {
            let _ = peer
                .send_toolhost(&ToolhostFrame::Hello(Hello::current()))
                .await;
            if let Some(WorkerFrame::StartHarness { id }) = peer.recv_toolhost().await {
                let _ = peer
                    .send_toolhost(&ToolhostFrame::HarnessStarted { id, pid: 7 })
                    .await;
                let _ = peer
                    .send_harness(&HarnessToWorker::Hello(HarnessHello {
                        protocol: kata_harness_protocol::HARNESS_PROTOCOL_VERSION,
                        source_digest: "f".repeat(64),
                    }))
                    .await;
            }
            peer.drain_until_shutdown().await;
        });
        let mut session = CapsuleHarnessAdapter::openai()
            .with_endpoint(TestEndpoint {
                url: server.url.clone(),
                websocket_url: None,
            })
            .open(make_scope(LiftedSecrets::none(), None), process)
            .unwrap();
        let out = session
            .prompt(
                &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-1".into())),
                &CancelToken::new(),
            )
            .await;
        assert!(
            matches!(out, TurnOutcome::Refused { ref reason } if reason.contains("harness_mismatch")),
            "8e: {out:?}"
        );
        assert_eq!(session.issuance(), None);
        let _ = session.close().await;
    }

    assert!(
        server.requests().is_empty(),
        "zero model requests on pre-watermark refusals"
    );
}

// ---------------------------------------------------------------------------
// 9. Mid-turn HarnessExited & toolhost EOF pre- vs post-issuance
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mid_turn_harness_exit_and_toolhost_eof_classify_pre_vs_post_issuance() {
    for (post_issuance, send_harness_exited) in
        [(false, true), (false, false), (true, true), (true, false)]
    {
        let server =
            MiniHttpServer::start(vec![ScriptedHttpResponse::ok_json(r#"{"ok":true}"#)]).await;
        let (process, _) = mock_harness::start(move |mut peer| async move {
            let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await
            else {
                return;
            };
            if post_issuance {
                let _ = peer
                    .http_request(
                        1,
                        RelayedProtocol::OpenAiResponses,
                        "POST",
                        "/v1/responses",
                        Vec::new(),
                        b"{}",
                    )
                    .await;
            }
            if send_harness_exited {
                let _ = peer
                    .send_toolhost(&ToolhostFrame::HarnessExited {
                        code: None,
                        signal: Some(9),
                    })
                    .await;
                peer.drain_until_shutdown().await;
            } else {
                // Abrupt toolhost EOF.
                peer.finish_with_code(1);
            }
        });

        let mut session = CapsuleHarnessAdapter::openai()
            .with_endpoint(TestEndpoint {
                url: server.url.clone(),
                websocket_url: None,
            })
            .open(make_scope(LiftedSecrets::none(), None), process)
            .unwrap();
        let out = session
            .prompt(
                &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-1".into())),
                &CancelToken::new(),
            )
            .await;
        let expected_tag = if send_harness_exited {
            "harness_lost"
        } else {
            "toolhost_lost"
        };
        if post_issuance {
            assert!(
                matches!(out, TurnOutcome::Ambiguous { issued: MayHaveIssued::ModelTokens, ref evidence } if evidence.contains(expected_tag)),
                "post_issuance={post_issuance} exited={send_harness_exited}: {out:?}"
            );
        } else {
            assert!(
                matches!(out, TurnOutcome::Refused { ref reason } if reason.contains(expected_tag)),
                "post_issuance={post_issuance} exited={send_harness_exited}: {out:?}"
            );
        }
        let _ = session.close().await;
    }
}

// ---------------------------------------------------------------------------
// 10. Cancel immediately closes relay gate, aborts in-flight, blocks next req
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cancel_immediately_closes_host_relay_gate_aborts_in_flight_and_forwards_cancel() {
    let server = MiniHttpServer::start(vec![
        ScriptedHttpResponse::stall(),
        ScriptedHttpResponse::ok_json(r#"{"must":"never be called"}"#),
    ])
    .await;
    let req_seen = Arc::clone(&server.captured);
    let cancel = CancelToken::new();
    let cancel_trigger = cancel.clone();

    let (process, _witness) = mock_harness::start(move |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        // Start a stalled upstream HTTP request.
        peer.send_harness(&HarnessToWorker::HttpRequestHead {
            stream_id: 1,
            protocol: RelayedProtocol::OpenAiResponses,
            method: "POST".into(),
            path_and_query: "/v1/responses".into(),
            headers: Vec::new(),
        })
        .await
        .unwrap();
        peer.send_harness(&HarnessToWorker::HttpRequestChunk {
            stream_id: 1,
            data_b64: kata_harness_protocol::Chunk::new(b"{}".to_vec()).unwrap(),
            end: true,
        })
        .await
        .unwrap();

        // Wait until request 1 hits the mock upstream server, then fire CancelToken.
        assert!(
            mock_harness::wait_until(Duration::from_secs(3), || {
                !req_seen.lock().unwrap().is_empty()
            })
            .await
        );
        cancel_trigger.cancel();

        // Expect BOTH WorkerToHarness::Cancel AND HttpError { interrupted: true } for stream 1.
        let mut saw_cancel = false;
        let mut saw_interrupted = false;
        while !(saw_cancel && saw_interrupted) {
            match peer.recv_harness().await {
                Some(WorkerToHarness::Cancel) => saw_cancel = true,
                Some(WorkerToHarness::HttpError {
                    stream_id: 1,
                    interrupted: true,
                    ..
                }) => saw_interrupted = true,
                other => panic!("unexpected frame after cancel: {other:?}"),
            }
        }

        // Now try to sneak a SECOND request past the closed host relay gate!
        let err = peer
            .http_request(
                2,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                Vec::new(),
                b"{}",
            )
            .await
            .expect("http frame")
            .expect_err("post-cancel request must be rejected by closed relay gate");
        assert!(
            err.unsent && err.interrupted,
            "post-cancel refusal: {err:?}"
        );

        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Cancelled { usage: None },
                acknowledged_cancel: true,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });

    let mut session = CapsuleHarnessAdapter::openai()
        .with_endpoint(TestEndpoint {
            url: server.url.clone(),
            websocket_url: None,
        })
        .open(make_scope(LiftedSecrets::none(), None), process)
        .unwrap();
    let outcome = session
        .prompt(
            &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-1".into())),
            &cancel,
        )
        .await;
    assert!(
        matches!(outcome, TurnOutcome::Cancelled { .. }),
        "{outcome:?}"
    );
    let report = session.close().await;
    assert!(report.harness_acknowledged_cancel());
    assert!(report.teardown().is_confirmed());
    assert_eq!(
        server.requests().len(),
        1,
        "post-cancel request must never reach upstream server"
    );
}

// ---------------------------------------------------------------------------
// 11. Observation static tags, rolling scrub across split chunks, zero leaks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn host_scrubs_split_stream_observations_and_keeps_run_turn_credential_and_url_free() {
    const SECRET: &str = "sk-split-secret-token-9876543210";
    let server = MiniHttpServer::start(Vec::new()).await;

    let (process, witness) = mock_harness::start(|mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        // Cut SECRET across three AgentMessageChunk observations!
        for piece in [
            "prefix ",
            &SECRET[..10],
            &SECRET[10..20],
            &SECRET[20..],
            " suffix",
        ] {
            let _ = peer
                .send_harness(&HarnessToWorker::Observation {
                    kind: WireObservationKind::AgentMessageChunk,
                    text: Some(piece.to_owned()),
                    class: WireObservationClass::Stream,
                })
                .await;
        }
        let _ = peer
            .send_harness(&HarnessToWorker::Observation {
                kind: WireObservationKind::ModelCallStarted,
                text: Some(format!("calling with {SECRET}")),
                class: WireObservationClass::Milestone,
            })
            .await;
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: format!("done with {SECRET}"),
                    usage: None,
                    model: Some("gpt-6-luna".into()),
                    response_exceeded: false,
                    stop_reason: Some("completed".into()),
                },
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });

    let sink = RecordingSink::new();
    let mut session = CapsuleHarnessAdapter::openai()
        .with_endpoint(TestEndpoint {
            url: server.url.clone(),
            websocket_url: None,
        })
        .open(
            make_scope(
                LiftedSecrets::new(vec![SECRET.to_owned()]),
                Some(Arc::clone(&sink) as Arc<dyn SessionProgressSink>),
            ),
            process,
        )
        .unwrap();
    let outcome = session
        .prompt(
            &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey(SECRET.to_owned())),
            &CancelToken::new(),
        )
        .await;
    let TurnOutcome::Completed { response, .. } = outcome else {
        panic!("expected Completed, got {outcome:?}");
    };
    assert!(
        !response.contains(SECRET),
        "response leaked secret: {response}"
    );
    assert!(session.close().await.teardown().is_confirmed());

    let obs = sink.take();
    assert!(
        obs.iter()
            .any(|o| o.kind == "model_call_started" && o.class == ObservationClass::Milestone)
    );
    let combined: String = obs.iter().filter_map(|o| o.text.as_deref()).collect();
    assert!(
        !combined.contains(SECRET) && !combined.contains(&SECRET[..16]),
        "rolling scrub leaked secret across split chunks: {combined}"
    );
    let raw_bytes = witness.raw_bytes_to_capsule();
    let raw_to_capsule = String::from_utf8_lossy(&raw_bytes);
    assert!(!raw_to_capsule.contains(SECRET));
    assert!(!raw_to_capsule.contains(&server.url));
}

// ---------------------------------------------------------------------------
// 12. Gateway Antigravity/Gemini `x-kata-model` + `x-kata-upstream-action` &
//     direct GoogleAntigravityOAuth `project` injection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn gateway_antigravity_and_gemini_requests_stamp_model_and_upstream_action_headers() {
    let signing_key = SigningKey::from_seed([0xA1; 32]);
    let verifying_key = signing_key.verifying_key();

    // 12a. Gateway ApiKey + GoogleGemini `/v1beta/models/{model}:generateContent`
    //      with NO `"model"` field in the JSON body.
    {
        let server =
            MiniHttpServer::start(vec![ScriptedHttpResponse::ok_json(r#"{"candidates":[]}"#)])
                .await;
        let gw_cfg = GatewayAuthConfig {
            base_url: server.url.clone(),
            slice_id: "slice-agy-api".into(),
            attempt_id: "att-agy-api".into(),
            node_signing_key: signing_key.clone(),
            node_incarnation: 2,
            login_mode: LoginMode::ApiKey,
            cf_access: None,
            refill_requester: None,
            use_websocket: false,
        };
        let (process, _) = mock_harness::start(|mut peer| async move {
            let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await
            else {
                return;
            };
            let resp = peer
                .http_request(
                    1,
                    RelayedProtocol::GoogleGemini,
                    "POST",
                    "/v1beta/models/gemini-2.5-pro:generateContent",
                    vec![
                        ("content-type".into(), "application/json".into()),
                        // Spoofed capsule headers must be dropped and replaced by host-derived ones.
                        ("x-kata-model".into(), "evil-model".into()),
                        ("x-kata-upstream-action".into(), "evilAction".into()),
                    ],
                    br#"{"contents":[{"parts":[{"text":"hi"}]}]}"#,
                )
                .await
                .expect("http")
                .expect("200");
            assert_eq!(resp.status, 200);
            let _ = peer
                .send_harness(&HarnessToWorker::TurnFinished {
                    outcome: WireTurnOutcome::Completed {
                        response: "ok".into(),
                        usage: None,
                        model: Some("gemini-2.5-pro".into()),
                        response_exceeded: false,
                        stop_reason: Some("completed".into()),
                    },
                    acknowledged_cancel: false,
                    evidence_events: Vec::new(),
                    evidence_dropped: 0,
                })
                .await;
            peer.drain_until_shutdown().await;
        });
        let mut session = CapsuleHarnessAdapter::antigravity()
            .open(make_scope(LiftedSecrets::none(), None), process)
            .expect("open");
        let outcome = session
            .prompt(
                &make_prompt("gemini-2.5-pro", WorkerAuth::Gateway(Box::new(gw_cfg))),
                &CancelToken::new(),
            )
            .await;
        assert!(
            matches!(outcome, TurnOutcome::Completed { .. }),
            "{outcome:?}"
        );
        assert!(session.close().await.teardown().is_confirmed());

        let reqs = server.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].path, "/v1/antigravity");
        assert_eq!(
            reqs[0]
                .headers
                .get(&HEADER_MODEL.to_ascii_lowercase())
                .map(String::as_str),
            Some("gemini-2.5-pro"),
            "Gateway Gemini relay must stamp x-kata-model from URL path"
        );
        assert_eq!(
            reqs[0]
                .headers
                .get(&HEADER_UPSTREAM_ACTION.to_ascii_lowercase())
                .map(String::as_str),
            Some("generateContent"),
            "Gateway Gemini relay must stamp x-kata-upstream-action from URL path"
        );
        let ts_ms: u64 = reqs[0]
            .headers
            .get(&HEADER_NODE_TIMESTAMP.to_ascii_lowercase())
            .unwrap()
            .parse()
            .unwrap();
        let body_sha = hex::encode(Sha256::digest(&reqs[0].body));
        let sig_bytes: [u8; 64] = hex::decode(
            reqs[0]
                .headers
                .get(&HEADER_NODE_SIG.to_ascii_lowercase())
                .unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        let preimage = node_request_signing_bytes(
            "POST",
            "/v1/antigravity",
            "slice-agy-api",
            "att-agy-api",
            2,
            ts_ms,
            &body_sha,
        );
        verifying_key
            .verify(&preimage, &Signature::from_bytes(sig_bytes))
            .expect("valid Ed25519 signature");
    }

    // 12b. Gateway GoogleOAuth + GoogleAntigravity: both `:streamGenerateContent`
    //      and `:generateContent` stamp exact model + upstream action.
    for (path, body, expected_model, expected_action) in [
        (
            "/v1internal:streamGenerateContent?alt=sse",
            br#"{"model":"gemini-2.5-pro","request":{"contents":[]}}"#.as_slice(),
            "gemini-2.5-pro",
            "streamGenerateContent",
        ),
        (
            "/v1internal:generateContent",
            br#"{"model":"gemini-2.5-flash","request":{"contents":[]}}"#.as_slice(),
            "gemini-2.5-flash",
            "generateContent",
        ),
    ] {
        let server =
            MiniHttpServer::start(vec![ScriptedHttpResponse::ok_json(r#"{"response":{}}"#)]).await;
        let gw_cfg = GatewayAuthConfig {
            base_url: server.url.clone(),
            slice_id: "slice-agy-oauth".into(),
            attempt_id: "att-agy-oauth".into(),
            node_signing_key: signing_key.clone(),
            node_incarnation: 4,
            login_mode: LoginMode::GoogleOAuth,
            cf_access: None,
            refill_requester: None,
            use_websocket: false,
        };
        let (process, _) = mock_harness::start(move |mut peer| async move {
            let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await
            else {
                return;
            };
            let resp = peer
                .http_request(
                    1,
                    RelayedProtocol::GoogleAntigravity,
                    "POST",
                    path,
                    vec![("content-type".into(), "application/json".into())],
                    body,
                )
                .await
                .expect("http")
                .expect("200");
            assert_eq!(resp.status, 200);
            let _ = peer
                .send_harness(&HarnessToWorker::TurnFinished {
                    outcome: WireTurnOutcome::Completed {
                        response: "ok".into(),
                        usage: None,
                        model: Some(expected_model.into()),
                        response_exceeded: false,
                        stop_reason: Some("completed".into()),
                    },
                    acknowledged_cancel: false,
                    evidence_events: Vec::new(),
                    evidence_dropped: 0,
                })
                .await;
            peer.drain_until_shutdown().await;
        });
        let mut session = CapsuleHarnessAdapter::antigravity()
            .open(make_scope(LiftedSecrets::none(), None), process)
            .expect("open");
        let outcome = session
            .prompt(
                &make_prompt(expected_model, WorkerAuth::Gateway(Box::new(gw_cfg))),
                &CancelToken::new(),
            )
            .await;
        assert!(
            matches!(outcome, TurnOutcome::Completed { .. }),
            "{outcome:?}"
        );
        assert!(session.close().await.teardown().is_confirmed());

        let reqs = server.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].path, "/v1/antigravity");
        assert_eq!(
            reqs[0]
                .headers
                .get(&HEADER_MODEL.to_ascii_lowercase())
                .map(String::as_str),
            Some(expected_model),
            "path={path}: x-kata-model must match body model"
        );
        assert_eq!(
            reqs[0]
                .headers
                .get(&HEADER_UPSTREAM_ACTION.to_ascii_lowercase())
                .map(String::as_str),
            Some(expected_action),
            "path={path}: x-kata-upstream-action must match URL action"
        );
    }

    // 12c. Direct GoogleAntigravityOAuth injects the host login's `project`
    //      into the outgoing JSON envelope when the capsule sent empty/missing `"project"`.
    {
        use std::os::unix::fs::PermissionsExt as _;
        let owner = tempfile::tempdir().unwrap();
        let logins = kata_login_store::logins_dir(owner.path());
        std::fs::create_dir_all(&logins).unwrap();
        std::fs::set_permissions(&logins, std::fs::Permissions::from_mode(0o700)).unwrap();
        let login_path = kata_login_store::LoginFile::GoogleAntigravity.path(&logins);
        let far_future = u64::try_from(mock_issuer::now_secs()).unwrap() + 3600;
        let payload = serde_json::json!({
            "access_token": "ya29.host-antigravity-token",
            "refresh_token": "1//host-refresh",
            "expires_at": far_future,
            "project": "host-managed-gcp-proj-42"
        });
        std::fs::write(&login_path, payload.to_string()).unwrap();
        std::fs::set_permissions(&login_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let loaded = kata_login_store::load_for_provider(
            &logins,
            AdapterKind::NanocodeAntigravity,
            kata_types::metering::CredentialMode::Subscription,
            None,
            &kata_login_store::Issuer::default(),
        )
        .expect("load GoogleAntigravityOAuth");

        let server =
            MiniHttpServer::start(vec![ScriptedHttpResponse::ok_json(r#"{"response":{}}"#)]).await;
        let (process, witness) = mock_harness::start(|mut peer| async move {
            let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await
            else {
                return;
            };
            let resp = peer
                .http_request(
                    1,
                    RelayedProtocol::GoogleAntigravity,
                    "POST",
                    "/v1internal:streamGenerateContent?alt=sse",
                    vec![("content-type".into(), "application/json".into())],
                    br#"{"model":"gemini-2.5-pro","project":"","request":{"contents":[]}}"#,
                )
                .await
                .expect("http")
                .expect("200");
            assert_eq!(resp.status, 200);
            let _ = peer
                .send_harness(&HarnessToWorker::TurnFinished {
                    outcome: WireTurnOutcome::Completed {
                        response: "ok".into(),
                        usage: None,
                        model: Some("gemini-2.5-pro".into()),
                        response_exceeded: false,
                        stop_reason: Some("completed".into()),
                    },
                    acknowledged_cancel: false,
                    evidence_events: Vec::new(),
                    evidence_dropped: 0,
                })
                .await;
            peer.drain_until_shutdown().await;
        });
        let mut session = CapsuleHarnessAdapter::antigravity()
            .with_endpoint(TestEndpoint {
                url: server.url.clone(),
                websocket_url: None,
            })
            .open(make_scope(LiftedSecrets::none(), None), process)
            .expect("open");
        let outcome = session
            .prompt(
                &make_prompt("gemini-2.5-pro", loaded.auth),
                &CancelToken::new(),
            )
            .await;
        assert!(
            matches!(outcome, TurnOutcome::Completed { .. }),
            "{outcome:?}"
        );
        assert!(session.close().await.teardown().is_confirmed());

        let reqs = server.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].headers.get("authorization").map(String::as_str),
            Some("Bearer ya29.host-antigravity-token")
        );
        let sent_json: serde_json::Value =
            serde_json::from_slice(&reqs[0].body).expect("valid JSON body");
        assert_eq!(
            sent_json.get("project").and_then(serde_json::Value::as_str),
            Some("host-managed-gcp-proj-42"),
            "direct GoogleAntigravityOAuth must inject host project_id when capsule leaves it empty"
        );
        let raw_bytes = witness.raw_bytes_to_capsule();
        assert!(
            !String::from_utf8_lossy(&raw_bytes).contains("ya29.host-antigravity-token"),
            "host OAuth token must never enter capsule"
        );
    }
}

// ---------------------------------------------------------------------------
// 13. Post-cancel WS connect during OAuth refresh must NEVER poison watermark
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cancelling_ws_connect_during_oauth_refresh_never_poisons_host_watermark() {
    // Slow OAuth issuer (800 ms) so cancel fires cleanly while `resolve_http_auth` awaits.
    let issuer = mock_issuer::MockIssuer::start("acct-ws", "rt-ws-0", Duration::from_millis(800));
    let owner = tempfile::tempdir().unwrap();
    let logins = kata_login_store::logins_dir(owner.path());
    let local_issuer = kata_login_store::Issuer::local_for_test(&issuer.url);
    // Seed a FRESH token so `load_for_provider` loads immediately without refreshing,
    // then overwrite the login file on disk with an EXPIRED token BEFORE `session.prompt`
    // so `run_relayed_ws` genuinely blocks inside `resolve_http_auth().await` against the
    // 800 ms issuer!
    let fresh_tok = mock_issuer::access_token("acct-ws", mock_issuer::now_secs() + 3600, 0);
    kata_login_store::store_chatgpt_seed_for_test(
        &logins,
        &fresh_tok,
        "rt-ws-0",
        "acct-ws",
        &local_issuer,
    )
    .expect("seed fresh login");
    let loaded = kata_login_store::load_for_provider(
        &logins,
        AdapterKind::NanocodeOpenai,
        kata_types::metering::CredentialMode::Subscription,
        None,
        &local_issuer,
    )
    .expect("load fresh chatgpt oauth");
    assert_eq!(issuer.rotations(), 0, "load must not have refreshed yet");
    let expired_tok = mock_issuer::access_token("acct-ws", mock_issuer::now_secs() - 600, 0);
    kata_login_store::store_chatgpt_seed_for_test(
        &logins,
        &expired_tok,
        "rt-ws-0",
        "acct-ws",
        &local_issuer,
    )
    .expect("overwrite login with expired token");

    // Bind a mock WS listener that tracks whether ANY TCP connection ever landed.
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_bg = Arc::clone(&accepted);
    let _accept_task = tokio::spawn(async move {
        while let Ok((_stream, _)) = ws_listener.accept().await {
            accepted_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let cancel = CancelToken::new();
    let cancel_trigger = cancel.clone();
    let (process, _witness) = mock_harness::start(move |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        peer.send_harness(&HarnessToWorker::WsConnect {
            stream_id: 1,
            headers: Vec::new(),
        })
        .await
        .unwrap();
        // Give `run_relayed_ws` time to enter `resolve_http_auth().await` against the 800 ms issuer,
        // then cancel well before the issuer can answer.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let cancel_at = std::time::Instant::now();
        cancel_trigger.cancel();

        let mut saw_cancel = false;
        let mut saw_ws_interrupted = false;
        while !(saw_cancel && saw_ws_interrupted) {
            match peer.recv_harness().await {
                Some(WorkerToHarness::Cancel) => saw_cancel = true,
                Some(WorkerToHarness::WsConnectError {
                    stream_id: 1,
                    kind: WsConnectErrorKind::Interrupted { .. },
                }) => saw_ws_interrupted = true,
                other => panic!("unexpected frame after WS cancel: {other:?}"),
            }
        }
        assert!(
            cancel_at.elapsed() < Duration::from_millis(450),
            "WS cancel waited on slow OAuth refresh ({:?}) instead of interrupting immediately",
            cancel_at.elapsed()
        );
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Cancelled { usage: None },
                acknowledged_cancel: true,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });

    let mut session = CapsuleHarnessAdapter::openai()
        .with_endpoint(TestEndpoint {
            url: format!("http://{ws_addr}"),
            websocket_url: Some(format!("ws://{ws_addr}/v1/responses")),
        })
        .open(make_scope(LiftedSecrets::none(), None), process)
        .expect("open");
    let outcome = session
        .prompt(&make_prompt("gpt-6-luna", loaded.auth), &cancel)
        .await;
    assert!(
        matches!(outcome, TurnOutcome::Cancelled { .. }),
        "expected Cancelled, got {outcome:?}"
    );
    assert_eq!(
        session.issuance(),
        None,
        "cancelling WS connect during OAuth refresh must NEVER poison the host watermark"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "zero WS upstream connections may be dialed after cancel"
    );
    assert!(session.close().await.teardown().is_confirmed());
}

// ---------------------------------------------------------------------------
// 14. Pending HTTP stream cap (host RAM DoS bound) & truncated 429 header strip
// ---------------------------------------------------------------------------

#[tokio::test]
async fn relay_caps_concurrent_pending_http_streams_and_strips_content_length_on_truncated_429() {
    let signing_key = SigningKey::from_seed([0xB2; 32]);
    // 300 KiB 429 body (> 256 KiB MAX_GATEWAY_429_INSPECT_BYTES) with explicit Content-Length.
    let huge_429_body = "x".repeat(300 * 1024);
    let server =
        MiniHttpServer::start(vec![ScriptedHttpResponse::status_json(429, &huge_429_body)]).await;
    let refiller = MockRefiller::new(Vec::new());
    let gw_cfg = GatewayAuthConfig {
        base_url: server.url.clone(),
        slice_id: "slice-cap".into(),
        attempt_id: "att-cap".into(),
        node_signing_key: signing_key,
        node_incarnation: 1,
        login_mode: LoginMode::ApiKey,
        cf_access: None,
        refill_requester: Some(refiller),
        use_websocket: false,
    };

    let (process, _) = mock_harness::start(|mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        // 14a. Open 8 pending HTTP streams without ending them; stream 9 must be refused fail-closed.
        for sid in 1..=8_u64 {
            peer.send_harness(&HarnessToWorker::HttpRequestHead {
                stream_id: sid,
                protocol: RelayedProtocol::OpenAiResponses,
                method: "POST".into(),
                path_and_query: "/v1/responses".into(),
                headers: Vec::new(),
            })
            .await
            .unwrap();
        }
        let err = peer
            .http_request(
                9,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                Vec::new(),
                b"{}",
            )
            .await
            .expect("http frame")
            .expect_err("9th concurrent pending HTTP stream must be refused");
        assert!(err.unsent && !err.retryable, "stream cap refusal: {err:?}");

        // Cancel the 8 pending streams so stream 10 can exercise the truncated 429 check.
        for sid in 1..=8_u64 {
            peer.send_harness(&HarnessToWorker::HttpCancel { stream_id: sid })
                .await
                .unwrap();
        }

        // 14b. Gateway 429 body > 256 KiB truncates at cap and MUST NOT carry stale Content-Length.
        let resp = peer
            .http_request(
                10,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![("content-type".into(), "application/json".into())],
                br#"{"model":"gpt-6-luna"}"#,
            )
            .await
            .expect("http frame")
            .expect("429 response");
        assert_eq!(resp.status, 429);
        assert_eq!(resp.body.len(), 256 * 1024);
        assert!(
            !resp
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length")),
            "truncated Gateway 429 response must not carry stale upstream content-length: {:?}",
            resp.headers
        );

        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: "ok".into(),
                    usage: None,
                    model: Some("gpt-6-luna".into()),
                    response_exceeded: false,
                    stop_reason: Some("completed".into()),
                },
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });

    let mut session = CapsuleHarnessAdapter::openai()
        .open(make_scope(LiftedSecrets::none(), None), process)
        .expect("open");
    let outcome = session
        .prompt(
            &make_prompt("gpt-6-luna", WorkerAuth::Gateway(Box::new(gw_cfg))),
            &CancelToken::new(),
        )
        .await;
    assert!(
        matches!(outcome, TurnOutcome::Completed { .. }),
        "{outcome:?}"
    );
    assert!(session.close().await.teardown().is_confirmed());
}

// ---------------------------------------------------------------------------
// 15. Session ID must be deterministic UUIDv7 (required by nanocode codex)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn capsule_harness_session_id_is_deterministic_uuid_v7() {
    let (process, _) = mock_harness::start(|mut peer| async move {
        let Some(WorkerToHarness::RunTurn { session_id, .. }) =
            peer.handshake_and_recv_run_turn().await
        else {
            return;
        };
        let bytes = session_id.as_bytes();
        assert_eq!(bytes.len(), 36, "UUID string length: {session_id}");
        assert_eq!(
            bytes[14] as char, '7',
            "nanocode codex requires UUIDv7 (version nibble '7' at index 14), got {session_id}"
        );
        assert!(
            matches!(bytes[19] as char, '8' | '9' | 'a' | 'b'),
            "RFC 4122 variant nibble expected at index 19, got {session_id}"
        );
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: session_id,
                    usage: None,
                    model: Some("gpt-6-luna".into()),
                    response_exceeded: false,
                    stop_reason: Some("completed".into()),
                },
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });

    let mut session = CapsuleHarnessAdapter::openai()
        .open(make_scope(LiftedSecrets::none(), None), process)
        .expect("open");
    let reported = session.session_id().as_str().to_owned();
    assert_eq!(
        reported.as_bytes()[14] as char,
        '7',
        "session_id() must be UUIDv7, got {reported}"
    );
    let outcome = session
        .prompt(
            &make_prompt(
                "gpt-6-luna",
                WorkerAuth::api_key(AdapterKind::NanocodeOpenai, "sk-test-v7".to_owned()),
            ),
            &CancelToken::new(),
        )
        .await;
    let TurnOutcome::Completed { response, .. } = outcome else {
        panic!("expected Completed, got {outcome:?}");
    };
    assert_eq!(response, reported);
    assert!(session.close().await.teardown().is_confirmed());
}

// ---------------------------------------------------------------------------
// 16. Unconfirmed cancel grace expiry drops toolhost stdin before prompt returns
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn unconfirmed_cancel_drops_toolhost_stdin_before_close() {
    let server = MiniHttpServer::start(vec![ScriptedHttpResponse::status_json(
        200,
        r#"{"id":"resp_1","status":"completed"}"#,
    )])
    .await;
    let stdin_eof = Arc::new(tokio::sync::Notify::new());
    let stdin_eof_peer = Arc::clone(&stdin_eof);

    // Peer completes handshake, issues one model request, then stops answering
    // (simulating a SIGSTOPped toolhost) and waits to observe stdin EOF.
    let (process, _) = mock_harness::start(move |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let _ = peer
            .http_request(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                vec![("content-type".into(), "application/json".into())],
                br#"{"model":"gpt-6-luna"}"#,
            )
            .await;
        // Consume frames until the worker drops stdin (EOF) — never answer Cancel.
        while peer.recv_harness().await.is_some() {}
        stdin_eof_peer.notify_one();
    });

    let mut session = CapsuleHarnessAdapter::openai()
        .with_endpoint(TestEndpoint {
            url: server.url.clone(),
            websocket_url: None,
        })
        .open(make_scope(LiftedSecrets::none(), None), process)
        .expect("open");

    let cancel = CancelToken::new();
    let cancel_trigger = cancel.clone();
    let trigger = async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel_trigger.cancel();
    };
    let prompt = make_prompt(
        "gpt-6-luna",
        WorkerAuth::api_key(AdapterKind::NanocodeOpenai, "sk-test-stop".to_owned()),
    );
    let (outcome, ()) = tokio::join!(session.prompt(&prompt, &cancel), trigger);
    assert!(
        matches!(
            outcome,
            TurnOutcome::Ambiguous {
                issued: MayHaveIssued::ModelTokens,
                ..
            }
        ),
        "expected Ambiguous after cancel grace expiry post-issuance, got {outcome:?}"
    );
    let turn_end: Vec<String> = session
        .take_evidence()
        .events
        .iter()
        .filter_map(|event| match event {
            SessionEvidenceEvent::TurnEnd { step, outcome } => Some(format!("{step}:{outcome}")),
            _ => None,
        })
        .collect();
    assert_eq!(turn_end, ["kill_all:unconfirmed"]);

    // Stdin MUST ALREADY be dropped before `close()` is called so a resumed
    // toolhost observes EOF and sweeps its own capsule immediately.
    tokio::time::timeout(Duration::from_secs(1), stdin_eof.notified())
        .await
        .expect("toolhost stdin must be dropped before close() after unconfirmed cancel");

    assert!(session.close().await.teardown().is_confirmed());
}

// ---------------------------------------------------------------------------
// 17. Unrequested `acknowledged_cancel: true`, output_schema, bound fields,
//     response_exceeded trailing fragment stripping, and clean Shutdown/Bye
// ---------------------------------------------------------------------------

#[tokio::test]
async fn adapter_enforces_unrequested_cancel_override_output_schema_bound_fields_and_fragment_strip()
 {
    // 17a. Compromised harness lies `acknowledged_cancel: true` after issuance when kata NEVER
    //      cancelled (`cancel_sent == false`) -> host MUST override to Ambiguous.
    let server = MiniHttpServer::start(vec![ScriptedHttpResponse::ok_json(r#"{"ok":1}"#)]).await;
    let (process, _) = mock_harness::start(|mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let _ = peer
            .http_request(
                1,
                RelayedProtocol::OpenAiResponses,
                "POST",
                "/v1/responses",
                Vec::new(),
                b"{}",
            )
            .await;
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Cancelled { usage: None },
                acknowledged_cancel: true,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });
    let mut session = CapsuleHarnessAdapter::openai()
        .with_endpoint(TestEndpoint {
            url: server.url.clone(),
            websocket_url: None,
        })
        .open(make_scope(LiftedSecrets::none(), None), process)
        .expect("open");
    let outcome = session
        .prompt(
            &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-forged".into())),
            &CancelToken::new(),
        )
        .await;
    assert!(
        matches!(
            outcome,
            TurnOutcome::Ambiguous {
                issued: MayHaveIssued::ModelTokens,
                ..
            }
        ),
        "unrequested acknowledged_cancel=true after issuance MUST override to Ambiguous, got {outcome:?}"
    );
    assert!(session.close().await.teardown().is_confirmed());

    // 17b. Completed with `response_exceeded: true` strips trailing truncated secret fragment,
    //      preserves non-empty bounded `model`/`stop_reason`, sends Shutdown on close, and leaves
    //      CleanupReport::turn_end empty on normal finished turns.
    const SECRET: &str = "sk-fragment-tail-secret-999";
    let (process, witness) = mock_harness::start(|mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: "prefix-ok sk-fragment-tail".into(),
                    usage: None,
                    model: Some("gpt-6-luna".into()),
                    response_exceeded: true,
                    stop_reason: Some("max_tokens".into()),
                },
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });
    let mut session = CapsuleHarnessAdapter::openai()
        .open(
            make_scope(LiftedSecrets::new(vec![SECRET.to_owned()]), None),
            process,
        )
        .expect("open");
    let outcome = session
        .prompt(
            &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey(SECRET.to_owned())),
            &CancelToken::new(),
        )
        .await;
    let TurnOutcome::Completed {
        response,
        model,
        stop_reason,
        response_exceeded,
        ..
    } = outcome
    else {
        panic!("expected Completed, got {outcome:?}");
    };
    assert!(response_exceeded);
    assert_eq!(response, "prefix-ok ");
    assert_eq!(model.as_deref(), Some("gpt-6-luna"));
    assert_eq!(stop_reason.as_deref(), Some("max_tokens"));
    let report = session.close().await;
    assert!(report.teardown().is_confirmed());
    assert!(
        report.turn_end().is_empty(),
        "normal finished close must not emit kill_all:unconfirmed"
    );
    assert!(
        witness.shutdown_received(),
        "clean close must send WorkerFrame::Shutdown"
    );

    // 17c. `output_schema` refused on ChatCompletions and Antigravity, allowed on OpenAI Responses.
    let schema = serde_json::json!({"type": "object", "properties": {}});
    for (adapter, provider, auth) in [
        (
            CapsuleHarnessAdapter::openai(),
            Some(kata_types::agent::AgentProviderConfig::Openrouter {
                api: Some(kata_types::agent::OpenAiGatewayApi::Chat),
                base_url: None,
                app_title: None,
                app_url: None,
            }),
            WorkerAuth::OpenAiApiKey("sk-s".into()),
        ),
        (
            CapsuleHarnessAdapter::antigravity(),
            None,
            WorkerAuth::GoogleApiKey("goog-s".into()),
        ),
    ] {
        let (proc_refuse, _) = mock_harness::start(|_| async {});
        let mut sess = adapter
            .open(make_scope(LiftedSecrets::none(), None), proc_refuse)
            .expect("open");
        let mut p = make_prompt("m", auth);
        p.provider = provider;
        p.output_schema = Some(schema.clone());
        let out = sess.prompt(&p, &CancelToken::new()).await;
        assert!(
            matches!(out, TurnOutcome::Refused { ref reason } if reason.contains("output_schema")),
            "expected output_schema refusal, got {out:?}"
        );
        assert!(sess.close().await.teardown().is_confirmed());
    }
    let (proc_allow, _) = mock_harness::start(|mut peer| async move {
        let Some(WorkerToHarness::RunTurn { output_schema, .. }) =
            peer.handshake_and_recv_run_turn().await
        else {
            return;
        };
        assert!(output_schema.is_some());
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: "{}".into(),
                    usage: None,
                    model: None,
                    response_exceeded: false,
                    stop_reason: None,
                },
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        peer.drain_until_shutdown().await;
    });
    let mut sess = CapsuleHarnessAdapter::openai()
        .open(make_scope(LiftedSecrets::none(), None), proc_allow)
        .expect("open");
    let mut p = make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-ok".into()));
    p.output_schema = Some(schema);
    assert!(matches!(
        sess.prompt(&p, &CancelToken::new()).await,
        TurnOutcome::Completed { .. }
    ));
    assert!(sess.close().await.teardown().is_confirmed());
}

// ---------------------------------------------------------------------------
// 18. RequestId matching on StartHarness and Shutdown/Bye frames
// ---------------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn adapter_matches_request_ids_on_start_harness_and_shutdown_bye() {
    // 18a. Mismatched HarnessStarted id and mismatched HarnessSpawnFailed id both fail as unexpected.
    for frame in [
        ToolhostFrame::HarnessStarted {
            id: kata_toolhost_protocol::RequestId(999),
            pid: 1,
        },
        ToolhostFrame::HarnessSpawnFailed {
            id: kata_toolhost_protocol::RequestId(999),
            errno: 13,
            message: "wrong-id".into(),
        },
    ] {
        let (process, _) = mock_harness::start(move |mut peer| async move {
            let _ = peer
                .send_toolhost(&ToolhostFrame::Hello(Hello::current()))
                .await;
            let _ = peer.recv_toolhost().await;
            let _ = peer.send_toolhost(&frame).await;
            peer.finish_with_code(0);
        });
        let mut sess = CapsuleHarnessAdapter::openai()
            .open(make_scope(LiftedSecrets::none(), None), process)
            .expect("open");
        let out = sess
            .prompt(
                &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-id".into())),
                &CancelToken::new(),
            )
            .await;
        assert!(
            matches!(out, TurnOutcome::Refused { ref reason } if reason.contains("unexpected toolhost frame")),
            "mismatched id must be refused as unexpected frame, got {out:?}"
        );
        assert!(sess.close().await.teardown().is_confirmed());
    }

    // 18b. Matching HarnessSpawnFailed id reports exact errno/message (and keeps streams for Shutdown).
    let (process, witness) = mock_harness::start(|mut peer| async move {
        let _ = peer
            .send_toolhost(&ToolhostFrame::Hello(Hello::current()))
            .await;
        let Some(WorkerFrame::StartHarness { id }) = peer.recv_toolhost().await else {
            return;
        };
        let _ = peer
            .send_toolhost(&ToolhostFrame::HarnessSpawnFailed {
                id,
                errno: 13,
                message: "perm-denied".into(),
            })
            .await;
        peer.drain_until_shutdown().await;
    });
    let mut sess = CapsuleHarnessAdapter::openai()
        .open(make_scope(LiftedSecrets::none(), None), process)
        .expect("open");
    let out = sess
        .prompt(
            &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-id".into())),
            &CancelToken::new(),
        )
        .await;
    assert!(
        matches!(out, TurnOutcome::Refused { ref reason } if reason.contains("errno=13") && reason.contains("perm-denied")),
        "matching HarnessSpawnFailed must report exact errno/message, got {out:?}"
    );
    assert!(sess.close().await.teardown().is_confirmed());
    assert!(witness.shutdown_received());

    // 18c. Shutdown/Bye must ignore mismatched Bye id and wait for exact matching shutdown_id
    //      without hitting the 5s CLOSE_GRACE timeout.
    let saw_premature_eof = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_premature_peer = Arc::clone(&saw_premature_eof);
    let (process, _) = mock_harness::start(move |mut peer| async move {
        let Some(WorkerToHarness::RunTurn { .. }) = peer.handshake_and_recv_run_turn().await else {
            return;
        };
        let _ = peer
            .send_harness(&HarnessToWorker::TurnFinished {
                outcome: WireTurnOutcome::Completed {
                    response: "done".into(),
                    usage: None,
                    model: None,
                    response_exceeded: false,
                    stop_reason: None,
                },
                acknowledged_cancel: false,
                evidence_events: Vec::new(),
                evidence_dropped: 0,
            })
            .await;
        let Some(WorkerFrame::Shutdown { id }) = peer.recv_toolhost().await else {
            return;
        };
        // Send wrong-id Bye first; worker MUST keep waiting and NOT drop stdin yet.
        let _ = peer
            .send_toolhost(&ToolhostFrame::Bye {
                id: kata_toolhost_protocol::RequestId(id.0 + 99),
                reaped: 0,
            })
            .await;
        // Race stdin EOF against a 50ms window: accepting the wrong-id Bye drops
        // stdin immediately (before the 50ms timer fires).
        let early_eof = tokio::time::timeout(Duration::from_millis(50), peer.recv_toolhost())
            .await
            .is_ok();
        if early_eof {
            saw_premature_peer.store(true, Ordering::Release);
        }
        // Now send the matching Bye; worker should complete Shutdown promptly (< 1s).
        let _ = peer
            .send_toolhost(&ToolhostFrame::Bye { id, reaped: 0 })
            .await;
        // Wait for worker to drop stdin, then exit cleanly.
        if !early_eof {
            while peer.recv_toolhost().await.is_some() {}
        }
        peer.finish_with_code(0);
    });
    let mut sess = CapsuleHarnessAdapter::openai()
        .open(make_scope(LiftedSecrets::none(), None), process)
        .expect("open");
    assert!(matches!(
        sess.prompt(
            &make_prompt("gpt-6-luna", WorkerAuth::OpenAiApiKey("sk-bye".into())),
            &CancelToken::new(),
        )
        .await,
        TurnOutcome::Completed { .. }
    ));
    let start = tokio::time::Instant::now();
    let report = sess.close().await;
    let elapsed = start.elapsed();
    assert!(report.teardown().is_confirmed());
    assert!(
        !saw_premature_eof.load(Ordering::Acquire),
        "stop_toolhost must ignore Bye with mismatched id"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "matching Bye should finish stop_toolhost before CLOSE_GRACE (5s), took {elapsed:?}"
    );
}
