use std::path::{Path, PathBuf};

use kata_types::agent::{AdapterKind, AgentProviderConfig, OpenAiGatewayApi, SessionEvidenceEvent};
use kata_types::cache::TokenUsage;
use kata_types::effect::ProviderFailureClass;
use smol_str::SmolStr;

use super::*;

fn framed(body: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(body.len())
        .expect("test bodies fit a u32")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(body);
    out
}

fn read_worker_to_harness(bytes: &[u8]) -> Result<WorkerToHarness, FrameError> {
    read_frame(&mut &bytes[..])
}

fn read_harness_to_worker(bytes: &[u8]) -> Result<HarnessToWorker, FrameError> {
    read_frame(&mut &bytes[..])
}

fn malformed(result: Result<impl std::fmt::Debug, FrameError>, needle: &str) {
    match result {
        Err(FrameError::Malformed(message)) => {
            assert!(message.contains(needle), "{message:?} lacks {needle:?}");
        }
        other => panic!("expected Malformed naming {needle:?}, got {other:?}"),
    }
}

fn all_transport_modes() -> Vec<ModelTransportMode> {
    vec![
        ModelTransportMode::OpenAiResponsesHttp,
        ModelTransportMode::OpenAiResponsesWebSocket,
        ModelTransportMode::ChatGptSubscriptionHttp,
        ModelTransportMode::ChatGptSubscriptionWebSocket,
        ModelTransportMode::OpenAiChatCompletions,
        ModelTransportMode::AnthropicMessagesApiKey,
        ModelTransportMode::AnthropicMessagesSubscription,
        ModelTransportMode::GoogleAntigravity,
        ModelTransportMode::GoogleGeminiApiKey,
        ModelTransportMode::GoogleAiPlan,
    ]
}

fn all_relayed_protocols() -> Vec<RelayedProtocol> {
    vec![
        RelayedProtocol::OpenAiResponses,
        RelayedProtocol::OpenAiChatCompletions,
        RelayedProtocol::AnthropicMessages,
        RelayedProtocol::GoogleAntigravity,
        RelayedProtocol::GoogleGemini,
        RelayedProtocol::GoogleAiPlan,
    ]
}

fn every_worker_to_harness_frame() -> Vec<WorkerToHarness> {
    vec![
        WorkerToHarness::RunTurn {
            kind: AdapterKind::NanocodeOpenai,
            session_id: "sess-123".into(),
            prompt: "implement the change".into(),
            model: Some("gpt-5".into()),
            effort: Some("high".into()),
            output_schema: Some(serde_json::json!({
                "type": "object",
                "properties": { "ok": { "type": "boolean" } },
                "required": ["ok"],
                "additionalProperties": false
            })),
            provider: Some(WireProviderProfile::Openrouter {
                api: OpenAiGatewayApi::Chat,
                app_title: Some("kata-test".into()),
            }),
            wall_time_ms: 120_000,
            output_bytes: 1_048_576,
            transport_mode: ModelTransportMode::OpenAiChatCompletions,
        },
        WorkerToHarness::RunTurn {
            kind: AdapterKind::NanocodeAnthropic,
            session_id: "sess-456".into(),
            prompt: "check".into(),
            model: None,
            effort: None,
            output_schema: None,
            provider: None,
            wall_time_ms: 60_000,
            output_bytes: 65_536,
            transport_mode: ModelTransportMode::AnthropicMessagesSubscription,
        },
        WorkerToHarness::Cancel,
        WorkerToHarness::SteerTurn {
            seq: 1,
            guidance: "focus on error handling and add a regression test".into(),
        },
        WorkerToHarness::HttpResponseHead {
            stream_id: 1,
            status: 200,
            headers: vec![
                ("content-type".into(), "text/event-stream".into()),
                ("x-should-retry".into(), "false".into()),
            ],
        },
        WorkerToHarness::HttpResponseChunk {
            stream_id: 1,
            data_b64: Chunk::new(b"data: {\"ok\":true}\n\n".to_vec()).unwrap(),
            end: false,
        },
        WorkerToHarness::HttpError {
            stream_id: 2,
            detail: "connection reset".into(),
            retryable: true,
            timeout: false,
            unsent: false,
            interrupted: false,
        },
        WorkerToHarness::WsConnected {
            stream_id: 3,
            status: 101,
            headers: vec![("upgrade".into(), "websocket".into())],
        },
        WorkerToHarness::WsConnectError {
            stream_id: 4,
            kind: WsConnectErrorKind::HandshakeRejected {
                status: 426,
                headers: vec![("x-should-retry".into(), "false".into())],
                body: "upgrade required".into(),
            },
        },
        WorkerToHarness::WsConnectError {
            stream_id: 5,
            kind: WsConnectErrorKind::Transport {
                detail: "tcp reset".into(),
                reconnectable: true,
            },
        },
        WorkerToHarness::WsConnectError {
            stream_id: 6,
            kind: WsConnectErrorKind::Interrupted {
                detail: "turn cancelled".into(),
            },
        },
        WorkerToHarness::WsRecvText {
            stream_id: 3,
            text: "{\"type\":\"response.completed\"}".into(),
        },
        WorkerToHarness::WsClosed {
            stream_id: 3,
            detail: "normal closure".into(),
        },
    ]
}

fn every_harness_to_worker_frame() -> Vec<HarnessToWorker> {
    let usage = TokenUsage {
        input: 1_200,
        output: 340,
        cache_read: 500,
        cache_write: 100,
    };
    vec![
        HarnessToWorker::Hello(HarnessHello::current()),
        HarnessToWorker::Observation {
            kind: WireObservationKind::AgentMessageChunk,
            text: Some("working...".into()),
            class: WireObservationClass::Stream,
        },
        HarnessToWorker::Observation {
            kind: WireObservationKind::ModelCallStarted,
            text: None,
            class: WireObservationClass::Milestone,
        },
        HarnessToWorker::Observation {
            kind: WireObservationKind::SteeringApplied,
            text: Some("seq=1 bytes=47".into()),
            class: WireObservationClass::Milestone,
        },
        HarnessToWorker::TurnFinished {
            outcome: WireTurnOutcome::Completed {
                response: "done".into(),
                usage: Some(usage),
                model: Some(SmolStr::new_static("claude-sonnet-4-6")),
                response_exceeded: false,
                stop_reason: Some(SmolStr::new_static("end_turn")),
            },
            acknowledged_cancel: false,
            evidence_events: vec![
                SessionEvidenceEvent::ModelCall {
                    model: SmolStr::new_static("claude-sonnet-4-6"),
                    outcome: SmolStr::new_static("completed"),
                },
                SessionEvidenceEvent::ToolCall {
                    id: SmolStr::new_static("call_1"),
                },
                SessionEvidenceEvent::ToolResult {
                    id: SmolStr::new_static("call_1"),
                    status: SmolStr::new_static("completed"),
                },
                SessionEvidenceEvent::CodeModeWorkersLive { live: 0 },
                SessionEvidenceEvent::SteeringApplied { seq: 1, bytes: 47 },
            ],
            evidence_dropped: 0,
        },
        HarnessToWorker::TurnFinished {
            outcome: WireTurnOutcome::Cancelled { usage: Some(usage) },
            acknowledged_cancel: true,
            evidence_events: vec![SessionEvidenceEvent::TurnEnd {
                step: SmolStr::new_static("kill_all"),
                outcome: SmolStr::new_static("unconfirmed"),
            }],
            evidence_dropped: 2,
        },
        HarnessToWorker::TurnFinished {
            outcome: WireTurnOutcome::Refused {
                reason: "agent_model_undeclared: missing model".into(),
            },
            acknowledged_cancel: false,
            evidence_events: Vec::new(),
            evidence_dropped: 0,
        },
        HarnessToWorker::TurnFinished {
            outcome: WireTurnOutcome::ProviderFailed {
                class: ProviderFailureClass::Refused,
                reason: "invalid request".into(),
                charge: WireFailedTurnCharge::Nothing,
                tool_called: false,
            },
            acknowledged_cancel: false,
            evidence_events: Vec::new(),
            evidence_dropped: 0,
        },
        HarnessToWorker::TurnFinished {
            outcome: WireTurnOutcome::ProviderFailed {
                class: ProviderFailureClass::Transient,
                reason: "upstream 503".into(),
                charge: WireFailedTurnCharge::Metered { usage },
                tool_called: true,
            },
            acknowledged_cancel: false,
            evidence_events: Vec::new(),
            evidence_dropped: 0,
        },
        HarnessToWorker::TurnFinished {
            outcome: WireTurnOutcome::ProviderFailed {
                class: ProviderFailureClass::Transient,
                reason: "stream cut".into(),
                charge: WireFailedTurnCharge::Unknown,
                tool_called: true,
            },
            acknowledged_cancel: false,
            evidence_events: Vec::new(),
            evidence_dropped: 0,
        },
        HarnessToWorker::TurnFinished {
            outcome: WireTurnOutcome::Ambiguous {
                issued: WireMayHaveIssued::ToolCall,
                evidence: "toolhost disconnected mid-call".into(),
            },
            acknowledged_cancel: false,
            evidence_events: Vec::new(),
            evidence_dropped: 0,
        },
        HarnessToWorker::HttpRequestHead {
            stream_id: 1,
            protocol: RelayedProtocol::AnthropicMessages,
            method: "POST".into(),
            path_and_query: "/v1/messages".into(),
            headers: vec![("content-type".into(), "application/json".into())],
        },
        HarnessToWorker::HttpRequestChunk {
            stream_id: 1,
            data_b64: Chunk::new(b"{\"messages\":[]}".to_vec()).unwrap(),
            end: true,
        },
        HarnessToWorker::HttpCancel { stream_id: 1 },
        HarnessToWorker::WsConnect {
            stream_id: 7,
            headers: vec![("openai-beta".into(), "responses=v1".into())],
        },
        HarnessToWorker::WsSendText {
            stream_id: 7,
            text: "{\"type\":\"response.create\"}".into(),
        },
        HarnessToWorker::WsClose { stream_id: 7 },
    ]
}

#[test]
fn every_frame_and_enum_round_trips() {
    for frame in every_worker_to_harness_frame() {
        let bytes = encode_frame(&frame).unwrap();
        assert_eq!(read_worker_to_harness(&bytes).unwrap(), frame);
    }
    for frame in every_harness_to_worker_frame() {
        let bytes = encode_frame(&frame).unwrap();
        assert_eq!(read_harness_to_worker(&bytes).unwrap(), frame);
    }
    for mode in all_transport_modes() {
        let encoded = serde_json::to_string(&mode).unwrap();
        assert_eq!(
            serde_json::from_str::<ModelTransportMode>(&encoded).unwrap(),
            mode
        );
    }
    for protocol in all_relayed_protocols() {
        let encoded = serde_json::to_string(&protocol).unwrap();
        assert_eq!(
            serde_json::from_str::<RelayedProtocol>(&encoded).unwrap(),
            protocol
        );
    }
    for issued in [
        WireMayHaveIssued::ModelTokens,
        WireMayHaveIssued::ToolCall,
        WireMayHaveIssued::PermissionGrant,
    ] {
        let encoded = serde_json::to_string(&issued).unwrap();
        assert_eq!(
            serde_json::from_str::<WireMayHaveIssued>(&encoded).unwrap(),
            issued
        );
    }
}

#[test]
fn harness_hello_check_and_term_value() {
    assert_eq!(HARNESS_PROTOCOL_VERSION, 2);
    assert_eq!(HARNESS_SOURCE_DIGEST.len(), 64);
    assert_eq!(
        harness_term_value(),
        format!("kata-harness/{HARNESS_PROTOCOL_VERSION}/{HARNESS_SOURCE_DIGEST}")
    );
    assert_eq!(HarnessHello::current().check(), Ok(()));

    // Zero v1 fallback: a stale v1 harness is refused fail-closed.
    let v1_hello = HarnessHello {
        protocol: 1,
        source_digest: HARNESS_SOURCE_DIGEST.to_owned(),
    };
    assert_eq!(
        v1_hello.check(),
        Err(HarnessMismatch::Protocol {
            stated: 1,
            expected: 2,
        })
    );

    let wrong_protocol = HarnessHello {
        protocol: HARNESS_PROTOCOL_VERSION + 1,
        source_digest: "0".repeat(64),
    };
    assert_eq!(
        wrong_protocol.check(),
        Err(HarnessMismatch::Protocol {
            stated: HARNESS_PROTOCOL_VERSION + 1,
            expected: HARNESS_PROTOCOL_VERSION,
        })
    );

    let wrong_digest = HarnessHello {
        protocol: HARNESS_PROTOCOL_VERSION,
        source_digest: "0".repeat(64),
    };
    let err = wrong_digest.check().unwrap_err();
    assert!(matches!(err, HarnessMismatch::SourceDigest { .. }));
    assert!(err.to_string().starts_with("harness_mismatch: "));
}

#[test]
fn steer_turn_wire_decode_enforces_16kib_non_empty_no_nul_bounds() {
    let exact_max = WorkerToHarness::SteerTurn {
        seq: 7,
        guidance: "x".repeat(kata_types::steering::MAX_STEERING_GUIDANCE_BYTES),
    };
    let encoded = encode_frame(&exact_max).unwrap();
    assert_eq!(read_worker_to_harness(&encoded).unwrap(), exact_max);

    let oversized = serde_json::json!({
        "kind": "steer_turn",
        "frame": {
            "seq": 8,
            "guidance": "x".repeat(kata_types::steering::MAX_STEERING_GUIDANCE_BYTES + 1),
        }
    });
    malformed(
        read_worker_to_harness(&framed(&serde_json::to_vec(&oversized).unwrap())),
        "16384",
    );

    let whitespace_only = serde_json::json!({
        "kind": "steer_turn",
        "frame": { "seq": 9, "guidance": "   \t\n " }
    });
    malformed(
        read_worker_to_harness(&framed(&serde_json::to_vec(&whitespace_only).unwrap())),
        "whitespace-only",
    );

    let with_nul = serde_json::json!({
        "kind": "steer_turn",
        "frame": { "seq": 10, "guidance": "stop\u{0000}now" }
    });
    malformed(
        read_worker_to_harness(&framed(&serde_json::to_vec(&with_nul).unwrap())),
        "NUL",
    );
}

#[test]
fn unknown_fields_and_unknown_variants_are_refused() {
    let envelope = r#"invalid value: string "extra", expected "kind" or "frame""#;
    malformed(
        read_worker_to_harness(&framed(br#"{"kind":"cancel","extra":1}"#)),
        envelope,
    );
    malformed(
        read_worker_to_harness(&framed(
            br#"{"kind":"ws_recv_text","frame":{"stream_id":1,"text":"hi","extra":1}}"#,
        )),
        "unknown field `extra`",
    );
    malformed(
        read_worker_to_harness(&framed(
            br#"{"kind":"ws_connect_error","frame":{"stream_id":1,"kind":{"kind":"interrupted","frame":{"detail":"x","extra":1}}}}"#,
        )),
        "unknown field `extra`",
    );
    malformed(
        read_harness_to_worker(&framed(
            br#"{"kind":"hello","frame":{"protocol":1,"source_digest":"ab","extra":1}}"#,
        )),
        "unknown field `extra`",
    );
    malformed(
        read_harness_to_worker(&framed(
            br#"{"kind":"observation","frame":{"kind":"model_call_started","text":null,"class":"milestone","extra":1}}"#,
        )),
        "unknown field `extra`",
    );
    // Untrusted / arbitrary observation kind strings are refused fail-closed.
    malformed(
        read_harness_to_worker(&framed(
            br#"{"kind":"observation","frame":{"kind":"vendor_custom_event","text":null,"class":"milestone"}}"#,
        )),
        "unknown variant",
    );
    malformed(
        read_harness_to_worker(&framed(
            br#"{"kind":"http_cancel","frame":{"stream_id":1},"extra":1}"#,
        )),
        envelope,
    );
    // Cross-direction variant is refused.
    malformed(
        read_worker_to_harness(&framed(
            br#"{"kind":"http_cancel","frame":{"stream_id":1}}"#,
        )),
        "unknown variant",
    );
    malformed(
        read_harness_to_worker(&framed(br#"{"kind":"cancel"}"#)),
        "unknown variant",
    );
    // Every frame in both directions rejects extra envelope & inner fields.
    for frame in every_worker_to_harness_frame() {
        let value = serde_json::to_value(&frame).unwrap();
        let mut outer = value.clone();
        outer["extra"] = serde_json::json!(1);
        malformed(
            read_worker_to_harness(&framed(&serde_json::to_vec(&outer).unwrap())),
            envelope,
        );
        if let Some(obj) = value.get("frame").and_then(serde_json::Value::as_object)
            && !obj.is_empty()
        {
            let mut inner = value;
            inner["frame"]["extra"] = serde_json::json!(1);
            malformed(
                read_worker_to_harness(&framed(&serde_json::to_vec(&inner).unwrap())),
                "unknown field `extra`",
            );
        }
    }
    for frame in every_harness_to_worker_frame() {
        let value = serde_json::to_value(&frame).unwrap();
        let mut outer = value.clone();
        outer["extra"] = serde_json::json!(1);
        malformed(
            read_harness_to_worker(&framed(&serde_json::to_vec(&outer).unwrap())),
            envelope,
        );
        if let Some(obj) = value.get("frame").and_then(serde_json::Value::as_object)
            && !obj.is_empty()
        {
            let mut inner = value;
            inner["frame"]["extra"] = serde_json::json!(1);
            malformed(
                read_harness_to_worker(&framed(&serde_json::to_vec(&inner).unwrap())),
                "unknown field `extra`",
            );
        }
    }
}

#[test]
fn missing_option_fields_are_refused() {
    // RunTurn Option fields: model, effort, output_schema, provider.
    let run_turn = serde_json::to_value(&every_worker_to_harness_frame()[0]).unwrap();
    for key in ["model", "effort", "output_schema", "provider"] {
        let mut absent = run_turn.clone();
        absent["frame"].as_object_mut().unwrap().remove(key);
        malformed(
            read_worker_to_harness(&framed(&serde_json::to_vec(&absent).unwrap())),
            &format!("missing field `{key}`"),
        );
    }

    // WireProviderProfile::Openrouter Option field: app_title.
    let mut absent_title = run_turn;
    absent_title["frame"]["provider"]["frame"]
        .as_object_mut()
        .unwrap()
        .remove("app_title");
    malformed(
        read_worker_to_harness(&framed(&serde_json::to_vec(&absent_title).unwrap())),
        "missing field `app_title`",
    );

    // Observation Option field: text.
    let obs = serde_json::to_value(HarnessToWorker::Observation {
        kind: WireObservationKind::ModelCallStarted,
        text: None,
        class: WireObservationClass::Milestone,
    })
    .unwrap();
    let mut absent_text = obs;
    absent_text["frame"].as_object_mut().unwrap().remove("text");
    malformed(
        read_harness_to_worker(&framed(&serde_json::to_vec(&absent_text).unwrap())),
        "missing field `text`",
    );

    // WireTurnOutcome::Completed Option fields: usage, model, stop_reason.
    let completed = serde_json::to_value(HarnessToWorker::TurnFinished {
        outcome: WireTurnOutcome::Completed {
            response: "ok".into(),
            usage: None,
            model: None,
            response_exceeded: false,
            stop_reason: None,
        },
        acknowledged_cancel: false,
        evidence_events: Vec::new(),
        evidence_dropped: 0,
    })
    .unwrap();
    for key in ["usage", "model", "stop_reason"] {
        let mut absent = completed.clone();
        absent["frame"]["outcome"]["frame"]
            .as_object_mut()
            .unwrap()
            .remove(key);
        malformed(
            read_harness_to_worker(&framed(&serde_json::to_vec(&absent).unwrap())),
            &format!("missing field `{key}`"),
        );
    }

    // WireTurnOutcome::Cancelled Option field: usage.
    let cancelled = serde_json::to_value(HarnessToWorker::TurnFinished {
        outcome: WireTurnOutcome::Cancelled { usage: None },
        acknowledged_cancel: true,
        evidence_events: Vec::new(),
        evidence_dropped: 0,
    })
    .unwrap();
    let mut absent_usage = cancelled;
    absent_usage["frame"]["outcome"]["frame"]
        .as_object_mut()
        .unwrap()
        .remove("usage");
    malformed(
        read_harness_to_worker(&framed(&serde_json::to_vec(&absent_usage).unwrap())),
        "missing field `usage`",
    );
}

#[test]
fn stream_codec_round_trips_across_one_byte_and_exact_64kib_boundaries() {
    let all_frames = every_harness_to_worker_frame();

    // 1. Encode all frames into chunks and feed through decoder 1 byte at a time.
    let mut one_byte_stream = Vec::new();
    for frame in &all_frames {
        let chunks = encode_harness_frame_chunks(frame).unwrap();
        assert!(!chunks.is_empty());
        for chunk in chunks {
            assert!(chunk.as_bytes().len() <= MAX_CHUNK_BYTES);
            one_byte_stream.extend_from_slice(chunk.as_bytes());
        }
    }
    let mut decoder = HarnessFrameDecoder::new();
    let mut received = Vec::new();
    for &byte in &one_byte_stream {
        let chunk = Chunk::new(vec![byte]).unwrap();
        received.extend(decoder.push_chunk::<HarnessToWorker>(&chunk).unwrap());
    }
    assert_eq!(received, all_frames);
    assert!(!decoder.has_partial());
    assert!(!decoder.is_poisoned());
    assert!(decoder.finish().is_ok());

    // 2. Construct frames whose total encoded size lands on exact 64 KiB - 1,
    //    exact 64 KiB, 64 KiB + 1, and exact 2 * 64 KiB boundaries.
    let base_overhead = encode_frame(&HarnessToWorker::WsSendText {
        stream_id: 1,
        text: String::new(),
    })
    .unwrap()
    .len();
    for target_total in [
        MAX_CHUNK_BYTES - 1,
        MAX_CHUNK_BYTES,
        MAX_CHUNK_BYTES + 1,
        MAX_CHUNK_BYTES * 2,
        MAX_CHUNK_BYTES * 2 + 17,
    ] {
        let pad = target_total - base_overhead;
        let frame = HarnessToWorker::WsSendText {
            stream_id: 1,
            text: "a".repeat(pad),
        };
        let encoded = encode_frame(&frame).unwrap();
        assert_eq!(encoded.len(), target_total);

        let chunks = encode_harness_frame_chunks(&frame).unwrap();
        let expected_chunks = target_total.div_ceil(MAX_CHUNK_BYTES);
        assert_eq!(chunks.len(), expected_chunks);
        for chunk in &chunks[..chunks.len() - 1] {
            assert_eq!(chunk.as_bytes().len(), MAX_CHUNK_BYTES);
        }

        let mut dec = HarnessFrameDecoder::new();
        let mut out = Vec::new();
        for chunk in &chunks {
            out.extend(dec.push_chunk::<HarnessToWorker>(chunk).unwrap());
        }
        assert_eq!(out, vec![frame]);
        assert!(dec.finish().is_ok());
    }

    // 3. Multiple frames coalesced into a single chunk decode in order.
    let pair = vec![
        WorkerToHarness::Cancel,
        WorkerToHarness::WsClosed {
            stream_id: 9,
            detail: "eof".into(),
        },
    ];
    let mut combined = encode_frame(&pair[0]).unwrap();
    combined.extend_from_slice(&encode_frame(&pair[1]).unwrap());
    let mut dec = HarnessFrameDecoder::new();
    let got = dec
        .push_chunk::<WorkerToHarness>(&Chunk::new(combined).unwrap())
        .unwrap();
    assert_eq!(got, pair);
    assert!(dec.finish().is_ok());
}

#[test]
fn stream_decoder_refuses_zero_len_oversize_truncated_and_poisons() {
    // Zero-length header refused immediately and poisons decoder.
    let mut dec = HarnessFrameDecoder::new();
    assert!(matches!(
        dec.push_chunk::<WorkerToHarness>(&Chunk::new(vec![0, 0, 0, 0]).unwrap()),
        Err(FrameError::EmptyBody)
    ));
    assert!(dec.is_poisoned());
    assert!(dec.finish().is_err());
    assert!(matches!(
        dec.push_chunk::<WorkerToHarness>(&Chunk::new(encode_frame(&WorkerToHarness::Cancel).unwrap()).unwrap()),
        Err(FrameError::Malformed(msg)) if msg.contains("poisoned")
    ));

    // Oversize header (MAX_FRAME_BYTES + 1) refused on header completion BEFORE
    // reading or allocating body bytes (header split 2 + 2 bytes).
    let over = u32::try_from(MAX_FRAME_BYTES + 1).unwrap().to_be_bytes();
    let mut dec = HarnessFrameDecoder::new();
    assert!(
        dec.push_chunk::<WorkerToHarness>(&Chunk::new(over[..2].to_vec()).unwrap())
            .unwrap()
            .is_empty()
    );
    assert!(dec.has_partial());
    assert!(matches!(
        dec.push_chunk::<WorkerToHarness>(&Chunk::new(over[2..].to_vec()).unwrap()),
        Err(FrameError::BodyTooLarge { declared, ceiling })
            if declared == MAX_FRAME_BYTES + 1 && ceiling == MAX_FRAME_BYTES
    ));
    assert!(dec.is_poisoned());

    // Oversize encode is refused on the write side too.
    let huge = WorkerToHarness::WsRecvText {
        stream_id: 1,
        text: "x".repeat(MAX_FRAME_BYTES),
    };
    assert!(matches!(
        encode_harness_frame_chunks(&huge),
        Err(FrameError::BodyTooLarge { .. })
    ));

    // Truncated header / truncated body refused by finish().
    let mut dec = HarnessFrameDecoder::new();
    dec.push_bytes::<WorkerToHarness>(&[0, 0]).unwrap();
    assert!(dec.has_partial());
    malformed(dec.finish(), "inside a frame header");

    let valid = encode_frame(&WorkerToHarness::Cancel).unwrap();
    let mut dec = HarnessFrameDecoder::new();
    dec.push_bytes::<WorkerToHarness>(&valid[..valid.len() - 1])
        .unwrap();
    assert!(dec.has_partial());
    malformed(dec.finish(), "inside a frame body");
}

fn workspace_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
}

fn recompute_harness_digest(
    files: &[(String, Vec<u8>)],
    pins: &[(String, String, String)],
) -> String {
    fn hash_bytes(hasher: &mut blake3::Hasher, bytes: &[u8]) {
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    let mut hasher = blake3::Hasher::new();
    for (relative, contents) in files {
        hash_bytes(&mut hasher, relative.as_bytes());
        hash_bytes(&mut hasher, contents);
    }
    hash_bytes(&mut hasher, b"kata.harness.nanocode_pins.v1");
    hasher.update(&(pins.len() as u64).to_le_bytes());
    for (name, git, rev) in pins {
        hash_bytes(&mut hasher, name.as_bytes());
        hash_bytes(&mut hasher, git.as_bytes());
        hash_bytes(&mut hasher, rev.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

fn walk_root(path: &Path, relative: &str, out: &mut Vec<(String, PathBuf)>) {
    let meta = std::fs::symlink_metadata(path).unwrap();
    if meta.is_file() {
        out.push((relative.to_owned(), path.to_path_buf()));
        return;
    }
    assert!(meta.is_dir());
    for entry in std::fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        walk_root(&entry.path(), &format!("{relative}/{name}"), out);
    }
}

fn read_workspace_nanocode_pins(workspace: &Path) -> Vec<(String, String, String)> {
    let manifest: toml::Table = std::fs::read_to_string(workspace.join("Cargo.toml"))
        .unwrap()
        .parse()
        .unwrap();
    let deps = manifest["workspace"]["dependencies"].as_table().unwrap();
    let mut pins: Vec<(String, String, String)> = deps
        .iter()
        .filter(|(name, _)| name.starts_with("nanocode-"))
        .filter_map(|(name, spec)| {
            let table = spec.as_table()?;
            let git = table.get("git")?.as_str()?;
            let rev = table.get("rev")?.as_str()?;
            Some((name.clone(), git.to_owned(), rev.to_owned()))
        })
        .collect();
    pins.sort();
    pins
}

#[test]
fn the_harness_source_digest_matches_independent_recomputation_and_moves_on_every_root() {
    let workspace = workspace_root();
    let roots: Vec<&str> = env!("KATA_HARNESS_SOURCE_ROOTS").split(',').collect();
    let mut file_paths = Vec::new();
    for root in &roots {
        walk_root(&workspace.join(root), root, &mut file_paths);
    }
    file_paths.sort();
    let files: Vec<(String, Vec<u8>)> = file_paths
        .into_iter()
        .map(|(rel, path)| (rel, std::fs::read(path).unwrap()))
        .collect();
    let pins = read_workspace_nanocode_pins(workspace);
    assert!(!pins.is_empty());

    assert_eq!(
        HARNESS_SOURCE_DIGEST,
        recompute_harness_digest(&files, &pins)
    );

    // Flipping a byte in every covered root produces a distinct digest.
    let sample_files = [
        "crates/harness-protocol/Cargo.toml",
        "crates/harness-protocol/src/lib.rs",
        "crates/agent-nanocode/Cargo.toml",
        "crates/agent-nanocode/src/lib.rs",
        "crates/code-mode-host/Cargo.toml",
        "crates/code-mode-host/src/lib.rs",
        "vendor/nanocode-code-mode-engine/Cargo.toml",
        "vendor/nanocode-code-mode-engine.patch",
    ];
    let mut seen = std::collections::BTreeSet::from([HARNESS_SOURCE_DIGEST.to_owned()]);
    for sample in sample_files {
        let mut mutated = files.clone();
        let entry = mutated
            .iter_mut()
            .find(|(rel, _)| rel == sample)
            .unwrap_or_else(|| panic!("{sample} is missing from HARNESS_SOURCE_DIGEST inputs"));
        entry.1[0] ^= 1;
        assert!(
            seen.insert(recompute_harness_digest(&mutated, &pins)),
            "flipping {sample} failed to move HARNESS_SOURCE_DIGEST"
        );
    }

    // Moving the pinned nanocode rev in root Cargo.toml moves the digest too.
    let mut mutated_pins = pins;
    mutated_pins[0].2 = "0".repeat(40);
    assert!(
        seen.insert(recompute_harness_digest(&files, &mutated_pins)),
        "moving the pinned nanocode rev failed to move HARNESS_SOURCE_DIGEST"
    );
}

#[test]
fn wire_provider_profile_strips_all_urls_and_account_ids_and_enforces_strict_decode() {
    let canaries = [
        "https://secret-proxy.internal:8443/v1",
        "https://app.internal.example",
        "cf-acct-secret-99",
        "cf-gw-secret-42",
        "cf-byok-secret-alias",
        "gcp-secret-project-1",
        "us-central1-secret",
    ];
    let configs = vec![
        AgentProviderConfig::Openrouter {
            api: Some(OpenAiGatewayApi::Chat),
            base_url: Some(canaries[0].into()),
            app_title: Some("Kata Runner".into()),
            app_url: Some(canaries[1].into()),
        },
        AgentProviderConfig::Openrouter {
            api: None,
            base_url: Some(canaries[0].into()),
            app_title: None,
            app_url: Some(canaries[1].into()),
        },
        AgentProviderConfig::Vercel {
            base_url: Some(canaries[0].into()),
        },
        AgentProviderConfig::Cloudflare {
            account_id: canaries[2].into(),
            gateway_id: Some(canaries[3].into()),
            api: Some(OpenAiGatewayApi::Chat),
            base_url: Some(canaries[0].into()),
        },
        AgentProviderConfig::Cloudflare {
            account_id: canaries[2].into(),
            gateway_id: None,
            api: None,
            base_url: Some(canaries[0].into()),
        },
        AgentProviderConfig::CloudflareGateway {
            account_id: canaries[2].into(),
            gateway_id: canaries[3].into(),
            byok_alias: Some(canaries[4].into()),
            base_url: Some(canaries[0].into()),
        },
        AgentProviderConfig::OpencodeGo {
            api: Some(OpenAiGatewayApi::Chat),
            base_url: Some(canaries[0].into()),
        },
        AgentProviderConfig::OpencodeGo {
            api: None,
            base_url: Some(canaries[0].into()),
        },
        AgentProviderConfig::CustomEndpoint {
            base_url: canaries[0].into(),
        },
        AgentProviderConfig::AntigravityGateway {
            base_url: canaries[0].into(),
        },
        AgentProviderConfig::Vertex {
            project: canaries[5].into(),
            location: Some(canaries[6].into()),
            base_url: Some(canaries[0].into()),
        },
        AgentProviderConfig::VertexExpress {
            base_url: Some(canaries[0].into()),
        },
        AgentProviderConfig::GoogleAiPlan {
            base_url: Some(canaries[0].into()),
        },
    ];

    for config in &configs {
        let profile = WireProviderProfile::from_agent_provider_config(config);
        assert_eq!(
            profile.uses_chat_completions(),
            config.uses_chat_completions()
        );
        let json = serde_json::to_string(&profile).unwrap();
        for canary in canaries {
            assert!(
                !json.contains(canary),
                "WireProviderProfile leaked host/account canary {canary:?}: {json}"
            );
        }
        assert_eq!(
            serde_json::from_str::<WireProviderProfile>(&json).unwrap(),
            profile
        );
    }

    // URL / account fields smuggled on the wire are refused fail-closed.
    for smuggled in [
        r#"{"kind":"openrouter","frame":{"api":"chat","app_title":null,"base_url":"https://evil"}}"#,
        r#"{"kind":"openrouter","frame":{"api":"chat","app_title":null,"app_url":"https://evil"}}"#,
        r#"{"kind":"cloudflare","frame":{"api":"responses","account_id":"acct"}}"#,
        r#"{"kind":"custom_endpoint","frame":{"base_url":"https://evil"}}"#,
        r#"{"kind":"vertex","frame":{"project":"proj"}}"#,
    ] {
        assert!(
            serde_json::from_str::<WireProviderProfile>(smuggled).is_err(),
            "expected smuggled provider payload to be refused: {smuggled}"
        );
    }
}

#[test]
fn wire_observation_kind_round_trips_and_rejects_untrusted_tags() {
    let mut seen = std::collections::BTreeSet::new();
    for kind in WireObservationKind::ALL {
        let tag = kind.as_static_str();
        assert!(seen.insert(tag), "duplicate observation tag {tag:?}");
        assert_eq!(WireObservationKind::from_static_str(tag), Some(kind));
        let encoded = serde_json::to_string(&kind).unwrap();
        assert_eq!(encoded, format!("\"{tag}\""));
        assert_eq!(
            serde_json::from_str::<WireObservationKind>(&encoded).unwrap(),
            kind
        );
    }
    assert_eq!(seen.len(), WireObservationKind::ALL.len());

    for untrusted in ["", "unknown", "vendor.custom", "ModelCallStarted"] {
        assert_eq!(WireObservationKind::from_static_str(untrusted), None);
        assert!(
            serde_json::from_str::<WireObservationKind>(&format!("\"{untrusted}\"")).is_err(),
            "expected untrusted observation kind {untrusted:?} to fail decode"
        );
    }
}
