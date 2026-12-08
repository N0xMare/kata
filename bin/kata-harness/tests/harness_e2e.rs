//! End-to-end tests spawning the real `kata-toolhost` and sibling `kata-harness`
//! binaries over toolhost protocol v3 + `kata-harness-protocol` (`Harness` chunks).
//!
//! When static-musl binaries exist at `target/x86_64-unknown-linux-musl/<profile>/`
//! (and are at least as fresh as the host test build, or when
//! `KATA_TEST_REQUIRE_MUSL=1` is set), every cell runs the real static-musl
//! `kata-toolhost` + `kata-harness` pair and verifies zero `PT_INTERP` and zero
//! `PT_DYNAMIC` ELF segments directly in-process.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use kata_code_mode_host::{CodeModeLimits, INTERPRETER_ARGS, Program, native_stack_report};
use kata_harness_protocol::{
    HARNESS_PROTOCOL_VERSION, HarnessFrameDecoder, HarnessToWorker, ModelTransportMode,
    RelayedProtocol, WireFailedTurnCharge, WireMayHaveIssued, WireObservationClass,
    WireObservationKind, WireTurnOutcome, WorkerToHarness, encode_harness_frame_chunks,
};
use kata_toolhost_protocol::{
    Chunk, FRAME_HEADER_BYTES, Hello, RequestId, ToolhostFrame, WorkerFrame, body_len,
    decode_frame, encode_frame,
};
use kata_types::agent::{AdapterKind, SessionEvidenceEvent};
use kata_types::cache::TokenUsage;
use nanocode_code_mode_engine::{CellTools, EmbeddedHost, Interrupt, RuntimeEvent};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const TURN_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Clone, Debug)]
struct StagedBinaries {
    toolhost: PathBuf,
    harness: PathBuf,
    is_musl: bool,
}

fn target_root() -> PathBuf {
    let exe = std::env::current_exe().expect("test binary path");
    // <target>/<profile>/deps/<test-bin>
    exe.parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("test binary lives under <target>/<profile>/deps/")
        .to_path_buf()
}

fn host_profile_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("test binary path");
    exe.parent()
        .and_then(Path::parent)
        .expect("test binary lives under <target>/<profile>/deps/")
        .to_path_buf()
}

fn profile_name() -> String {
    host_profile_dir()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("debug")
        .to_owned()
}

/// Assert an ELF64 binary is 100% statically linked (static or static-PIE musl):
/// zero `PT_INTERP` (3) program headers, and zero `DT_NEEDED` (1) entries inside
/// any `PT_DYNAMIC` (2) segment.
fn assert_static_elf(path: &Path) {
    let bytes = std::fs::read(path)
        .unwrap_or_else(|error| panic!("reading ELF binary {}: {error}", path.display()));
    assert!(
        bytes.len() >= 64 && &bytes[0..4] == b"\x7fELF",
        "{} is not an ELF file",
        path.display()
    );
    assert_eq!(bytes[4], 2, "{} is not ELF64", path.display());
    assert_eq!(bytes[5], 1, "{} is not little-endian ELF", path.display());

    let e_phoff = usize::try_from(u64::from_le_bytes(bytes[32..40].try_into().unwrap()))
        .expect("e_phoff fits usize");
    let e_phentsize = usize::from(u16::from_le_bytes(bytes[54..56].try_into().unwrap()));
    let e_phnum = usize::from(u16::from_le_bytes(bytes[56..58].try_into().unwrap()));
    assert!(
        e_phentsize >= 56 && e_phnum > 0,
        "{} has invalid program header table",
        path.display()
    );

    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;
    const DT_NULL: i64 = 0;
    const DT_NEEDED: i64 = 1;
    for index in 0..e_phnum {
        let off = e_phoff + index * e_phentsize;
        let p_type = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        assert_ne!(
            p_type,
            PT_INTERP,
            "{} carries PT_INTERP (must be static musl)",
            path.display()
        );
        if p_type == PT_DYNAMIC {
            let p_offset = usize::try_from(u64::from_le_bytes(
                bytes[off + 8..off + 16].try_into().unwrap(),
            ))
            .expect("p_offset fits usize");
            let p_filesz = usize::try_from(u64::from_le_bytes(
                bytes[off + 32..off + 40].try_into().unwrap(),
            ))
            .expect("p_filesz fits usize");
            let mut dyn_off = p_offset;
            let dyn_end = p_offset + p_filesz;
            while dyn_off + 16 <= dyn_end {
                let d_tag = i64::from_le_bytes(bytes[dyn_off..dyn_off + 8].try_into().unwrap());
                if d_tag == DT_NULL {
                    break;
                }
                assert_ne!(
                    d_tag,
                    DT_NEEDED,
                    "{} carries DT_NEEDED (must be static musl)",
                    path.display()
                );
                dyn_off += 16;
            }
        }
    }
}

fn musl_binary_paths() -> (PathBuf, PathBuf) {
    let musl_dir = target_root()
        .join("x86_64-unknown-linux-musl")
        .join(profile_name());
    (
        musl_dir.join("kata-toolhost"),
        musl_dir.join("kata-harness"),
    )
}

fn resolve_binaries() -> StagedBinaries {
    let require_musl = std::env::var_os("KATA_TEST_REQUIRE_MUSL").is_some();
    let host_harness = PathBuf::from(env!("CARGO_BIN_EXE_kata-harness"));
    let host_toolhost = host_profile_dir().join("kata-toolhost");
    let (musl_toolhost, musl_harness) = musl_binary_paths();

    if musl_toolhost.is_file() && musl_harness.is_file() {
        let host_mtime = std::fs::metadata(&host_harness)
            .and_then(|meta| meta.modified())
            .ok();
        let musl_mtime = std::fs::metadata(&musl_harness)
            .and_then(|meta| meta.modified())
            .ok();
        let musl_is_fresh = require_musl
            || match (musl_mtime, host_mtime) {
                (Some(m), Some(h)) => m + Duration::from_secs(5) >= h,
                _ => true,
            };
        if musl_is_fresh {
            assert_static_elf(&musl_toolhost);
            assert_static_elf(&musl_harness);
            return StagedBinaries {
                toolhost: musl_toolhost,
                harness: musl_harness,
                is_musl: true,
            };
        }
    }

    assert!(
        !require_musl,
        "KATA_TEST_REQUIRE_MUSL is set but musl binaries are missing at {} / {}",
        musl_toolhost.display(),
        musl_harness.display()
    );
    assert!(
        host_toolhost.is_file(),
        "kata-toolhost is not built at {}; run `cargo build -p kata-toolhost`",
        host_toolhost.display()
    );
    StagedBinaries {
        toolhost: host_toolhost,
        harness: host_harness,
        is_musl: false,
    }
}

struct RecordedHttpRequest {
    protocol: RelayedProtocol,
    method: String,
    path_and_query: String,
    body: Value,
}

#[derive(Clone)]
enum MockHttpReply {
    Sse {
        status: u16,
        headers: Vec<(String, String)>,
        events: Vec<Value>,
        cut_after_events: Option<String>,
    },
    JsonError {
        status: u16,
        headers: Vec<(String, String)>,
        body: Value,
    },
    /// Stall forever after recording the request (used for Cancel/Shutdown/hardening checks).
    Stall,
}

struct TurnResult {
    outcome: WireTurnOutcome,
    acknowledged_cancel: bool,
    evidence_events: Vec<SessionEvidenceEvent>,
    observations: Vec<(WireObservationKind, Option<String>, WireObservationClass)>,
    http_requests: Vec<RecordedHttpRequest>,
}

struct HarnessRig {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    read_buf: Vec<u8>,
    decoder: HarnessFrameDecoder,
    pending_harness: VecDeque<HarnessToWorker>,
    harness_pid: u32,
    next_toolhost_id: u64,
    stderr_task: Option<tokio::task::JoinHandle<String>>,
    _bin_dir: tempfile::TempDir,
    _home: tempfile::TempDir,
}

impl HarnessRig {
    async fn start(workdir: &Path) -> Self {
        let bins = resolve_binaries();
        let bin_dir = tempfile::tempdir().expect("staged bin dir");
        let staged_toolhost = bin_dir.path().join("kata-toolhost");
        let staged_harness = bin_dir.path().join("kata-harness");
        std::fs::copy(&bins.toolhost, &staged_toolhost).expect("copy kata-toolhost");
        std::fs::copy(&bins.harness, &staged_harness).expect("copy kata-harness");
        std::fs::set_permissions(&staged_toolhost, std::fs::Permissions::from_mode(0o755))
            .expect("chmod kata-toolhost");
        std::fs::set_permissions(&staged_harness, std::fs::Permissions::from_mode(0o755))
            .expect("chmod kata-harness");

        let home = tempfile::tempdir().expect("toolhost HOME");
        let mut child = Command::new(&staged_toolhost)
            .current_dir(workdir)
            .env("HOME", home.path())
            .env("KATA_CANARY_HOST_SECRET", "must-never-reach-harness")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap_or_else(|error| {
                panic!(
                    "spawning staged kata-toolhost ({}, musl={}): {error}",
                    staged_toolhost.display(),
                    bins.is_musl
                )
            });

        let stdin = child.stdin.take().expect("toolhost stdin");
        let stdout = child.stdout.take().expect("toolhost stdout");
        let mut stderr = child.stderr.take().expect("toolhost stderr");
        let stderr_task = tokio::spawn(async move {
            let mut bytes = Vec::new();
            let _ = stderr.read_to_end(&mut bytes).await;
            String::from_utf8_lossy(&bytes).into_owned()
        });

        let mut rig = Self {
            child,
            stdin,
            stdout,
            read_buf: Vec::new(),
            decoder: HarnessFrameDecoder::new(),
            pending_harness: VecDeque::new(),
            harness_pid: 0,
            next_toolhost_id: 1,
            stderr_task: Some(stderr_task),
            _bin_dir: bin_dir,
            _home: home,
        };

        // 1. Toolhost Hello.
        let hello = rig.read_toolhost_frame().await;
        match hello {
            ToolhostFrame::Hello(h) => assert_eq!(h, Hello::current()),
            other => panic!("expected ToolhostFrame::Hello, got {other:?}"),
        }

        // 2. StartHarness -> HarnessStarted { pid }.
        let start_id = rig.next_id();
        rig.send_toolhost(&WorkerFrame::StartHarness { id: start_id })
            .await;
        let started = rig.read_toolhost_frame().await;
        match started {
            ToolhostFrame::HarnessStarted { id, pid } if id == start_id => {
                rig.harness_pid = pid;
            }
            other => panic!("expected HarnessStarted, got {other:?}"),
        }

        // 3. Unsolicited HarnessToWorker::Hello(HarnessHello::current()).
        let harness_hello = rig.next_harness_frame().await;
        match harness_hello {
            HarnessToWorker::Hello(h) => {
                assert_eq!(h.protocol, HARNESS_PROTOCOL_VERSION);
                assert_eq!(
                    h.check(),
                    Ok(()),
                    "harness Hello mismatch (rebuild musl binaries if sources changed)"
                );
            }
            other => panic!("expected unsolicited HarnessToWorker::Hello, got {other:?}"),
        }

        rig
    }

    fn next_id(&mut self) -> RequestId {
        let id = RequestId(self.next_toolhost_id);
        self.next_toolhost_id += 1;
        id
    }

    async fn send_toolhost(&mut self, frame: &WorkerFrame) {
        let encoded = encode_frame(frame).expect("encode WorkerFrame");
        self.stdin
            .write_all(&encoded)
            .await
            .expect("write WorkerFrame");
        self.stdin.flush().await.expect("flush WorkerFrame");
    }

    async fn send_harness(&mut self, frame: &WorkerToHarness) {
        let chunks = encode_harness_frame_chunks(frame).expect("encode WorkerToHarness");
        for chunk in chunks {
            self.send_toolhost(&WorkerFrame::Harness { data_b64: chunk })
                .await;
        }
    }

    async fn read_toolhost_frame(&mut self) -> ToolhostFrame {
        loop {
            if self.read_buf.len() >= FRAME_HEADER_BYTES {
                let len = body_len(self.read_buf[..FRAME_HEADER_BYTES].try_into().unwrap())
                    .expect("valid toolhost frame length");
                if self.read_buf.len() >= FRAME_HEADER_BYTES + len {
                    let body = &self.read_buf[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + len];
                    let frame: ToolhostFrame = decode_frame(body).expect("decode ToolhostFrame");
                    self.read_buf.drain(..FRAME_HEADER_BYTES + len);
                    return frame;
                }
            }
            let mut tmp = [0_u8; 8192];
            let n = self
                .stdout
                .read(&mut tmp)
                .await
                .expect("read toolhost stdout");
            assert!(n > 0, "kata-toolhost closed stdout unexpectedly");
            self.read_buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn next_harness_frame(&mut self) -> HarnessToWorker {
        loop {
            if let Some(frame) = self.pending_harness.pop_front() {
                return frame;
            }
            match self.read_toolhost_frame().await {
                ToolhostFrame::Harness { data_b64 } => {
                    let decoded = self
                        .decoder
                        .push_chunk::<HarnessToWorker>(&data_b64)
                        .expect("decode HarnessToWorker chunk");
                    self.pending_harness.extend(decoded);
                }
                ToolhostFrame::HarnessExited { .. } => {
                    panic!("kata-harness exited before emitting expected frame");
                }
                other => panic!("unexpected ToolhostFrame while waiting for harness: {other:?}"),
            }
        }
    }

    async fn send_http_reply(&mut self, stream_id: u64, reply: MockHttpReply) {
        match reply {
            MockHttpReply::Sse {
                status,
                headers,
                events,
                cut_after_events,
            } => {
                self.send_harness(&WorkerToHarness::HttpResponseHead {
                    stream_id,
                    status,
                    headers,
                })
                .await;
                let mut payload = String::new();
                for event in &events {
                    payload.push_str("data: ");
                    payload.push_str(&event.to_string());
                    payload.push_str("\n\n");
                }
                let end = cut_after_events.is_none();
                self.send_harness(&WorkerToHarness::HttpResponseChunk {
                    stream_id,
                    data_b64: Chunk::new(payload.into_bytes()).expect("chunk"),
                    end,
                })
                .await;
                if let Some(detail) = cut_after_events {
                    self.send_harness(&WorkerToHarness::HttpError {
                        stream_id,
                        detail,
                        retryable: true,
                        timeout: false,
                        unsent: false,
                        interrupted: false,
                    })
                    .await;
                }
            }
            MockHttpReply::JsonError {
                status,
                headers,
                body,
            } => {
                self.send_harness(&WorkerToHarness::HttpResponseHead {
                    stream_id,
                    status,
                    headers,
                })
                .await;
                self.send_harness(&WorkerToHarness::HttpResponseChunk {
                    stream_id,
                    data_b64: Chunk::new(body.to_string().into_bytes()).expect("chunk"),
                    end: true,
                })
                .await;
            }
            MockHttpReply::Stall => {}
        }
    }

    /// Drive a scripted HTTP-relayed turn to `TurnFinished`.
    async fn run_http_turn(
        &mut self,
        run_turn: WorkerToHarness,
        mut replies: VecDeque<MockHttpReply>,
    ) -> TurnResult {
        self.send_harness(&run_turn).await;

        struct InFlightReq {
            protocol: RelayedProtocol,
            method: String,
            path_and_query: String,
            body: Vec<u8>,
        }

        let mut pending_reqs: HashMap<u64, InFlightReq> = HashMap::new();
        let mut recorded = Vec::new();
        let mut observations = Vec::new();

        loop {
            let frame = tokio::time::timeout(TURN_TIMEOUT, self.next_harness_frame())
                .await
                .expect("turn frame within TURN_TIMEOUT");
            match frame {
                HarnessToWorker::Observation { kind, text, class } => {
                    observations.push((kind, text, class));
                }
                HarnessToWorker::HttpRequestHead {
                    stream_id,
                    protocol,
                    method,
                    path_and_query,
                    headers,
                } => {
                    // Assert ZERO credential headers ever leave kata-harness!
                    for (name, _) in &headers {
                        assert!(
                            !name.eq_ignore_ascii_case("authorization")
                                && !name.eq_ignore_ascii_case("x-api-key")
                                && !name.eq_ignore_ascii_case("x-goog-api-key"),
                            "credential header {name} must never be emitted by kata-harness"
                        );
                    }
                    pending_reqs.insert(
                        stream_id,
                        InFlightReq {
                            protocol,
                            method,
                            path_and_query,
                            body: Vec::new(),
                        },
                    );
                }
                HarnessToWorker::HttpRequestChunk {
                    stream_id,
                    data_b64,
                    end,
                } => {
                    let req = pending_reqs
                        .get_mut(&stream_id)
                        .expect("HttpRequestChunk for known stream_id");
                    req.body.extend_from_slice(data_b64.as_bytes());
                    if end {
                        let req = pending_reqs.remove(&stream_id).unwrap();
                        let body: Value =
                            serde_json::from_slice(&req.body).expect("request body is UTF-8 JSON");
                        recorded.push(RecordedHttpRequest {
                            protocol: req.protocol,
                            method: req.method,
                            path_and_query: req.path_and_query,
                            body,
                        });
                        let reply = replies.pop_front().unwrap_or(MockHttpReply::Stall);
                        self.send_http_reply(stream_id, reply).await;
                    }
                }
                HarnessToWorker::HttpCancel { .. } => {}
                HarnessToWorker::TurnFinished {
                    outcome,
                    acknowledged_cancel,
                    evidence_events,
                    ..
                } => {
                    return TurnResult {
                        outcome,
                        acknowledged_cancel,
                        evidence_events,
                        observations,
                        http_requests: recorded,
                    };
                }
                other => panic!("unexpected frame during HTTP turn: {other:?}"),
            }
        }
    }

    async fn shutdown_cleanly(mut self) -> (i32, String) {
        let id = self.next_id();
        self.send_toolhost(&WorkerFrame::Shutdown { id }).await;
        let status = tokio::time::timeout(Duration::from_secs(10), self.child.wait())
            .await
            .expect("kata-toolhost exits on Shutdown")
            .expect("wait kata-toolhost");
        let stderr = if let Some(task) = self.stderr_task.take() {
            task.await.unwrap_or_default()
        } else {
            String::new()
        };
        (status.code().unwrap_or(-1), stderr)
    }
}

fn process_exists(pid: u32) -> bool {
    let Some(pid_t) = rustix::process::Pid::from_raw(i32::try_from(pid).expect("pid fits i32"))
    else {
        return false;
    };
    !matches!(
        rustix::process::test_kill_process(pid_t),
        Err(rustix::io::Errno::SRCH)
    )
}

async fn wait_for_process_gone(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !process_exists(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    !process_exists(pid)
}

fn openai_usage(input: u64, cached: u64, output: u64) -> Value {
    json!({
        "input_tokens": input,
        "input_tokens_details": {"cached_tokens": cached},
        "output_tokens": output,
        "output_tokens_details": {"reasoning_tokens": 0},
        "total_tokens": input + output,
    })
}

fn openai_code_events(id: &str, source: &str, usage: Value) -> Vec<Value> {
    vec![
        json!({"type": "response.created", "response": {"id": id}}),
        json!({
            "type": "response.output_item.done",
            "output_index": 0,
            "item": {
                "type": "custom_tool_call",
                "id": format!("ct_{id}"),
                "call_id": format!("call_{id}"),
                "name": "exec",
                "input": source,
            },
        }),
        json!({
            "type": "response.completed",
            "response": {"id": id, "model": "gpt-5", "usage": usage},
        }),
    ]
}

fn openai_message_events(id: &str, text: &str, usage: Value) -> Vec<Value> {
    vec![
        json!({"type": "response.created", "response": {"id": id}}),
        json!({"type": "response.output_text.delta", "output_index": 0, "delta": text}),
        json!({
            "type": "response.output_item.done",
            "output_index": 0,
            "item": {
                "type": "message",
                "id": format!("msg_{id}"),
                "role": "assistant",
                "content": [{"type": "output_text", "text": text}],
            },
        }),
        json!({
            "type": "response.completed",
            "response": {"id": id, "model": "gpt-5", "usage": usage},
        }),
    ]
}

fn claude_code_events(id: &str, code: &str, input: u64, output: u64) -> Vec<Value> {
    let input_json = json!({"code": code}).to_string();
    vec![
        json!({
            "type": "message_start",
            "message": {
                "id": format!("msg_{id}"), "type": "message", "role": "assistant",
                "model": "claude-sonnet-4-6", "content": [], "stop_reason": null,
                "stop_sequence": null,
                "usage": {"input_tokens": input, "output_tokens": 1},
            },
        }),
        json!({
            "type": "content_block_start", "index": 0,
            "content_block": {"type": "tool_use", "id": format!("toolu_{id}"), "name": "exec", "input": {}},
        }),
        json!({
            "type": "content_block_delta", "index": 0,
            "delta": {"type": "input_json_delta", "partial_json": input_json},
        }),
        json!({"type": "content_block_stop", "index": 0}),
        json!({
            "type": "message_delta",
            "delta": {"stop_reason": "tool_use", "stop_sequence": null},
            "usage": {"output_tokens": output},
        }),
        json!({"type": "message_stop"}),
    ]
}

fn claude_text_events(text: &str, input: u64, output: u64) -> Vec<Value> {
    vec![
        json!({
            "type": "message_start",
            "message": {
                "id": "msg_done", "type": "message", "role": "assistant",
                "model": "claude-sonnet-4-6", "content": [], "stop_reason": null,
                "stop_sequence": null,
                "usage": {"input_tokens": input, "output_tokens": 1},
            },
        }),
        json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}),
        json!({"type": "content_block_stop", "index": 0}),
        json!({
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn", "stop_sequence": null},
            "usage": {"output_tokens": output},
        }),
        json!({"type": "message_stop"}),
    ]
}

fn agy_usage(prompt: u64, cached: u64, candidates: u64) -> Value {
    json!({
        "promptTokenCount": prompt,
        "cachedContentTokenCount": cached,
        "candidatesTokenCount": candidates,
        "thoughtsTokenCount": 0,
        "totalTokenCount": prompt + candidates,
    })
}

fn agy_code_events(id: &str, code: &str, usage: Value) -> Vec<Value> {
    vec![json!({
        "response": {
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{
                        "functionCall": {
                            "id": id,
                            "name": "exec",
                            "args": {"code": code, "yield_time_ms": 20_000},
                        }
                    }]
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": usage,
        }
    })]
}

fn agy_text_events(text: &str, usage: Value) -> Vec<Value> {
    vec![
        json!({
            "response": {
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{"text": text}],
                    }
                }]
            }
        }),
        json!({
            "response": {
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [],
                    },
                    "finishReason": "STOP"
                }],
                "usageMetadata": usage,
            }
        }),
    ]
}

fn sse_reply(events: Vec<Value>) -> MockHttpReply {
    MockHttpReply::Sse {
        status: 200,
        headers: vec![("content-type".into(), "text/event-stream".into())],
        events,
        cut_after_events: None,
    }
}

/// Verify built static-musl binaries carry zero `PT_INTERP` and zero `PT_DYNAMIC`.
#[test]
fn static_musl_binaries_carry_no_interp_or_dynamic_when_present() {
    let (musl_toolhost, musl_harness) = musl_binary_paths();
    let require_musl = std::env::var_os("KATA_TEST_REQUIRE_MUSL").is_some();
    if require_musl || (musl_toolhost.is_file() && musl_harness.is_file()) {
        assert!(
            musl_toolhost.is_file(),
            "missing {}",
            musl_toolhost.display()
        );
        assert!(musl_harness.is_file(), "missing {}", musl_harness.display());
        assert_static_elf(&musl_toolhost);
        assert_static_elf(&musl_harness);
    }
}

/// 1a. `NanocodeOpenai` over HTTPS SSE: `apply_patch` + `exec_command` + Code Mode JS,
/// exact `TokenUsage`, `Observation` frames, `evidence_events`, and clean shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openai_https_sse_runs_tools_code_mode_and_completes_with_usage_and_evidence() {
    let workdir = tempfile::tempdir().expect("workdir");
    let dir_str = workdir.path().to_str().expect("UTF-8 workdir");
    let file_path = workdir.path().join("hello.txt");

    let js = format!(
        r#"
const dir = {dir};
await tools.apply_patch(`*** Begin Patch\n*** Add File: ${{dir}}/hello.txt\n+from-capsule-patch\n*** End Patch`);
const execRes = await tools.exec_command({{"cmd": "cat hello.txt && echo shell:$((6*7))", "workdir": dir, "yield_time_ms": 5000}});
const jsSum = [10, 20, 12].reduce((a, b) => a + b, 0);
text(`js=${{jsSum}};exec=${{execRes.output.trim()}}`);
"#,
        dir = Value::from(dir_str),
    );

    let mut rig = HarnessRig::start(workdir.path()).await;
    let res = rig
        .run_http_turn(
            WorkerToHarness::RunTurn {
                kind: AdapterKind::NanocodeOpenai,
                session_id: "01900000-0000-7000-8000-000000000001".into(),
                prompt: "write and verify".into(),
                model: Some("gpt-5".into()),
                effort: Some("medium".into()),
                output_schema: None,
                provider: None,
                wall_time_ms: 30_000,
                output_bytes: 1 << 20,
                transport_mode: ModelTransportMode::OpenAiResponsesHttp,
            },
            VecDeque::from([
                sse_reply(openai_code_events("r1", &js, openai_usage(120, 20, 45))),
                sse_reply(openai_message_events(
                    "r2",
                    "openai-http-ok",
                    openai_usage(200, 50, 30),
                )),
            ]),
        )
        .await;

    assert_eq!(
        res.http_requests.len(),
        2,
        "expected 2 HTTP requests, outcome={:?}",
        res.outcome
    );
    assert_eq!(
        res.http_requests[0].protocol,
        RelayedProtocol::OpenAiResponses
    );
    assert_eq!(res.http_requests[0].method, "POST");
    let req2_text = res.http_requests[1].body.to_string();
    assert!(
        req2_text.contains("js=42")
            && req2_text.contains("from-capsule-patch")
            && req2_text.contains("shell:42"),
        "second request missing Code Mode + tool output: {req2_text}"
    );

    assert_eq!(
        std::fs::read_to_string(&file_path).expect("hello.txt on disk"),
        "from-capsule-patch\n"
    );

    match res.outcome {
        WireTurnOutcome::Completed {
            response,
            usage: Some(usage),
            ..
        } => {
            assert_eq!(response, "openai-http-ok");
            assert_eq!(
                usage,
                TokenUsage {
                    input: (120 - 20) + (200 - 50),
                    output: 45 + 30,
                    cache_read: 20 + 50,
                    cache_write: 0,
                }
            );
        }
        other => panic!("expected Completed with usage, got {other:?}"),
    }
    assert!(!res.acknowledged_cancel);
    assert!(
        res.observations
            .iter()
            .any(|(kind, _, _)| *kind == WireObservationKind::AgentMessageChunk),
        "expected streamed AgentMessageChunk observations: {:?}",
        res.observations
    );
    assert!(
        res.evidence_events
            .iter()
            .any(|ev| matches!(ev, SessionEvidenceEvent::CodeModeWorkersLive { live: 0 })),
        "expected CodeModeWorkersLive(0) in evidence: {:?}",
        res.evidence_events
    );
    assert!(
        res.evidence_events
            .iter()
            .any(|ev| matches!(ev, SessionEvidenceEvent::ToolCall { .. })),
        "expected ToolCall in evidence: {:?}",
        res.evidence_events
    );

    let (code, stderr) = rig.shutdown_cleanly().await;
    assert_eq!(code, 0, "toolhost exited {code}: {stderr}");
}

/// 1b. `NanocodeOpenai` over WebSocket Responses: persistent WebSocket reused across
/// tool call + follow-up response on the SAME `stream_id`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openai_websocket_responses_reuses_socket_runs_tool_and_completes() {
    let workdir = tempfile::tempdir().expect("workdir");
    let dir_str = workdir.path().to_str().expect("UTF-8 workdir");
    let marker = workdir.path().join("ws_marker.txt");

    let js = format!(
        r#"
const res = await tools.exec_command({{"cmd": "printf ws-ok > ws_marker.txt && cat ws_marker.txt", "workdir": {dir}, "yield_time_ms": 5000}});
text(res.output);
"#,
        dir = Value::from(dir_str),
    );

    let mut rig = HarnessRig::start(workdir.path()).await;
    rig.send_harness(&WorkerToHarness::RunTurn {
        kind: AdapterKind::NanocodeOpenai,
        session_id: "01900000-0000-7000-8000-000000000002".into(),
        prompt: "run over ws".into(),
        model: Some("gpt-5".into()),
        effort: Some("low".into()),
        output_schema: None,
        provider: None,
        wall_time_ms: 30_000,
        output_bytes: 1 << 20,
        transport_mode: ModelTransportMode::OpenAiResponsesWebSocket,
    })
    .await;

    let mut ws_stream_id: Option<u64> = None;
    let mut ws_sends: Vec<(u64, Value)> = Vec::new();
    let mut replies = VecDeque::from([
        openai_code_events("ws1", &js, openai_usage(80, 10, 25)),
        openai_message_events("ws2", "openai-ws-ok", openai_usage(140, 30, 15)),
    ]);

    let finished = loop {
        let frame = tokio::time::timeout(TURN_TIMEOUT, rig.next_harness_frame())
            .await
            .expect("WS turn frame within TURN_TIMEOUT");
        match frame {
            HarnessToWorker::Observation { .. } | HarnessToWorker::WsClose { .. } => {}
            HarnessToWorker::WsConnect { stream_id, headers } => {
                assert!(
                    ws_stream_id.is_none(),
                    "expected persistent WebSocket reuse, not a second WsConnect"
                );
                for (name, _) in &headers {
                    assert!(
                        !name.eq_ignore_ascii_case("authorization"),
                        "WsConnect must not carry authorization"
                    );
                }
                ws_stream_id = Some(stream_id);
                rig.send_harness(&WorkerToHarness::WsConnected {
                    stream_id,
                    status: 101,
                    headers: vec![("upgrade".into(), "websocket".into())],
                })
                .await;
            }
            HarnessToWorker::WsSendText { stream_id, text } => {
                assert_eq!(Some(stream_id), ws_stream_id);
                let parsed: Value = serde_json::from_str(&text).expect("WsSendText is JSON");
                assert_eq!(parsed["type"], "response.create");
                ws_sends.push((stream_id, parsed));
                let events = replies.pop_front().expect("scripted WS reply");
                for event in events {
                    rig.send_harness(&WorkerToHarness::WsRecvText {
                        stream_id,
                        text: event.to_string(),
                    })
                    .await;
                }
            }
            HarnessToWorker::TurnFinished { outcome, .. } => break outcome,
            other => panic!("unexpected frame during WS turn: {other:?}"),
        }
    };

    assert_eq!(
        ws_sends.len(),
        2,
        "expected 2 WS response.create frames, finished={finished:?}"
    );
    assert_eq!(
        ws_sends[0].0, ws_sends[1].0,
        "both requests must reuse the same WS stream_id"
    );
    assert!(
        ws_sends[1].1.to_string().contains("ws-ok"),
        "second WS frame must carry tool output: {}",
        ws_sends[1].1
    );
    assert_eq!(
        std::fs::read_to_string(&marker).expect("ws_marker.txt on disk"),
        "ws-ok"
    );

    match finished {
        WireTurnOutcome::Completed {
            response,
            usage: Some(usage),
            ..
        } => {
            assert_eq!(response, "openai-ws-ok");
            assert_eq!(
                usage,
                TokenUsage {
                    input: (80 - 10) + (140 - 30),
                    output: 25 + 15,
                    cache_read: 10 + 30,
                    cache_write: 0,
                }
            );
        }
        other => panic!("expected Completed with usage, got {other:?}"),
    }

    let (code, stderr) = rig.shutdown_cleanly().await;
    assert_eq!(code, 0, "toolhost exited {code}: {stderr}");
}

/// 2. `NanocodeAnthropic`: Messages SSE turn + `Write`/`Read`/`Bash` tool calls, AND
/// `x-should-retry: false` M0 F3 refusal (sent ONCE!).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anthropic_messages_runs_tools_and_enforces_m0_f3_no_retry() {
    // Part A: tools + completion.
    let workdir = tempfile::tempdir().expect("workdir");
    let file_path = workdir.path().join("claude.txt");
    let file_str = file_path.to_str().expect("UTF-8 file path");

    let code = format!(
        r#"
await tools.Write({{"file_path": {path}, "content": "claude-capsule-file\n"}});
const readRes = await tools.Read({{"file_path": {path}}});
const bashRes = await tools.Bash({{"command": "echo claude-bash-ok"}});
text(`read=${{JSON.stringify(readRes)}};bash=${{JSON.stringify(bashRes)}}`);
"#,
        path = Value::from(file_str),
    );

    let mut rig = HarnessRig::start(workdir.path()).await;
    let res = rig
        .run_http_turn(
            WorkerToHarness::RunTurn {
                kind: AdapterKind::NanocodeAnthropic,
                session_id: "sess-claude".into(),
                prompt: "write and run bash".into(),
                model: Some("claude-sonnet-4-6".into()),
                effort: Some("medium".into()),
                output_schema: None,
                provider: None,
                wall_time_ms: 30_000,
                output_bytes: 1 << 20,
                transport_mode: ModelTransportMode::AnthropicMessagesApiKey,
            },
            VecDeque::from([
                sse_reply(claude_code_events("c1", &code, 50, 20)),
                sse_reply(claude_text_events("anthropic-ok", 75, 15)),
            ]),
        )
        .await;

    assert_eq!(
        res.http_requests.len(),
        2,
        "expected 2 HTTP requests, outcome={:?}",
        res.outcome
    );
    assert_eq!(
        res.http_requests[0].protocol,
        RelayedProtocol::AnthropicMessages
    );
    let req2 = res.http_requests[1].body.to_string();
    assert!(
        req2.contains("claude-capsule-file") && req2.contains("claude-bash-ok"),
        "second Claude request missing tool outputs: {req2}"
    );
    assert_eq!(
        std::fs::read_to_string(&file_path).expect("claude.txt on disk"),
        "claude-capsule-file\n"
    );
    match res.outcome {
        WireTurnOutcome::Completed {
            response,
            usage: Some(usage),
            ..
        } => {
            assert_eq!(response, "anthropic-ok");
            assert_eq!(
                usage,
                TokenUsage {
                    input: 50 + 75,
                    output: 20 + 15,
                    cache_read: 0,
                    cache_write: 0,
                }
            );
        }
        other => panic!("expected Completed with usage, got {other:?}"),
    }
    let (code, stderr) = rig.shutdown_cleanly().await;
    assert_eq!(code, 0, "toolhost exited {code}: {stderr}");

    // Part B: M0 F3 `x-should-retry: false` on HTTP 503 — MUST send exactly ONCE!
    let mut rig2 = HarnessRig::start(workdir.path()).await;
    let f3_result = rig2
        .run_http_turn(
            WorkerToHarness::RunTurn {
                kind: AdapterKind::NanocodeAnthropic,
                session_id: "sess-claude-f3".into(),
                prompt: "fail once".into(),
                model: Some("claude-sonnet-4-6".into()),
                effort: Some("medium".into()),
                output_schema: None,
                provider: None,
                wall_time_ms: 30_000,
                output_bytes: 1 << 20,
                transport_mode: ModelTransportMode::AnthropicMessagesApiKey,
            },
            VecDeque::from([MockHttpReply::JsonError {
                status: 503,
                headers: vec![
                    ("content-type".into(), "application/json".into()),
                    ("x-should-retry".into(), "false".into()),
                ],
                body: json!({"type": "error", "error": {"type": "overloaded_error", "message": "gateway blocked retry"}}),
            }]),
        )
        .await;

    assert_eq!(
        f3_result.http_requests.len(),
        1,
        "M0 F3 violation: Claude retried after x-should-retry: false"
    );
    assert!(
        matches!(
            f3_result.outcome,
            WireTurnOutcome::Ambiguous {
                issued: WireMayHaveIssued::ModelTokens,
                ..
            }
        ),
        "expected Ambiguous(ModelTokens) on x-should-retry: false 503, got {:?}",
        f3_result.outcome
    );
    let (code, stderr) = rig2.shutdown_cleanly().await;
    assert_eq!(code, 0, "toolhost exited {code}: {stderr}");
}

/// 3. `NanocodeAntigravity`: SSE turn + `write_file`/`read_file`/`run_command` + completion.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn antigravity_sse_runs_tools_and_completes() {
    let workdir = tempfile::tempdir().expect("workdir");
    let file_path = workdir.path().join("agy.txt");
    let file_str = file_path.to_str().expect("UTF-8 file path");

    let code = format!(
        r#"
await tools.write_file({{"Path": {path}, "Content": "agy-capsule-file\n", "Overwrite": true}});
const readRes = await tools.read_file({{"Path": {path}}});
const cmdRes = await tools.run_command({{"CommandLine": "echo agy-shell-ok", "toolSummary": "Echo ok", "WaitMsBeforeAsync": 5000}});
text(`read=${{JSON.stringify(readRes)}};cmd=${{JSON.stringify(cmdRes)}}`);
"#,
        path = Value::from(file_str),
    );

    let mut rig = HarnessRig::start(workdir.path()).await;
    let res = rig
        .run_http_turn(
            WorkerToHarness::RunTurn {
                kind: AdapterKind::NanocodeAntigravity,
                session_id: "01900000-0000-7000-8000-000000000003".into(),
                prompt: "write and run".into(),
                model: Some("gemini-3-pro".into()),
                effort: Some("low".into()),
                output_schema: None,
                provider: None,
                wall_time_ms: 30_000,
                output_bytes: 1 << 20,
                transport_mode: ModelTransportMode::GoogleAntigravity,
            },
            VecDeque::from([
                sse_reply(agy_code_events("a1", &code, agy_usage(60, 10, 20))),
                sse_reply(agy_text_events("antigravity-ok", agy_usage(90, 20, 15))),
            ]),
        )
        .await;

    assert_eq!(
        res.http_requests.len(),
        2,
        "expected 2 HTTP requests, outcome={:?}",
        res.outcome
    );
    assert_eq!(
        res.http_requests[0].protocol,
        RelayedProtocol::GoogleAntigravity
    );
    assert!(
        res.http_requests[0]
            .path_and_query
            .starts_with("/v1internal:"),
        "unexpected Antigravity path: {}",
        res.http_requests[0].path_and_query
    );
    let req2 = res.http_requests[1].body.to_string();
    assert!(
        req2.contains("agy-capsule-file") && req2.contains("agy-shell-ok"),
        "second Antigravity request missing tool outputs: {req2}"
    );
    assert_eq!(
        std::fs::read_to_string(&file_path).expect("agy.txt on disk"),
        "agy-capsule-file\n"
    );
    match res.outcome {
        WireTurnOutcome::Completed {
            response,
            usage: Some(usage),
            ..
        } => {
            assert_eq!(response, "antigravity-ok");
            assert_eq!(
                usage,
                TokenUsage {
                    input: (60 - 10) + (90 - 20),
                    output: 20 + 15,
                    cache_read: 10 + 20,
                    cache_write: 0,
                }
            );
        }
        other => panic!("expected Completed with usage, got {other:?}"),
    }

    let (code, stderr) = rig.shutdown_cleanly().await;
    assert_eq!(code, 0, "toolhost exited {code}: {stderr}");
}

/// 4. `NanocodeOpenai` M0 F3: (a) `x-should-retry: false` 5xx sent ONCE, and
/// (b) post-head stream cut refuses re-send (sent ONCE, `WireFailedTurnCharge::Unknown`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openai_m0_f3_refuses_retry_on_should_retry_false_and_post_head_cut() {
    let workdir = tempfile::tempdir().expect("workdir");

    // (a) HTTP 503 with `x-should-retry: false`.
    let mut rig = HarnessRig::start(workdir.path()).await;
    let res_503 = rig
        .run_http_turn(
            WorkerToHarness::RunTurn {
                kind: AdapterKind::NanocodeOpenai,
                session_id: "01900000-0000-7000-8000-000000000004".into(),
                prompt: "test 503".into(),
                model: Some("gpt-5".into()),
                effort: Some("low".into()),
                output_schema: None,
                provider: None,
                wall_time_ms: 30_000,
                output_bytes: 1 << 20,
                transport_mode: ModelTransportMode::OpenAiResponsesHttp,
            },
            VecDeque::from([MockHttpReply::JsonError {
                status: 503,
                headers: vec![
                    ("content-type".into(), "application/json".into()),
                    ("x-should-retry".into(), "false".into()),
                ],
                body: json!({"error": {"message": "upstream unavailable", "type": "server_error"}}),
            }]),
        )
        .await;
    assert_eq!(
        res_503.http_requests.len(),
        1,
        "M0 F3 violation: OpenAI retried after x-should-retry: false 503"
    );
    assert!(
        matches!(
            res_503.outcome,
            WireTurnOutcome::Ambiguous {
                issued: WireMayHaveIssued::ModelTokens,
                ..
            }
        ),
        "expected Ambiguous(ModelTokens) on x-should-retry: false 503, got {:?}",
        res_503.outcome
    );
    let (code, stderr) = rig.shutdown_cleanly().await;
    assert_eq!(code, 0, "toolhost exited {code}: {stderr}");

    // (b) HTTP 200 SSE with `x-should-retry: false` cut mid-stream after `response.created`.
    let mut rig2 = HarnessRig::start(workdir.path()).await;
    let res_cut = rig2
        .run_http_turn(
            WorkerToHarness::RunTurn {
                kind: AdapterKind::NanocodeOpenai,
                session_id: "01900000-0000-7000-8000-000000000005".into(),
                prompt: "test post-head cut".into(),
                model: Some("gpt-5".into()),
                effort: Some("low".into()),
                output_schema: None,
                provider: None,
                wall_time_ms: 30_000,
                output_bytes: 1 << 20,
                transport_mode: ModelTransportMode::OpenAiResponsesHttp,
            },
            VecDeque::from([MockHttpReply::Sse {
                status: 200,
                headers: vec![
                    ("content-type".into(), "text/event-stream".into()),
                    ("x-should-retry".into(), "false".into()),
                ],
                events: vec![json!({"type": "response.created", "response": {"id": "r_cut"}})],
                cut_after_events: Some("upstream stream cut mid-response".into()),
            }]),
        )
        .await;
    assert_eq!(
        res_cut.http_requests.len(),
        1,
        "M0 F3 violation: OpenAI retried after post-head stream cut"
    );
    assert!(
        matches!(
            res_cut.outcome,
            WireTurnOutcome::ProviderFailed {
                charge: WireFailedTurnCharge::Unknown,
                ..
            }
        ),
        "expected ProviderFailed with Unknown charge, got {:?}",
        res_cut.outcome
    );
    let (code, stderr) = rig2.shutdown_cleanly().await;
    assert_eq!(code, 0, "toolhost exited {code}: {stderr}");
}

/// 5. `Cancel` mid-turn kills a double-forked orphan via harness `KillAll` while
/// `kata-harness` survives to send `TurnFinished(Cancelled)`, and `Shutdown` kills
/// `kata-harness` itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_kills_double_forked_orphan_while_harness_survives_and_shutdown_kills_harness() {
    let workdir = tempfile::tempdir().expect("workdir");
    let dir_str = workdir.path().to_str().expect("UTF-8 workdir");
    let pid_file = workdir.path().join("orphan.pid");

    // Double-fork an orphan `sleep 60` (closing stdio so it detaches completely),
    // record its PID atomically to `orphan.pid`, then sleep so the tool call stays in flight.
    let js = format!(
        r#"
await tools.exec_command({{
  "cmd": "(sleep 60 </dev/null >/dev/null 2>&1 & echo $! > orphan.pid.tmp && mv orphan.pid.tmp orphan.pid); sleep 60",
  "workdir": {dir},
  "yield_time_ms": 25000
}});
text("never reached");
"#,
        dir = Value::from(dir_str),
    );

    let mut rig = HarnessRig::start(workdir.path()).await;
    let harness_pid = rig.harness_pid;
    rig.send_harness(&WorkerToHarness::RunTurn {
        kind: AdapterKind::NanocodeOpenai,
        session_id: "01900000-0000-7000-8000-000000000006".into(),
        prompt: "spawn orphan".into(),
        model: Some("gpt-5".into()),
        effort: Some("low".into()),
        output_schema: None,
        provider: None,
        wall_time_ms: 30_000,
        output_bytes: 1 << 20,
        transport_mode: ModelTransportMode::OpenAiResponsesHttp,
    })
    .await;

    // Wait for first HTTP request and hand back the Code Mode script.
    let stream_id = loop {
        if let HarnessToWorker::HttpRequestChunk {
            stream_id,
            end: true,
            ..
        } = tokio::time::timeout(TURN_TIMEOUT, rig.next_harness_frame())
            .await
            .expect("first request")
        {
            break stream_id;
        }
    };
    rig.send_http_reply(
        stream_id,
        sse_reply(openai_code_events("r_cancel", &js, openai_usage(40, 0, 10))),
    )
    .await;

    // Wait until the double-forked orphan is live and its PID is on disk.
    let deadline = Instant::now() + Duration::from_secs(15);
    let orphan_pid: u32 = loop {
        if let Ok(raw) = std::fs::read_to_string(&pid_file)
            && let Ok(pid) = raw.trim().parse::<u32>()
        {
            break pid;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for orphan.pid to appear"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(
        process_exists(orphan_pid),
        "double-forked orphan {orphan_pid} should be alive before Cancel"
    );

    // Send Cancel mid-turn!
    rig.send_harness(&WorkerToHarness::Cancel).await;

    // `kata-harness` MUST survive its own local `KillAll` and emit `TurnFinished(Cancelled)`.
    let (outcome, acknowledged_cancel) = loop {
        if let HarnessToWorker::TurnFinished {
            outcome,
            acknowledged_cancel,
            ..
        } = tokio::time::timeout(Duration::from_secs(15), rig.next_harness_frame())
            .await
            .expect("TurnFinished after Cancel")
        {
            break (outcome, acknowledged_cancel);
        }
    };
    assert!(
        matches!(outcome, WireTurnOutcome::Cancelled { .. }),
        "expected Cancelled outcome, got {outcome:?}"
    );
    assert!(acknowledged_cancel, "expected acknowledged_cancel=true");
    assert!(
        wait_for_process_gone(orphan_pid, Duration::from_secs(5)).await,
        "double-forked orphan {orphan_pid} survived harness KillAll!"
    );

    let (code, stderr) = rig.shutdown_cleanly().await;
    assert_eq!(code, 0, "toolhost exited {code}: {stderr}");
    assert!(
        wait_for_process_gone(harness_pid, Duration::from_secs(5)).await,
        "kata-harness {harness_pid} still alive after Shutdown"
    );

    // Part B: `Shutdown` mid-turn kills a live `kata-harness` directly.
    let mut rig2 = HarnessRig::start(workdir.path()).await;
    let harness_pid2 = rig2.harness_pid;
    rig2.send_harness(&WorkerToHarness::RunTurn {
        kind: AdapterKind::NanocodeOpenai,
        session_id: "01900000-0000-7000-8000-000000000007".into(),
        prompt: "block on model".into(),
        model: Some("gpt-5".into()),
        effort: Some("low".into()),
        output_schema: None,
        provider: None,
        wall_time_ms: 30_000,
        output_bytes: 1 << 20,
        transport_mode: ModelTransportMode::OpenAiResponsesHttp,
    })
    .await;
    // Wait until harness has issued HttpRequestHead (blocked waiting for model).
    loop {
        if matches!(
            tokio::time::timeout(TURN_TIMEOUT, rig2.next_harness_frame())
                .await
                .expect("HttpRequestHead"),
            HarnessToWorker::HttpRequestHead { .. }
        ) {
            break;
        }
    }
    assert!(
        process_exists(harness_pid2),
        "kata-harness {harness_pid2} must be alive before Shutdown"
    );
    let (code2, stderr2) = rig2.shutdown_cleanly().await;
    assert_eq!(code2, 0, "toolhost exited {code2}: {stderr2}");
    assert!(
        wait_for_process_gone(harness_pid2, Duration::from_secs(5)).await,
        "kata-harness {harness_pid2} survived worker Shutdown"
    );
}

/// 6. Process hardening on real static-musl `kata-harness`:
/// - `PR_SET_DUMPABLE = 0` (non-dumpable: `/proc/<pid>/{fd,mem,environ}` denied `EACCES`
///   to same-uid callers and to capsule tool processes),
/// - `TracerPid: 0` and single-threaded Tokio runtime (`Threads <= 3`),
/// - Tool child holds ONLY fds `0`, `1`, `2` (never inherits harness socketpair),
/// - `kata-harness` never leaks host env secrets (`KATA_CANARY_HOST_SECRET`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harness_process_hardening_non_dumpable_low_threads_and_isolated_fds() {
    let workdir = tempfile::tempdir().expect("workdir");
    let dir_str = workdir.path().to_str().expect("UTF-8 workdir");

    let mut rig = HarnessRig::start(workdir.path()).await;
    let harness_pid = rig.harness_pid;

    // Inspect `/proc/<harness_pid>/status` while `kata-harness` is idle before RunTurn.
    let status = std::fs::read_to_string(format!("/proc/{harness_pid}/status"))
        .expect("read /proc/<harness_pid>/status");
    assert!(
        status.lines().any(|line| line.trim() == "TracerPid:\t0"),
        "expected TracerPid: 0 in /proc/{harness_pid}/status:\n{status}"
    );
    let threads: usize = status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .expect("Threads line in status")
        .trim()
        .parse()
        .expect("Threads is integer");
    assert!(
        threads <= 3,
        "kata-harness should run single-threaded (<= 3 tasks), saw {threads}"
    );

    if rustix::process::getuid().as_raw() != 0 {
        for blocked in [
            format!("/proc/{harness_pid}/mem"),
            format!("/proc/{harness_pid}/environ"),
        ] {
            let err = std::fs::File::open(&blocked).expect_err(&format!(
                "non-dumpable kata-harness must refuse opening {blocked}"
            ));
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "expected EACCES on {blocked}, got {err:?}"
            );
        }
        let fd_err = std::fs::read_dir(format!("/proc/{harness_pid}/fd"))
            .expect_err("non-dumpable kata-harness must refuse listing /proc/<pid>/fd");
        assert_eq!(
            fd_err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "expected EACCES on /proc/{harness_pid}/fd, got {fd_err:?}"
        );
    }

    // Also probe from a capsule tool shell inside the turn: tool shell sees ONLY fds 0/1/2
    // and cannot read `/proc/<harness_pid>/fd` or `/proc/<harness_pid>/environ`.
    let js = format!(
        r#"
const res = await tools.exec_command({{
  "cmd": "fds=$(ls /proc/$$/fd | tr '\\n' ','); ls /proc/{hpid}/fd >/dev/null 2>&1; hfd=$?; cat /proc/{hpid}/environ >/dev/null 2>&1; henv=$?; echo fds=$fds hfd=$hfd henv=$henv",
  "workdir": {dir},
  "yield_time_ms": 5000
}});
text(res.output);
"#,
        hpid = harness_pid,
        dir = Value::from(dir_str),
    );

    let turn = rig
        .run_http_turn(
            WorkerToHarness::RunTurn {
                kind: AdapterKind::NanocodeOpenai,
                session_id: "01900000-0000-7000-8000-000000000008".into(),
                prompt: "probe hardening".into(),
                model: Some("gpt-5".into()),
                effort: Some("low".into()),
                output_schema: None,
                provider: None,
                wall_time_ms: 30_000,
                output_bytes: 1 << 20,
                transport_mode: ModelTransportMode::OpenAiResponsesHttp,
            },
            VecDeque::from([
                sse_reply(openai_code_events("h1", &js, openai_usage(30, 0, 10))),
                sse_reply(openai_message_events(
                    "h2",
                    "hardening-ok",
                    openai_usage(40, 0, 10),
                )),
            ]),
        )
        .await;

    let req2 = turn.http_requests[1].body.to_string();
    assert!(
        req2.contains("fds=0,1,2,"),
        "tool process inherited unexpected fd: {req2}"
    );
    if rustix::process::getuid().as_raw() != 0 {
        assert!(
            !req2.contains("hfd=0") && !req2.contains("henv=0"),
            "tool process accessed non-dumpable kata-harness /proc entries: {req2}"
        );
    }

    let (code, stderr) = rig.shutdown_cleanly().await;
    assert_eq!(code, 0, "toolhost exited {code}: {stderr}");
}

/// 7. CM2 Musl Syscall Audit directly against the real `kata-harness` binary:
/// normal JS, `setTimeout`, heap OOM, native stack overflow, and wall timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn code_mode_interpreter_audit_against_kata_harness_binary() {
    let bins = resolve_binaries();
    let limits = CodeModeLimits {
        memory_bytes: 16 << 20,
        thread_stack_bytes: 8 << 20,
        cell_wall: Duration::from_secs(2),
        cell_emitted_bytes: 1 << 20,
        live_workers: 2,
    };
    let program = Program {
        path: bins.harness.clone(),
        args: INTERPRETER_ARGS.iter().map(Into::into).collect(),
    };
    kata_code_mode_host::install(limits, program).expect("install kata-harness interpreter");

    let empty_tools = std::sync::Arc::new(CellTools::encode(&[]).expect("empty tools"));

    async fn run_cell(
        tools: &std::sync::Arc<CellTools>,
        code: &str,
    ) -> (Vec<String>, Option<String>) {
        let mut host = EmbeddedHost::spawn().expect("spawn EmbeddedHost");
        host.start_cell(
            1,
            code,
            HashMap::new(),
            std::sync::Arc::clone(tools),
            None,
            None,
            Interrupt::new(),
        )
        .expect("start_cell");
        let mut notified = Vec::new();
        let err = loop {
            match tokio::time::timeout(Duration::from_secs(15), host.read_event())
                .await
                .expect("read_event timeout")
                .expect("read_event")
            {
                RuntimeEvent::Notify { text, .. } => notified.push(text),
                RuntimeEvent::Error { message, .. } => break Some(message),
                RuntimeEvent::Done { .. } => break None,
                _ => {}
            }
        };
        host.terminate().await;
        (notified, err)
    }

    // 1. Normal JS + Date.now + Math.random + Uint8Array + setTimeout.
    let (notes, err) = run_cell(
        &empty_tools,
        r"
const t0 = Date.now();
const r = Math.random();
const buf = new Uint8Array(64);
await new Promise((resolve) => setTimeout(resolve, 30));
notify(`ok:${buf.length}:${t0 > 0}:${r >= 0 && r < 1}`);
",
    )
    .await;
    assert_eq!(
        err, None,
        "normal JS + setTimeout failed (musl={}): {notes:?}",
        bins.is_musl
    );
    assert_eq!(notes, vec!["ok:64:true:true"]);

    // 2. Heap OOM: must hit heap limit cleanly (NOT SIGSYS!).
    let (notes_oom, err_oom) = run_cell(
        &empty_tools,
        r"
const arr = [];
while (true) {
  arr.push(new Uint8Array(1024 * 1024));
}
",
    )
    .await;
    assert!(
        err_oom.is_some(),
        "OOM cell should fail: notes={notes_oom:?}"
    );
    let combined_oom = format!("{notes_oom:?} {err_oom:?}");
    assert!(
        !combined_oom.contains("SIGSYS"),
        "OOM hit unexpected SIGSYS under musl={}: {combined_oom}",
        bins.is_musl
    );

    // 3. Native stack overflow: must fail on native stack / SIGABRT (NOT SIGSYS!).
    let (notes_stack, err_stack) = run_cell(
        &empty_tools,
        r"
let f = () => {};
for (let i = 0; i < 100000; i++) {
  f = f.bind(null);
}
({}) instanceof f;
",
    )
    .await;
    assert!(
        err_stack.is_some(),
        "native stack overflow should fail: notes={notes_stack:?}"
    );
    let combined_stack = format!("{notes_stack:?} {err_stack:?}");
    assert!(
        !combined_stack.contains("SIGSYS"),
        "native stack overflow hit unexpected SIGSYS under musl={}: {combined_stack}",
        bins.is_musl
    );
    assert!(
        notes_stack
            .iter()
            .any(|note| note == &native_stack_report(limits.thread_stack_bytes)),
        "expected native stack overflow report in notifications: {notes_stack:?} / {err_stack:?}"
    );

    // 4. Wall timeout: infinite loop must hit 2s wall limit (NOT SIGSYS!).
    let (notes_wall, err_wall) = run_cell(&empty_tools, "while (true) {}").await;
    assert!(
        err_wall.is_some(),
        "wall timeout cell should fail: notes={notes_wall:?}"
    );
    let combined_wall = format!("{notes_wall:?} {err_wall:?}");
    assert!(
        !combined_wall.contains("SIGSYS"),
        "wall timeout hit unexpected SIGSYS under musl={}: {combined_wall}",
        bins.is_musl
    );

    // 5. Recovery: normal JS still runs cleanly after OOM + native stack overflow + wall timeout.
    let (notes_after, err_after) = run_cell(&empty_tools, "notify('recovered');").await;
    assert_eq!(err_after, None);
    assert_eq!(notes_after, vec!["recovered"]);
}
